//! MCP tool transport carried over a route-plane adapter.
//!
//! The adapter owns local child processes. Plexus only sends MCP `tools/list`
//! and `tools/call` operations to its configured module id, so unreviewed npm
//! code never receives Plexus's resolved vendor credentials.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use subc_client_rs::CatalogEntry;

use crate::mcp_payload::{
    collect_tool_pages, decode_tool_result, tools_call_params, ToolPage, ToolPagesError,
    TOOL_LIST_LIMIT,
};
use crate::mcp_remote::{classify_local_rpc_error, local_rpc_error_response, DiscoveredAction};
use crate::transport::{
    Retryability, TransmissionState, Transport, TransportRequest, TransportResponse,
};
use crate::ResolvedCredential;

/// Errors while sending an MCP request to the route-plane adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpRouteError {
    NotSent,
    OutcomeUnknown,
    Transport,
    Protocol,
}

/// Source used by the adapter to serve a successful route response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpRouteServedFrom {
    Live,
    Cache,
}

impl McpRouteServedFrom {
    fn from_wire(value: &str) -> Option<Self> {
        match value {
            "live" => Some(Self::Live),
            "cache" => Some(Self::Cache),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Cache => "cache",
        }
    }
}

/// A route-plane frame returned by the local-MCP adapter.
///
/// Route-plane RESPONSE frames carry provenance and the server's bare result
/// or JSON-RPC error. Adapter refusals arrive as route-plane ERROR frames,
/// represented separately by [`Self::Error`].
#[derive(Debug, Clone, PartialEq)]
pub enum McpRouteFrame {
    Success {
        served_from: McpRouteServedFrom,
        observed_at_ms: u64,
        /// Present when this call started the server's program: the adapter
        /// spawned and initialized a fresh child before serving it.
        spawn_elapsed_ms: Option<u64>,
        /// The server's bare MCP `result`.
        payload: Value,
    },
    RpcError {
        served_from: McpRouteServedFrom,
        observed_at_ms: u64,
        spawn_elapsed_ms: Option<u64>,
        error: Value,
    },
    Error {
        code: String,
        message: String,
        detail: Option<Value>,
    },
}

/// A management-route reply that is not a tool envelope, such as the answer
/// to `mcp.server_entry`: the reply body, or the adapter's refusal.
#[derive(Debug, Clone, PartialEq)]
pub enum McpManagementReply {
    Response(Value),
    Error {
        code: String,
        message: String,
        detail: Option<Value>,
    },
}

/// Narrow route seam for the local-MCP adapter. Requests and replies retain the
/// route-plane frame type so callers can distinguish a successful envelope from
/// an adapter refusal without inspecting child payload fields.
pub trait McpRoutePeer: Send + Sync {
    fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError>;

    /// Send one management request whose reply is a plain body rather than a
    /// tool envelope. A peer that cannot carry one sends nothing.
    fn management(&self, _request: Value) -> Result<McpManagementReply, McpRouteError> {
        Err(McpRouteError::NotSent)
    }

    /// Whether the adapter advertises [`EXPECT_DIGEST_CAPABILITY`].
    fn expect_digest_support(&self) -> ExpectDigestSupport {
        ExpectDigestSupport::Unsupported
    }
}

/// The adapter's installed entry for one local server, as `mcp.server_entry`
/// returns it. Only the program and its arguments are kept: the entry's
/// environment can hold plain values, which Plexus never stores or shows.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalServerEntry {
    pub server: String,
    pub command: String,
    pub args: Vec<String>,
    /// Lowercase SHA-256 hex of the RFC 8785 canonical JSON of the whole entry.
    pub server_digest: String,
}

/// The entry's members in the order in which an app names them. Members that
/// the adapter adds later follow in alphabetical order.
const ENTRY_MEMBERS: [&str; 4] = ["command", "args", "cwd", "env"];

/// One whole read of the adapter's entry for a local server, its environment
/// included. The environment can hold plain values, so this type doesn't print
/// it, and only what is made from the variables' names may be stored.
#[derive(Clone)]
pub struct LocalServerSettings {
    entry: LocalServerEntry,
    /// Every member of the entry except `env`.
    members: serde_json::Map<String, Value>,
    env: Option<Value>,
}

impl std::fmt::Debug for LocalServerSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalServerSettings")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

impl LocalServerSettings {
    /// An entry that has only a program and its arguments, at any digest.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_program_only(entry: LocalServerEntry) -> Self {
        let members = json!({"command": entry.command, "args": entry.args});
        Self {
            members: members.as_object().cloned().unwrap_or_default(),
            env: None,
            entry,
        }
    }

    pub fn entry(&self) -> &LocalServerEntry {
        &self.entry
    }

    /// Every member of the entry except `env`.
    pub(crate) fn members(&self) -> &serde_json::Map<String, Value> {
        &self.members
    }

    /// The names of the entry's variables, never their values.
    pub(crate) fn env_names(&self) -> std::collections::BTreeSet<&str> {
        self.env
            .as_ref()
            .and_then(Value::as_object)
            .map(|env| env.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// The names of the members that aren't the ones of the reviewed entry,
    /// which is given without its `env`. Whether `env` differs is known
    /// without its earlier values: the reviewed entry with the present `env`
    /// has the reviewed digest exactly when `env` is the same.
    pub(crate) fn differs_from(
        &self,
        reviewed: &serde_json::Map<String, Value>,
        reviewed_digest: &str,
    ) -> Vec<String> {
        let canonical = |value: Option<&Value>| value.map(crate::jcs::canonicalize).transpose();
        let same = |name: &str| {
            if name == "env" {
                let mut entry = reviewed.clone();
                if let Some(env) = &self.env {
                    entry.insert("env".into(), env.clone());
                }
                return crate::jcs::canonicalize(&Value::Object(entry))
                    .is_ok_and(|bytes| crate::jcs::sha256_hex(&bytes) == reviewed_digest);
            }
            matches!(
                (canonical(self.members.get(name)), canonical(reviewed.get(name))),
                (Ok(present), Ok(reviewed)) if present == reviewed
            )
        };
        let others: std::collections::BTreeSet<&str> = self
            .members
            .keys()
            .chain(reviewed.keys())
            .map(String::as_str)
            .filter(|name| !ENTRY_MEMBERS.contains(name))
            .collect();
        ENTRY_MEMBERS
            .into_iter()
            .chain(others)
            .filter(|name| !same(name))
            .map(str::to_owned)
            .collect()
    }
}

/// Why the adapter's entry for a server could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEntryError {
    /// The adapter has no entry for this server.
    NotConfigured,
    /// The route could not be used, or the adapter refused the caller.
    Unavailable,
    /// The adapter answered with a reply that breaks its contract. The text
    /// is for the operator log and names no settings value.
    Protocol(String),
}

/// One server in the adapter's settings, as `mcp.server_list` lists it. The
/// list names each server and the digest of its settings entry; reading the
/// program itself takes `mcp.server_entry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalServerListing {
    pub server: String,
    /// Lowercase SHA-256 hex of the RFC 8785 canonical JSON of the server's
    /// entry, the same digest `mcp.server_entry` reports for it.
    pub server_digest: String,
    /// Whether the adapter's settings turn the server off.
    pub disabled: bool,
}

/// Why the adapter's list of servers could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerListError {
    /// The adapter refused the request with this code: an adapter without
    /// `mcp.server_list` refuses the operation, and the adapter refuses any
    /// caller other than Plexus.
    Refused(String),
    /// The route could not carry the request, or its outcome is unknown.
    Unavailable,
    /// The adapter answered with a reply that breaks its contract. The text
    /// is for the operator log and names no settings value.
    Protocol(&'static str),
}

/// Why a route `tools/list` walk failed: the route itself, or a refusal in the
/// adapter's closed vocabulary with its machine detail.
#[derive(Debug, Clone, PartialEq)]
pub enum RouteDiscoveryError {
    Route(McpRouteError),
    Refused { code: String, detail: Option<Value> },
}

/// The capability an adapter advertises in its HELLO when it accepts
/// `expect_digest` on `tools/list` and `tools/call`.
pub const EXPECT_DIGEST_CAPABILITY: &str = "mcp-expect-digest/v1";

/// Whether requests to the adapter carry `expect_digest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectDigestSupport {
    Supported,
    Unsupported,
    /// No catalog read has succeeded yet, or the adapter isn't running, so it
    /// is not known whether it would check the digest. Local calls are not sent.
    Unknown,
}

/// What one read of the daemon's catalog says about a capability of the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityAnswer {
    Advertised,
    /// The adapter runs and doesn't have it: an older one.
    NotAdvertised,
    /// The adapter isn't running, or is only starting. That says nothing about
    /// what it will have, so it is not an older one.
    NotThere,
}

/// When the adapter's capabilities were last asked for, and what is known.
/// Once the adapter has advertised [`EXPECT_DIGEST_CAPABILITY`] in this
/// process, `expect_digest` keeps being sent: a later failed or older
/// catalog read never drops the check. A read, successful or not, is reused
/// for [`CAPABILITY_CACHE`], so requests in that window never wait on the
/// catalog again. Only [`CapabilityAnswer::NotThere`] is not: the adapter can
/// be there a moment later, so the next request asks again.
#[derive(Debug, Default)]
pub struct CapabilityCache {
    state: Mutex<CapabilityState>,
}

#[derive(Debug, Default)]
struct CapabilityState {
    asked_at: Option<std::time::Instant>,
    /// The adapter that was seen last runs without the capability.
    older: bool,
    ever_advertised: bool,
}

impl CapabilityCache {
    /// The current answer, asking `read` (the catalog) when the last ask is
    /// older than [`CAPABILITY_CACHE`]. `read` returns what the catalog says, or
    /// `None` when it can't be read.
    pub fn support(
        &self,
        now: std::time::Instant,
        read: impl FnOnce() -> Option<CapabilityAnswer>,
    ) -> ExpectDigestSupport {
        let Ok(mut state) = self.state.lock() else {
            return ExpectDigestSupport::Unknown;
        };
        if state
            .asked_at
            .is_none_or(|asked| now.saturating_duration_since(asked) >= CAPABILITY_CACHE)
        {
            state.asked_at = Some(now);
            match read() {
                Some(CapabilityAnswer::Advertised) => state.ever_advertised = true,
                Some(CapabilityAnswer::NotAdvertised) => state.older = true,
                Some(CapabilityAnswer::NotThere) if !state.ever_advertised => {
                    // The one that starts next can be a newer one.
                    state.older = false;
                    state.asked_at = None;
                }
                Some(CapabilityAnswer::NotThere) | None => {}
            }
        }
        if state.ever_advertised {
            return ExpectDigestSupport::Supported;
        }
        if state.older {
            return ExpectDigestSupport::Unsupported;
        }
        ExpectDigestSupport::Unknown
    }
}

/// What the route transport asks of the owner of its local connections.
pub trait LocalRouteObserver: Send + Sync {
    /// The settings digest the person reviewed for this connection. `None`
    /// means the connection's record cannot be read, and nothing is sent.
    fn expected_digest(&self, connection_id: &str) -> Option<String>;

    /// A tool call started the server's program: read the adapter's entry
    /// once more.
    fn program_started(&self, connection_id: &str);

    /// The adapter refused a call because its entry is not the reviewed one.
    fn server_changed(&self, connection_id: &str);
}

/// A local MCP server selected for one Plexus connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRouteConnection {
    pub connection_id: String,
    pub server: String,
}

impl McpRouteConnection {
    pub fn new(connection_id: impl Into<String>, server: impl Into<String>) -> Self {
        Self {
            connection_id: connection_id.into(),
            server: server.into(),
        }
    }
}

/// Route-plane transport for MCP servers whose processes belong to an adapter.
pub struct McpRouteTransport<P: ?Sized> {
    peer: Arc<P>,
    connections: Mutex<HashMap<String, String>>,
    /// The connections whose next listing asks the program itself.
    ask_program: Mutex<HashSet<String>>,
    observer: std::sync::OnceLock<Arc<dyn LocalRouteObserver>>,
}

impl<P: ?Sized> McpRouteTransport<P> {
    pub fn new(peer: Arc<P>) -> Self {
        Self {
            peer,
            connections: Mutex::new(HashMap::new()),
            ask_program: Mutex::default(),
            observer: std::sync::OnceLock::new(),
        }
    }

    /// Have the next listing of this connection come from its program. The
    /// adapter otherwise answers with the list that it remembers, and can't know
    /// that somebody changed the program without changing its settings.
    pub fn ask_program_next(&self, connection_id: &str) {
        if let Ok(mut ask) = self.ask_program.lock() {
            ask.insert(connection_id.into());
        }
    }

    pub(crate) fn register_connection(&self, connection: McpRouteConnection) {
        if let Ok(mut connections) = self.connections.lock() {
            connections.insert(connection.connection_id, connection.server);
        }
    }

    pub(crate) fn matches_connection(&self, connection: &McpRouteConnection) -> bool {
        self.connections.lock().is_ok_and(|connections| {
            connections.get(&connection.connection_id) == Some(&connection.server)
        })
    }

    pub(crate) fn unregister_connection(&self, connection_id: &str) {
        if let Ok(mut connections) = self.connections.lock() {
            connections.remove(connection_id);
        }
    }

    pub fn has_connection(&self, connection_id: &str) -> bool {
        self.connections
            .lock()
            .map(|connections| connections.contains_key(connection_id))
            .unwrap_or(false)
    }

    pub fn peer(&self) -> &Arc<P> {
        &self.peer
    }

    /// Set the owner of this transport's connections. Once set, every
    /// request needs the connection's reviewed digest. Only the first
    /// observer is kept.
    pub fn set_observer(&self, observer: Arc<dyn LocalRouteObserver>) {
        let _ = self.observer.set(observer);
    }
}

impl<P: McpRoutePeer + ?Sized> McpRouteTransport<P> {
    /// Discover actions from the adapter-managed server assigned to `connection_id`.
    pub fn discover(&self, connection_id: &str) -> Result<Vec<DiscoveredAction>, McpRouteError> {
        self.discover_with_refusal(connection_id)
            .map_err(|error| match error {
                RouteDiscoveryError::Route(error) => error,
                RouteDiscoveryError::Refused { .. } => McpRouteError::Transport,
            })
    }

    /// Discover actions, keeping an adapter refusal's code and detail so the
    /// caller can say why the server's program did not start.
    pub fn discover_with_refusal(
        &self,
        connection_id: &str,
    ) -> Result<Vec<DiscoveredAction>, RouteDiscoveryError> {
        let server = self
            .server_for(connection_id)
            .map_err(RouteDiscoveryError::Route)?;
        let expect = self
            .expect_digest(connection_id)
            .map_err(|_| RouteDiscoveryError::Route(McpRouteError::NotSent))?;
        let deadline = std::time::Instant::now() + TOOL_LIST_LIMIT;
        let mut ask_program = self
            .ask_program
            .lock()
            .is_ok_and(|mut ask| ask.remove(connection_id));
        collect_tool_pages(deadline, |params| {
            let mut request = adapter_request(server.clone(), "tools/list", params);
            if let Some(digest) = &expect {
                request["expect_digest"] = json!(digest);
            }
            // The adapter starts the program anew for this, so only the first
            // page asks. An older adapter ignores the member.
            if std::mem::take(&mut ask_program) {
                request["fresh"] = json!(true);
            }
            match self
                .peer
                .call(request)
                .map_err(RouteDiscoveryError::Route)?
            {
                McpRouteFrame::Success { payload, .. } => Ok(ToolPage::from_result(payload)),
                McpRouteFrame::RpcError { error, .. } => {
                    // Report the child error to the operator without treating it
                    // as an adapter refusal or exposing its details to callers.
                    let _ = classify_local_rpc_error(&error);
                    Err(RouteDiscoveryError::Route(McpRouteError::Transport))
                }
                McpRouteFrame::Error {
                    code,
                    message,
                    detail,
                } => {
                    log_adapter_refusal(&code, &message);
                    Err(RouteDiscoveryError::Refused { code, detail })
                }
            }
        })
        .map_err(|error| match error {
            ToolPagesError::Fetch(error) => error,
            // The route plane reports every malformed or oversized catalog as
            // one transport failure; the remote transport distinguishes them.
            ToolPagesError::TooLarge
            | ToolPagesError::Protocol
            | ToolPagesError::Action(_)
            | ToolPagesError::TimedOut => RouteDiscoveryError::Route(McpRouteError::Transport),
        })
    }

    /// Read the adapter's installed entry for `server` with `mcp.server_entry`.
    /// The adapter neither starts the program nor resolves its credentials to
    /// answer. The reply's digest is checked against its own entry.
    pub fn server_entry(&self, server: &str) -> Result<LocalServerEntry, ServerEntryError> {
        Ok(self.server_settings(server)?.entry)
    }

    /// The same read with every member of the entry, for a caller that records
    /// or compares it.
    pub fn server_settings(&self, server: &str) -> Result<LocalServerSettings, ServerEntryError> {
        let request = json!({"op": "mcp.server_entry", "server": server});
        match self.peer.management(request) {
            Ok(McpManagementReply::Response(body)) => parse_server_entry(server, &body),
            Ok(McpManagementReply::Error { code, message, .. }) => {
                if code == "server_not_configured" {
                    return Err(ServerEntryError::NotConfigured);
                }
                log_adapter_refusal(&code, &message);
                Err(ServerEntryError::Unavailable)
            }
            Err(_) => Err(ServerEntryError::Unavailable),
        }
    }

    /// List the servers in the adapter's settings with `mcp.server_list`,
    /// sorted by server name. Like `mcp.server_entry`, the adapter neither
    /// starts a program nor resolves credentials to answer. Nothing is logged
    /// here: callers that read the list repeatedly decide what to report.
    pub fn server_list(&self) -> Result<Vec<LocalServerListing>, ServerListError> {
        match self.peer.management(json!({"op": "mcp.server_list"})) {
            Ok(McpManagementReply::Response(body)) => parse_server_list(&body),
            Ok(McpManagementReply::Error { code, .. }) => Err(ServerListError::Refused(code)),
            Err(_) => Err(ServerListError::Unavailable),
        }
    }

    /// The `expect_digest` member for a request, when the adapter accepts
    /// one. A connection whose reviewed digest cannot be read is not sent.
    fn expect_digest(&self, connection_id: &str) -> Result<Option<String>, ExpectDigestError> {
        let Some(observer) = self.observer.get() else {
            return Ok(None);
        };
        let digest = observer
            .expected_digest(connection_id)
            .ok_or(ExpectDigestError::RecordUnreadable)?;
        match self.peer.expect_digest_support() {
            ExpectDigestSupport::Supported => Ok(Some(digest)),
            ExpectDigestSupport::Unsupported => Ok(None),
            ExpectDigestSupport::Unknown => Err(ExpectDigestError::CapabilityUnknown),
        }
    }

    fn server_for(&self, connection_id: &str) -> Result<String, McpRouteError> {
        self.connections
            .lock()
            .map_err(|_| McpRouteError::Transport)?
            .get(connection_id)
            .filter(|server| !server.trim().is_empty())
            .cloned()
            .ok_or(McpRouteError::Transport)
    }

    fn dispatch_for_server(
        &self,
        request: TransportRequest,
        server: String,
        before_send: &mut crate::transport::BeforeSend<'_>,
    ) -> TransportResponse {
        let connection_id = request.connection_id.clone();
        let expect = match self.expect_digest(&connection_id) {
            Ok(expect) => expect,
            Err(ExpectDigestError::RecordUnreadable) => {
                tracing::warn!(
                    target: "transport",
                    %connection_id,
                    "local MCP server record is unreadable; the call was not sent"
                );
                return TransportResponse::vendor_error("mcp_route_transport_error").not_sent();
            }
            Err(ExpectDigestError::CapabilityUnknown) => {
                tracing::warn!(
                    target: "transport",
                    %connection_id,
                    "the local MCP adapter's capabilities could not be read; the call was not sent"
                );
                return adapter_unavailable();
            }
        };
        let mut frame = adapter_request(
            server,
            "tools/call",
            tools_call_params(request.action, request.args),
        );
        if let Some(digest) = expect {
            frame["expect_digest"] = json!(digest);
        }
        if !before_send() {
            return TransportResponse::refused_before_send();
        }
        match self.peer.call(frame) {
            Ok(response) => {
                // A reply that records a start (`spawn_elapsed_ms` is set), or
                // a refusal that can follow one (the child failed to start, or
                // died or stalled during the call), may come from a program
                // started on changed settings.
                let spawned = match &response {
                    McpRouteFrame::Success {
                        spawn_elapsed_ms, ..
                    }
                    | McpRouteFrame::RpcError {
                        spawn_elapsed_ms, ..
                    } => spawn_elapsed_ms.is_some(),
                    McpRouteFrame::Error { code, .. } => matches!(
                        code.as_str(),
                        "spawn_failed"
                            | "initialize_failed"
                            | "call_outcome_unknown"
                            | "child_unresponsive"
                            | "child_framing_error"
                    ),
                };
                let changed = matches!(
                    &response,
                    McpRouteFrame::Error { code, .. } if code == "server_changed"
                );
                let response = adapter_response(response);
                if let Some(observer) = self.observer.get() {
                    // A fresh child may be running a changed settings entry,
                    // so the entry is read again once after each start.
                    if spawned {
                        observer.program_started(&connection_id);
                    }
                    if changed {
                        observer.server_changed(&connection_id);
                    }
                }
                response
            }
            Err(McpRouteError::NotSent) => TransportResponse {
                error_message: local_program_text("adapter_unavailable").map(str::to_owned),
                ..TransportResponse::transient_not_sent()
            },
            Err(McpRouteError::OutcomeUnknown) => TransportResponse::unknown(),
            Err(McpRouteError::Protocol) => {
                TransportResponse::unknown_with_error("mcp_protocol_error")
            }
            Err(McpRouteError::Transport) => {
                tracing::warn!(target: "transport", "local MCP adapter request failed");
                TransportResponse::unknown_with_error("mcp_route_transport_error")
            }
        }
    }
}

impl<P: McpRoutePeer + ?Sized> Transport for McpRouteTransport<P> {
    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        self.dispatch_after_check(request, credential, false, &mut || true)
    }

    fn dispatch_after_check(
        &self,
        request: TransportRequest,
        _credential: &ResolvedCredential,
        _github_facade: bool,
        before_send: &mut crate::transport::BeforeSend<'_>,
    ) -> TransportResponse {
        let Ok(server) = self.server_for(&request.connection_id) else {
            tracing::warn!(target: "transport", "local MCP adapter connection is not configured");
            return TransportResponse::vendor_error("mcp_route_transport_error").not_sent();
        };
        self.dispatch_for_server(request, server, before_send)
    }
}

/// Why a request could not be given its `expect_digest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectDigestError {
    RecordUnreadable,
    CapabilityUnknown,
}

/// What the caller reads for a local program's error or for a refusal of the
/// adapter that runs it. `None` for a code of neither. The log keeps only the
/// code and a size, because a program's own words can repeat its environment, so
/// none of these texts sends anyone to the log.
pub(crate) fn local_program_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "mcp_tool_error" => {
            "The program on this computer reported an error. The person can start the program in a \
             terminal to see its own message."
        }
        "spawn_failed" => {
            "The program on this computer didn't start. The person can start it in a terminal to \
             see its own message."
        }
        "initialize_failed" => {
            "The program on this computer was started but didn't get ready for calls. The person \
             can start it in a terminal to see its own message."
        }
        "child_unresponsive" => {
            "The program on this computer took too long to answer. It isn't known whether it did \
             what was asked. The person can start the program in a terminal to see its own message."
        }
        "call_outcome_unknown" => {
            "The program on this computer ended before it answered. It isn't known whether it did \
             what was asked. The person can start the program in a terminal to see its own message."
        }
        "child_framing_error" => {
            "The program on this computer sent an answer that is too long or can't be read. It \
             isn't known whether it did what was asked. The person can start the program in a \
             terminal to see its own message."
        }
        "child_capacity" => {
            "Too many calls to programs on this computer are running. Nothing was sent. Try again \
             in a moment."
        }
        "server_unknown" => {
            "This computer's settings for local programs don't have this program any more. Nothing \
             was sent."
        }
        "server_disabled" => {
            "The program is turned off in this computer's settings for local programs. Nothing was \
             sent."
        }
        "server_changed" => {
            "The program's settings changed since the person last reviewed them. Nothing was sent. \
             The person can accept the change in the desktop app on this computer."
        }
        "bad_request" | "invalid_params" => {
            "The part of CortexKit that runs programs on this computer didn't accept this call. \
             Nothing was sent to the program."
        }
        "adapter_unavailable" => {
            "The part of CortexKit that runs programs on this computer didn't answer. Nothing was \
             sent. Try again in a moment."
        }
        _ => return None,
    })
}

/// A failed local call with the text of its code.
fn with_local_text(mut response: TransportResponse) -> TransportResponse {
    if let Some(text) = response.error_code.as_deref().and_then(local_program_text) {
        response.error_message = Some(text.to_string());
    }
    response
}

/// A local call refused before sending because it is not yet known whether
/// the adapter checks the reviewed digest. Retried once the catalog answers.
fn adapter_unavailable() -> TransportResponse {
    with_local_text(TransportResponse {
        transmission: TransmissionState::NotSent,
        retryability: Retryability::AutoRetryable,
        response: None,
        error_code: Some("adapter_unavailable".to_string()),
        error_message: None,
        vendor_request_id: None,
        served_from: None,
        observed_at_ms: None,
        retry_after_ms: None,
        error_signal: None,
        rejected_query: None,
        service_message: None,
        scope_challenge: None,
    })
}

fn adapter_request(server: String, op: &str, params: Value) -> Value {
    json!({
        "server": server,
        "op": op,
        "payload": {"method": op, "params": params},
    })
}

/// Read an `mcp.server_entry` reply. The digest must be the lowercase SHA-256
/// hex of the RFC 8785 bytes of `entry` itself, so a reply whose digest does
/// not describe its own entry is refused rather than trusted.
pub(crate) fn parse_server_entry(
    server: &str,
    body: &Value,
) -> Result<LocalServerSettings, ServerEntryError> {
    let protocol = |reason: &str| ServerEntryError::Protocol(reason.to_string());
    if body.get("server").and_then(Value::as_str) != Some(server) {
        return Err(protocol("mcp.server_entry reply names another server"));
    }
    let entry = body
        .get("entry")
        .filter(|entry| entry.is_object())
        .ok_or_else(|| protocol("mcp.server_entry reply has no entry object"))?;
    let digest = body
        .get("server_digest")
        .and_then(Value::as_str)
        .filter(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(|| protocol("mcp.server_entry reply has no lowercase sha256 digest"))?;
    let canonical = crate::jcs::canonicalize(entry)
        .map_err(|_| protocol("mcp.server_entry entry cannot be canonicalized"))?;
    if crate::jcs::sha256_hex(&canonical) != digest {
        return Err(protocol("mcp.server_entry digest does not match its entry"));
    }
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .filter(|command| !command.is_empty())
        .ok_or_else(|| protocol("mcp.server_entry entry has no command"))?;
    let args = entry
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| protocol("mcp.server_entry entry has no args list"))?
        .iter()
        .map(|arg| arg.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| protocol("mcp.server_entry args must be strings"))?;
    let mut members = entry.as_object().cloned().unwrap_or_default();
    let env = members.remove("env");
    Ok(LocalServerSettings {
        entry: LocalServerEntry {
            server: server.to_string(),
            command: command.to_string(),
            args,
            server_digest: digest.to_string(),
        },
        members,
        env,
    })
}

/// Read an `mcp.server_list` reply: `{"servers": [{server, server_digest,
/// disabled}]}`. Every listed server needs a name, a lowercase SHA-256 hex
/// digest and a boolean `disabled`, and no name may appear twice; otherwise
/// the whole reply is refused rather than partly trusted.
fn parse_server_list(body: &Value) -> Result<Vec<LocalServerListing>, ServerListError> {
    let servers =
        body.get("servers")
            .and_then(Value::as_array)
            .ok_or(ServerListError::Protocol(
                "mcp.server_list reply has no servers list",
            ))?;
    let mut listed =
        servers
            .iter()
            .map(|item| {
                let server = item
                    .get("server")
                    .and_then(Value::as_str)
                    .filter(|server| !server.is_empty())
                    .ok_or(ServerListError::Protocol(
                        "mcp.server_list item has no server name",
                    ))?;
                let server_digest = item
                    .get("server_digest")
                    .and_then(Value::as_str)
                    .filter(|digest| lowercase_sha256_hex(digest))
                    .ok_or(ServerListError::Protocol(
                        "mcp.server_list item has no lowercase sha256 digest",
                    ))?;
                let disabled = item.get("disabled").and_then(Value::as_bool).ok_or(
                    ServerListError::Protocol("mcp.server_list item has no disabled flag"),
                )?;
                Ok(LocalServerListing {
                    server: server.to_string(),
                    server_digest: server_digest.to_string(),
                    disabled,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
    listed.sort_by(|left, right| left.server.cmp(&right.server));
    if listed
        .windows(2)
        .any(|pair| pair[0].server == pair[1].server)
    {
        return Err(ServerListError::Protocol(
            "mcp.server_list names a server twice",
        ));
    }
    Ok(listed)
}

fn lowercase_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn adapter_response(frame: McpRouteFrame) -> TransportResponse {
    match frame {
        // Do not sniff child payloads for refusal fields. The provenance fields
        // are present only in success envelopes, so a body-sniffing consumer
        // would read fields that are absent by design on the refusal path it is
        // trying to detect. The route frame type is the discriminator.
        McpRouteFrame::Error {
            code,
            message,
            detail,
        } => adapter_refusal_response(code, message, detail),
        McpRouteFrame::RpcError {
            served_from,
            observed_at_ms,
            error,
            ..
        } => with_provenance(
            local_rpc_error_response(&error),
            served_from,
            observed_at_ms,
        ),
        McpRouteFrame::Success {
            served_from,
            observed_at_ms,
            payload: result,
            ..
        } => {
            if !result.is_object() {
                tracing::warn!(
                    target: "transport",
                    "local MCP adapter returned an invalid tool response"
                );
                return with_provenance(
                    TransportResponse::unknown_with_error("mcp_protocol_error"),
                    served_from,
                    observed_at_ms,
                );
            }
            if result
                .get("isError")
                .is_some_and(|value| !value.is_boolean())
            {
                return with_provenance(
                    TransportResponse::unknown_with_error("mcp_protocol_error"),
                    served_from,
                    observed_at_ms,
                );
            }
            if result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                log_tool_error(&result);
                return with_provenance(
                    with_local_text(TransportResponse::vendor_error("mcp_tool_error")),
                    served_from,
                    observed_at_ms,
                );
            }
            with_provenance(
                TransportResponse::success(decode_tool_result(result)),
                served_from,
                observed_at_ms,
            )
        }
    }
}

fn with_provenance(
    mut response: TransportResponse,
    served_from: McpRouteServedFrom,
    observed_at_ms: u64,
) -> TransportResponse {
    response.served_from = Some(served_from.as_str().to_string());
    response.observed_at_ms = Some(observed_at_ms);
    response
}

/// Logs an adapter refusal code this transport does not recognize (one outside
/// the fixed list matched in `adapter_refusal_response`).
///
/// The line NAMES the offending code. The adapter's text is not logged, only
/// its length: a local program's text can repeat its environment.
fn log_unknown_code(code: &str, message: &str) {
    tracing::warn!(
        target: "transport",
        adapter_refusal = %crate::text::refusal_echo(code),
        unlogged_text_bytes = message.len(),
        "local MCP adapter sent an unknown refusal code"
    );
}

fn adapter_refusal_response(
    code: String,
    message: String,
    detail: Option<Value>,
) -> TransportResponse {
    let (transmission, retryability) = match code.as_str() {
        "bad_request" | "server_unknown" | "server_disabled" | "initialize_failed" => {
            (TransmissionState::NotSent, Retryability::Terminal)
        }
        // The adapter compares `expect_digest` before it starts or reuses a
        // child, so neither refusal reached the program.
        "server_changed" | "invalid_params" => (TransmissionState::NotSent, Retryability::Terminal),
        // A spawn failure means no child accepted the request, so the call stays
        // not-sent even though retrying after the cooldown may succeed.
        "spawn_failed" => (TransmissionState::NotSent, Retryability::Terminal),
        "child_framing_error" => (TransmissionState::OutcomeUnknown, Retryability::Terminal),
        "call_outcome_unknown" | "child_unresponsive" => {
            (TransmissionState::OutcomeUnknown, Retryability::Terminal)
        }
        "child_capacity" => (TransmissionState::NotSent, Retryability::AutoRetryable),
        // The route vocabulary is closed. A code outside it is an adapter
        // protocol violation, not a new refusal posture for this transport.
        //
        // LOGGED RATHER THAN RETURNED. The caller-facing message is replaced by a
        // fixed phrase (see `sanitize_message`), so naming the offending code in
        // the reply would reach nobody. This arm fires on VERSION SKEW between two
        // independently deployed modules, where the first question is always
        // "which code" — and without it, answering means instrumenting the
        // adapter. Only the length of the adapter's message is logged.
        _ => {
            log_unknown_code(&code, &message);
            return TransportResponse::unknown_with_error("mcp_route_protocol_error");
        }
    };
    let retry_after_ms = (code == "spawn_failed")
        .then(|| {
            detail
                .as_ref()
                .and_then(|detail| detail.get("retry_after_ms"))
                .and_then(Value::as_u64)
        })
        .flatten();
    // The adapter's message can carry file paths or a program's text, which
    // can repeat its environment. The agent gets a fixed text for the closed
    // refusal code, and the operator log gets the code and the message's length.
    log_adapter_refusal(&code, &message);
    with_local_text(TransportResponse {
        transmission,
        retryability,
        response: None,
        error_code: Some(code),
        error_message: None,
        vendor_request_id: None,
        served_from: None,
        observed_at_ms: None,
        retry_after_ms,
        error_signal: None,
        rejected_query: None,
        service_message: None,
        scope_challenge: None,
    })
}

/// Logs a tool result marked `isError`. A local program's error text can
/// repeat its environment, so only its size is logged.
fn log_tool_error(result: &Value) {
    let size = serde_json::to_vec(result).map_or(0, |bytes| bytes.len());
    tracing::warn!(
        target: "transport",
        unlogged_result_bytes = size,
        "local MCP adapter vendor tool error"
    );
}

/// Logs an adapter refusal in the closed route vocabulary: the code and the
/// length of the adapter's message, never its text.
fn log_adapter_refusal(code: &str, message: &str) {
    tracing::warn!(
        target: "transport",
        adapter_refusal = %crate::text::refusal_echo(code),
        unlogged_text_bytes = message.len(),
        "local MCP adapter refused"
    );
}

/// Production route peer backed by the shared subc Rust client. The connection
/// owns a long-lived runtime; synchronous calls wait for tasks on its worker so
/// async module handlers never have to nest runtimes or spawn per-call threads.
pub struct SubcMcpRoutePeer {
    consumer: Arc<subc_client_rs::SubcConsumer>,
    target: subc_protocol::RouteTarget,
    identity: subc_protocol::BindIdentity,
    runtime: Option<Arc<tokio::runtime::Runtime>>,
    /// Whether the adapter advertises [`EXPECT_DIGEST_CAPABILITY`].
    expect_digest: CapabilityCache,
}

/// How long one catalog read of the adapter's capabilities is reused. An
/// adapter upgrade is picked up within this time.
const CAPABILITY_CACHE: std::time::Duration = std::time::Duration::from_secs(60);

/// What the daemon catalog says about `capability` of `module_id`. Only a
/// running module can lack one: a starting one may still be listed with what the
/// version before it declared.
fn catalog_answer(modules: &[CatalogEntry], module_id: &str, capability: &str) -> CapabilityAnswer {
    let present = |entry: &&CatalogEntry| entry.is_present() && entry.module_id == module_id;
    let Some(entry) = modules.iter().find(present) else {
        return CapabilityAnswer::NotThere;
    };
    let advertised = entry
        .capabilities
        .as_ref()
        .is_some_and(|capabilities| capabilities.provides.iter().any(|cap| cap == capability));
    match (advertised, entry.is_running()) {
        (true, _) => CapabilityAnswer::Advertised,
        (false, true) => CapabilityAnswer::NotAdvertised,
        (false, false) => CapabilityAnswer::NotThere,
    }
}

impl Drop for SubcMcpRoutePeer {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            if let Some(owned) = Arc::into_inner(runtime) {
                owned.shutdown_background();
            }
        }
    }
}

impl SubcMcpRoutePeer {
    pub fn connect(
        connection_file: &std::path::Path,
        module_id: impl Into<String>,
        identity: subc_protocol::BindIdentity,
    ) -> Result<Self, McpRouteError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .on_thread_start(crate::thread_protection::protect_runtime_thread)
            .enable_all()
            .build()
            .map(Arc::new)
            .map_err(|_| McpRouteError::Transport)?;
        let connection_file = connection_file.to_path_buf();
        let connected = run_on(&runtime, async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                subc_client_rs::SubcConsumer::connect(
                    &connection_file,
                    subc_client_rs::ConsumerOptions::default(),
                ),
            )
            .await
            .map_err(|_| McpRouteError::NotSent)?
            .map_err(|_| McpRouteError::NotSent)
        });
        let consumer = match connected {
            Ok(consumer) => consumer,
            Err(error) => {
                if let Some(owned) = Arc::into_inner(runtime) {
                    owned.shutdown_background();
                }
                return Err(error);
            }
        };
        Ok(Self {
            consumer: Arc::new(consumer),
            target: subc_protocol::RouteTarget::ManagementSurface {
                module_id: module_id.into(),
            },
            identity,
            runtime: Some(runtime),
            expect_digest: CapabilityCache::default(),
        })
    }
}

impl McpRoutePeer for SubcMcpRoutePeer {
    fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError> {
        let body = serde_json::to_vec(&request).map_err(|_| McpRouteError::NotSent)?;
        let consumer = Arc::clone(&self.consumer);
        let target = self.target.clone();
        let identity = self.identity.clone();
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(McpRouteError::NotSent);
        };
        run_on(runtime, async move {
            match consumer
                .call(
                    target,
                    identity,
                    body,
                    subc_client_rs::CallOptions::default(),
                )
                .await
            {
                Ok(bytes) => decode_success_frame(&bytes),
                Err(subc_client_rs::CallError::NotSent(_)) => Err(McpRouteError::NotSent),
                Err(subc_client_rs::CallError::Module(error)) => Ok(McpRouteFrame::Error {
                    code: error.code,
                    message: error.message,
                    detail: error.detail,
                }),
                Err(_) => Err(McpRouteError::OutcomeUnknown),
            }
        })
    }

    fn expect_digest_support(&self) -> ExpectDigestSupport {
        self.expect_digest.support(std::time::Instant::now(), || {
            let subc_protocol::RouteTarget::ManagementSurface { module_id } = self.target.clone()
            else {
                return None;
            };
            let runtime = self.runtime.as_ref()?;
            let consumer = Arc::clone(&self.consumer);
            run_on(runtime, async move {
                let list = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    consumer.catalog_snapshot(Some(&module_id)),
                )
                .await
                .map_err(|_| McpRouteError::NotSent)?
                .map_err(|_| McpRouteError::NotSent)?;
                Ok(catalog_answer(
                    &list.modules,
                    &module_id,
                    EXPECT_DIGEST_CAPABILITY,
                ))
            })
            .ok()
        })
    }

    fn management(&self, request: Value) -> Result<McpManagementReply, McpRouteError> {
        let body = serde_json::to_vec(&request).map_err(|_| McpRouteError::NotSent)?;
        let consumer = Arc::clone(&self.consumer);
        let target = self.target.clone();
        let identity = self.identity.clone();
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(McpRouteError::NotSent);
        };
        run_on(runtime, async move {
            match consumer
                .call(
                    target,
                    identity,
                    body,
                    subc_client_rs::CallOptions::default(),
                )
                .await
            {
                Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
                    .map(McpManagementReply::Response)
                    .map_err(|_| McpRouteError::Transport),
                Err(subc_client_rs::CallError::NotSent(_)) => Err(McpRouteError::NotSent),
                Err(subc_client_rs::CallError::Module(error)) => Ok(McpManagementReply::Error {
                    code: error.code,
                    message: error.message,
                    detail: error.detail,
                }),
                Err(_) => Err(McpRouteError::OutcomeUnknown),
            }
        })
    }
}

fn decode_success_frame(bytes: &[u8]) -> Result<McpRouteFrame, McpRouteError> {
    let response = serde_json::from_slice::<Value>(bytes).map_err(|_| McpRouteError::Transport)?;
    let served_from = response
        .get("served_from")
        .and_then(Value::as_str)
        .and_then(McpRouteServedFrom::from_wire)
        .ok_or(McpRouteError::Transport)?;
    let observed_at_ms = response
        .get("observed_at_ms")
        .and_then(Value::as_u64)
        .ok_or(McpRouteError::Transport)?;
    let payload = response
        .get("payload")
        .cloned()
        .ok_or(McpRouteError::Transport)?;
    // Optional, and only a hint: a value that is not a number is ignored
    // rather than refusing a served result.
    let spawn_elapsed_ms = response.get("spawn_elapsed_ms").and_then(Value::as_u64);
    // Older adapters omit the discriminator and are read as bare results.
    match response.get("payload_kind").map(Value::as_str) {
        None | Some(Some("result")) => Ok(McpRouteFrame::Success {
            served_from,
            observed_at_ms,
            spawn_elapsed_ms,
            payload,
        }),
        Some(Some("error")) => Ok(McpRouteFrame::RpcError {
            served_from,
            observed_at_ms,
            spawn_elapsed_ms,
            error: payload,
        }),
        _ => Err(McpRouteError::Protocol),
    }
}

fn run_on<F, T>(runtime: &Arc<tokio::runtime::Runtime>, future: F) -> Result<T, McpRouteError>
where
    F: std::future::Future<Output = Result<T, McpRouteError>> + Send + 'static,
    T: Send + 'static,
{
    crate::transport::wait_on_runtime(runtime, future).map_err(|_| McpRouteError::OutcomeUnknown)?
}

#[cfg(test)]
#[path = "mcp_route_entry_tests.rs"]
mod entry_tests;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    use crate::test_scratch::Scratch;

    use super::*;

    #[test]
    fn route_call_bridge_reuses_the_runtime_worker() {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap(),
        );
        let start = std::time::Instant::now();
        let mut threads = std::collections::HashSet::new();
        for _ in 0..20 {
            threads.insert(run_on(&runtime, async { Ok(std::thread::current().id()) }).unwrap());
        }
        println!(
            "20 route calls: elapsed_us={} execution_threads={}",
            start.elapsed().as_micros(),
            threads.len()
        );
        let count = threads.len();
        Arc::into_inner(runtime).unwrap().shutdown_background();
        assert_eq!(
            count, 1,
            "route calls must reuse the runtime worker, not spawn one OS thread per call"
        );
    }

    #[test]
    #[ignore = "diagnostic allocation measurement"]
    fn measure_route_error_diagnostic_serialization() {
        let value = json!({"isError":true, "content":[{"text":"x".repeat(1024 * 1024)}]});
        let start = std::time::Instant::now();
        let serialized = value.to_string();
        println!(
            "full_error_serialization_bytes={} elapsed_us={}",
            serialized.len(),
            start.elapsed().as_micros()
        );
        let start = std::time::Instant::now();
        let bounded = crate::http_support::bounded_json_for_log(&value, 4096);
        println!(
            "bounded_error_serialization_bytes={} elapsed_us={}",
            bounded.len(),
            start.elapsed().as_micros()
        );
        assert!(bounded.len() <= 4096);
    }
    use crate::{
        ingest_value, jcs_sha256, CatalogActionInput, GovernanceEngine, GrantInput, PollCycle,
        Poller, StubCredentialSource, TriggerSubscription, AUTHORITY_POLL, CATALOG_PRINCIPAL,
    };

    type RoutePoller = Poller<StubCredentialSource, McpRouteTransport<StubAdapter>>;
    type RouteEngine = GovernanceEngine<StubCredentialSource, McpRouteTransport<StubAdapter>>;
    type RoutePollerFixture = (RoutePoller, RouteEngine, Scratch, String, Arc<StubAdapter>);

    #[derive(Default)]
    struct StubAdapter {
        responses: Mutex<VecDeque<Result<McpRouteFrame, McpRouteError>>>,
        calls: Mutex<Vec<Value>>,
    }

    impl StubAdapter {
        fn push_success(
            &self,
            served_from: McpRouteServedFrom,
            observed_at_ms: u64,
            payload: Value,
        ) {
            self.responses
                .lock()
                .expect("stub response queue")
                .push_back(Ok(McpRouteFrame::Success {
                    served_from,
                    observed_at_ms,
                    spawn_elapsed_ms: None,
                    payload,
                }));
        }

        fn push_error(&self, code: &str) {
            self.responses
                .lock()
                .expect("stub response queue")
                .push_back(Ok(error_frame(code, None)));
        }
    }

    impl McpRoutePeer for StubAdapter {
        fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError> {
            self.calls.lock().expect("stub call log").push(request);
            self.responses
                .lock()
                .expect("stub response queue")
                .pop_front()
                .unwrap_or(Err(McpRouteError::Transport))
        }
    }

    fn error_frame(code: &str, detail: Option<Value>) -> McpRouteFrame {
        McpRouteFrame::Error {
            code: code.to_string(),
            message: format!("adapter refused {code}"),
            detail,
        }
    }

    fn transport() -> (McpRouteTransport<StubAdapter>, Arc<StubAdapter>) {
        let peer = Arc::new(StubAdapter::default());
        let transport = McpRouteTransport::new(Arc::clone(&peer));
        transport.register_connection(McpRouteConnection::new("local", "fixture-server"));
        (transport, peer)
    }

    #[test]
    fn missing_adapter_is_terminal_not_sent() {
        let peer = Arc::new(StubAdapter::default());
        let transport = McpRouteTransport::new(Arc::clone(&peer));
        let result = transport.dispatch(request(), &ResolvedCredential::anonymous());
        assert_eq!(result.transmission, TransmissionState::NotSent);
        assert_eq!(result.retryability, Retryability::Terminal);
        assert!(peer.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn route_discovery_reads_all_pages_and_rejects_cursor_cycles() {
        for repeat in [false, true] {
            let (transport, peer) = transport();
            peer.push_success(
                McpRouteServedFrom::Live,
                1,
                json!({"tools":[{"name":"first", "inputSchema":{}}], "nextCursor":"next"}),
            );
            let mut page = json!({"tools":[{"name":"second", "inputSchema":{}}]});
            if repeat {
                page["nextCursor"] = json!("next");
            }
            peer.push_success(McpRouteServedFrom::Live, 1, page);
            let actions = transport.discover("local");
            if repeat {
                assert_eq!(actions.unwrap_err(), McpRouteError::Transport);
            } else {
                assert_eq!(
                    actions.unwrap().len(),
                    2,
                    "every tool page must be discovered"
                );
            }
            assert_eq!(
                peer.calls.lock().unwrap()[1]["payload"]["params"]["cursor"],
                "next"
            );
            assert_eq!(
                peer.calls.lock().unwrap().len(),
                2,
                "a cursor cycle must stop before another vendor call"
            );
        }
    }

    #[test]
    fn tool_discovery_stops_after_one_hundred_unique_cursor_pages() {
        let (transport, peer) = transport();
        for page in 0..101 {
            peer.push_success(
                McpRouteServedFrom::Live,
                1,
                json!({"tools":[],"nextCursor":format!("page-{page}")}),
            );
        }
        assert_eq!(
            transport.discover("local").unwrap_err(),
            McpRouteError::Transport
        );
        assert_eq!(
            peer.calls.lock().unwrap().len(),
            100,
            "discovery must stop at the independent 100-page bound"
        );
    }

    fn request() -> TransportRequest {
        TransportRequest {
            request_id: "request".to_string(),
            connection_id: "local".to_string(),
            action: "list_issues".to_string(),
            args: json!({"owner": "cortexkit"}),
            input_schema: None,
            credential_fingerprint: "unused".to_string(),
            consent: crate::transport::DispatchConsent::None,
            vendor_approval: Default::default(),
        }
    }

    #[test]
    fn a_tool_error_names_the_terminal_and_echoes_no_payload() {
        let (transport, peer) = transport();
        peer.push_success(
            McpRouteServedFrom::Live,
            1_710_000_000_000,
            json!({"isError": true, "content": [{
                "type": "text", "text": "ghs_SECRET123 https://example.test/?token=abc"
            }]}),
        );
        let response = transport.dispatch(
            request(),
            &ResolvedCredential::new(b"credential".to_vec(), None, 1),
        );
        assert_eq!(response.error_code.as_deref(), Some("mcp_tool_error"));
        let message = response.error_message.as_deref().expect("agent error text");
        // The log has only the size of the error, so the reply must not send
        // anyone there.
        assert!(message.contains("reported an error"), "{message}");
        assert!(message.contains("in a terminal"), "{message}");
        assert!(!message.contains("log"), "{message}");
        assert!(!message.contains("ghs_SECRET123"), "{message}");
        assert!(!message.contains("?token=abc"), "{message}");
        let line = crate::test_log_capture::capture_logs(|| {
            log_tool_error(&json!({"isError": true, "content": [{
                "type": "text", "text": "ghs_SECRET123 https://example.test/?token=abc"
            }]}))
        });
        assert!(
            line.contains("local MCP adapter vendor tool error unlogged_result_bytes="),
            "{line}"
        );
        assert!(
            !line.contains("ghs_SECRET123") && !line.contains("token"),
            "{line}"
        );
        for flag in [json!("true"), json!(1), Value::Null] {
            peer.push_success(
                McpRouteServedFrom::Live,
                1_710_000_000_000,
                json!({"isError":flag,"content":[]}),
            );
            let malformed = transport.dispatch(request(), &ResolvedCredential::anonymous());
            assert_eq!(
                malformed.transmission,
                TransmissionState::OutcomeUnknown,
                "invalid isError must not become a successful route result"
            );
            assert_eq!(malformed.error_code.as_deref(), Some("mcp_protocol_error"));
        }
    }

    #[test]
    fn route_adapter_uses_the_settled_envelopes_and_surfaces_provenance() {
        let (transport, peer) = transport();
        peer.push_success(
            McpRouteServedFrom::Live,
            1_710_000_000_000,
            json!({"tools": [{
                "name": "list_issues", "inputSchema": {"type": "object"}
            }]}),
        );
        let actions = transport.discover("local").expect("adapter tools/list");
        assert_eq!(actions[0].name, "list_issues");

        // This is a successful MCP payload whose content happens to contain an
        // error-shaped field. It must remain success because its ROUTE FRAME is
        // successful; only ERROR frames represent adapter refusals.
        peer.push_success(
            McpRouteServedFrom::Cache,
            1_710_000_000_123,
            json!({
                "content": [{"type": "text", "text": "{\"issues\":[{\"number\":4}]}"}],
                "error": {"code": "child_capacity"}
            }),
        );
        let response = transport.dispatch(request(), &ResolvedCredential::anonymous());
        assert_eq!(
            response.response.expect("successful call")["issues"][0]["number"],
            4
        );
        assert_eq!(response.served_from.as_deref(), Some("cache"));
        assert_eq!(response.observed_at_ms, Some(1_710_000_000_123));

        let calls = peer.calls.lock().expect("stub call log");
        assert_eq!(
            calls[0],
            json!({
                "server": "fixture-server",
                "op": "tools/list",
                "payload": {"method": "tools/list", "params": {}}
            })
        );
        assert_eq!(
            calls[1],
            json!({
                "server": "fixture-server",
                "op": "tools/call",
                "payload": {
                    "method": "tools/call",
                    "params": {"name": "list_issues", "arguments": {"owner": "cortexkit"}}
                }
            })
        );
    }

    #[test]
    fn success_envelope_parses_optional_spawn_elapsed_ms() {
        for metadata in [
            None,
            Some(json!(4_000)),
            Some(json!(0)),
            Some(json!("not a number")),
            Some(json!({"unexpected": true})),
        ] {
            let mut response = json!({
                "served_from": "live", "observed_at_ms": 1_710_000_000_000u64,
                "payload": {"content": []}
            });
            if let Some(metadata) = metadata {
                response["spawn_elapsed_ms"] = metadata;
            }
            assert!(
                matches!(
                    decode_success_frame(&serde_json::to_vec(&response).unwrap()),
                    Ok(McpRouteFrame::Success { .. })
                ),
                "unused spawn metadata must not refuse success"
            );
        }
    }

    fn assert_refusal_posture(
        code: &str,
        transmission: TransmissionState,
        retryability: Retryability,
    ) {
        let response = adapter_response(error_frame(code, None));
        assert_eq!(response.error_code.as_deref(), Some(code));
        assert_eq!(response.transmission, transmission);
        assert_eq!(response.retryability, retryability);
    }

    #[test]
    fn bad_request_error_frame_is_not_sent_and_terminal() {
        assert_refusal_posture(
            "bad_request",
            TransmissionState::NotSent,
            Retryability::Terminal,
        );
    }

    /// An adapter refusal never relays the adapter's own message to the agent.
    ///
    /// The message can quote a child process's stderr or a local path, and the
    /// reply crosses the facade to an agent. Every refusal code in the closed
    /// vocabulary is checked, since each one builds its reply on the same
    /// path. The operator log line names the code and the message's length
    /// only: a local program's text can repeat its environment.
    #[test]
    fn adapter_refusal_text_reaches_neither_the_agent_nor_the_log() {
        let leaked = "spawn: /Users/someone/.npm/_npx/9f/node_modules/.bin/server: ghs_CANARY";
        for code in [
            "bad_request",
            "server_unknown",
            "server_disabled",
            "initialize_failed",
            "spawn_failed",
            "child_framing_error",
            "call_outcome_unknown",
            "child_unresponsive",
            "child_capacity",
            "server_changed",
            "invalid_params",
        ] {
            let response = adapter_response(McpRouteFrame::Error {
                code: code.to_string(),
                message: leaked.to_string(),
                detail: None,
            });
            assert_eq!(response.error_code.as_deref(), Some(code));
            let text = local_program_text(code).unwrap_or_else(|| panic!("{code} has no text"));
            assert_eq!(
                response.error_message.as_deref(),
                Some(text),
                "{code} relayed adapter text to the agent: {response:?}"
            );
            // The log line below has no diagnostic that a text could promise.
            assert!(!text.contains("log"), "{code}: {text}");
            // "Nothing was sent" may only stand where that is certain.
            assert_eq!(
                text.contains("It isn't known whether"),
                response.transmission == TransmissionState::OutcomeUnknown,
                "{code}: {text}"
            );
            assert!(
                !text.contains("Nothing was sent")
                    || response.transmission == TransmissionState::NotSent,
                "{code}: {text}"
            );
        }
        let line = crate::test_log_capture::capture_logs(|| {
            log_adapter_refusal("spawn_failed", leaked);
        });
        assert!(line.contains("spawn_failed"), "{line}");
        assert!(line.contains(&leaked.len().to_string()), "{line}");
        assert!(
            !line.contains("ghs_CANARY") && !line.contains(".npm"),
            "{line}"
        );
    }

    #[test]
    fn a_programs_rpc_error_is_logged_without_its_text() {
        let leaked = "could not log in with ghs_CANARY";
        let error = json!({"code": -32603, "message": leaked, "data": {"env": leaked}});
        let line = crate::test_log_capture::capture_logs(|| {
            let _ = classify_local_rpc_error(&error);
        });
        assert!(
            line.contains("-32603") && !line.contains("ghs_CANARY"),
            "{line}"
        );
    }

    #[test]
    fn server_unknown_error_frame_is_not_sent_and_terminal() {
        assert_refusal_posture(
            "server_unknown",
            TransmissionState::NotSent,
            Retryability::Terminal,
        );
    }

    #[test]
    fn server_disabled_error_frame_is_not_sent_and_terminal() {
        assert_refusal_posture(
            "server_disabled",
            TransmissionState::NotSent,
            Retryability::Terminal,
        );
    }

    #[test]
    fn spawn_failed_error_frame_is_not_sent_and_terminal() {
        let response = adapter_response(error_frame(
            "spawn_failed",
            Some(json!({"cause": "exec", "retry_after_ms": 60_000})),
        ));
        assert_eq!(response.error_code.as_deref(), Some("spawn_failed"));
        assert_eq!(response.transmission, TransmissionState::NotSent);
        assert_eq!(response.retryability, Retryability::Terminal);
        assert_eq!(response.retry_after_ms, Some(60_000));
    }

    #[test]
    fn spawn_failed_without_a_cooldown_detail_leaves_retry_after_absent() {
        let response = adapter_response(error_frame("spawn_failed", None));
        assert_eq!(response.transmission, TransmissionState::NotSent);
        assert_eq!(response.retry_after_ms, None);
    }

    #[test]
    fn initialize_failed_error_frame_is_provably_not_sent_and_terminal() {
        assert_refusal_posture(
            "initialize_failed",
            TransmissionState::NotSent,
            Retryability::Terminal,
        );
    }

    #[test]
    fn child_framing_error_frame_keeps_the_write_outcome_unknown() {
        assert_refusal_posture(
            "child_framing_error",
            TransmissionState::OutcomeUnknown,
            Retryability::Terminal,
        );
    }

    /// A call written to a child that dies before replying may have produced a
    /// side effect. Treating it as a plain failure would make a caller retry a
    /// request whose outcome is unknowable.
    ///
    /// Mutation-proved: changing this mapping to `TransmissionState::Sent`
    /// fails the transmission assertion below.
    #[test]
    fn call_outcome_unknown_error_frame_stays_outcome_unknown() {
        assert_refusal_posture(
            "call_outcome_unknown",
            TransmissionState::OutcomeUnknown,
            Retryability::Terminal,
        );
    }

    #[test]
    fn child_unresponsive_error_frame_stays_outcome_unknown() {
        assert_refusal_posture(
            "child_unresponsive",
            TransmissionState::OutcomeUnknown,
            Retryability::Terminal,
        );
    }

    /// Capacity is the sole retryable refusal: no child accepted the request,
    /// and the next capacity slot can serve it without any repair.
    ///
    /// Mutation-proved: changing the retryability to terminal fails the
    /// assertion below, which would otherwise suspend a watch on a passing load
    /// spike.
    #[test]
    fn child_capacity_error_frame_is_not_sent_and_retryable() {
        assert_refusal_posture(
            "child_capacity",
            TransmissionState::NotSent,
            Retryability::AutoRetryable,
        );
    }

    /// An unknown refusal code is a protocol failure, AND the refusal names which
    /// code it was.
    ///
    /// The posture assertions below say the transport handled it safely; they say
    /// nothing about whether an operator can act on it. This arm fires on VERSION
    /// SKEW between two independently deployed modules, so "which code" is always
    /// the first question, and reporting only the category leaves answering it to
    /// instrumenting the adapter.
    ///
    /// Mutation-proved: reverting the message to the constant "local MCP adapter
    /// sent an unknown refusal code" fails the naming assertions while every
    /// posture assertion here stays green — which is exactly how the gap survived.
    #[test]
    fn unknown_error_frame_code_is_a_protocol_failure() {
        let response = adapter_response(error_frame("unrecognized_code", None));
        assert_eq!(
            response.error_code.as_deref(),
            Some("mcp_route_protocol_error")
        );
        assert_eq!(response.transmission, TransmissionState::OutcomeUnknown);
        assert_eq!(response.retryability, Retryability::Terminal);

        // The caller-facing message is a fixed phrase by design, so the naming
        // lives on the OPERATOR path. Asserting the log line rather than the
        // reply is the difference between testing what an agent sees and testing
        // what a person diagnosing a version skew can act on.
        let line = crate::test_log_capture::capture_logs(|| {
            log_unknown_code("unrecognized_code", "adapter said why");
        });
        assert!(
            line.contains("unrecognized_code"),
            "the diagnostic must name the code the adapter sent, or diagnosing a \
             version skew means instrumenting the adapter: {line}"
        );
        // The adapter's own words stay out of the log; their length does not.
        assert!(!line.contains("adapter said why"), "{line}");
        assert!(line.contains("unlogged_text_bytes=16"), "{line}");
    }

    fn route_poller_fixture(label: &str) -> RoutePollerFixture {
        // The macOS clock ticks in microseconds, so the counter prevents same-tick test nonce collisions.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let path = Scratch::database(&format!("mcp-route-poller-{label}"));
        let descriptor = StorageDescriptor {
            module_id: "plexus".to_string(),
            storage_namespace: format!("{label}-{unique}"),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        let store = crate::test_scratch::open_store(&descriptor).expect("open test store");
        let principal = "direct";
        let connection_id = "route-connection";
        let action = "read_feed";
        let binding_handle = b"test:route-poller-binding";
        store
            .insert_connection(principal, connection_id, "mock", "pending", &json!({}))
            .expect("insert connection");
        let ticket = store
            .create_binding_ticket(principal, connection_id, binding_handle)
            .expect("issue binding ticket");
        store
            .connect_with_ticket(principal, &ticket.ticket_id)
            .expect("consume binding ticket")
            .expect("connection activates");
        store
            .upsert_manifest(
                CATALOG_PRINCIPAL,
                &ingest_value(json!({
                    "schema_version": 1,
                    "key": "mock",
                    "name": "Mock",
                    "description": "route poller test vendor",
                    "reuse_path": "mcp_direct",
                    "reuse_rationale": "in-process tests",
                    "tier": "S2",
                    "transport": {"kind": "mcp_remote", "url": "https://example.invalid/mcp"},
                    "auth": {"mode": "api_key"},
                    "credential_bindings": [{
                        "ref_role": "api_key",
                        "placement": "header",
                        "key": "Authorization",
                        "prefix": "Bearer ",
                        "required": true
                    }],
                    "resource_filters": {"required": [], "optional": [], "write_enabling": []},
                    "actions_baseline": [{
                        "name": action,
                        "risk": "read",
                        "poll": {"item_kind": "issue", "cursor_kind": "sync_token"}
                    }],
                    "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 30}},
                    "availability": "ga"
                }))
                .expect("manifest"),
            )
            .expect("store manifest");
        let peer = Arc::new(StubAdapter::default());
        let transport = Arc::new(McpRouteTransport::new(Arc::clone(&peer)));
        transport.register_connection(McpRouteConnection::new(connection_id, "fixture-server"));
        let credentials = Arc::new(StubCredentialSource::default());
        credentials.set_success(binding_handle, b"vendor-token".to_vec(), None, 1);
        let engine = GovernanceEngine::new(Arc::new(store), credentials, transport);
        let schema = json!({"type": "object"});
        engine
            .store()
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: connection_id.to_string(),
                principal: principal.to_string(),
                name: action.to_string(),
                title: Some(action.to_string()),
                schema: schema.clone(),
                schema_hash: jcs_sha256(&schema).expect("test JSON is JCS-compatible"),
                risk: "read".to_string(),
                severity: "S2".to_string(),
                ask_first: false,
                status: "active".to_string(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .expect("upsert catalog action");
        let expiry = crate::now_ms() + 3_600_000;
        engine
            .store()
            .insert_grant(&GrantInput {
                grant_id: "route-poll-grant".to_string(),
                principal: principal.to_string(),
                connection_id: connection_id.to_string(),
                grantee_principal: principal.to_string(),
                risk_ceiling: "read".to_string(),
                action_selectors: vec![action.to_string()],
                authority_kind: AUTHORITY_POLL.to_string(),
                expires_at: Some(expiry),
            })
            .expect("insert poll grant");
        let subscription = engine
            .store()
            .subscribe(principal, connection_id, action, 30)
            .expect("subscribe store")
            .expect("subscription accepted");
        (
            Poller::new(engine.clone()),
            engine,
            path,
            subscription.subscription_id,
            peer,
        )
    }

    /// An unknown outcome has no message of its own on the way to the caller, so
    /// the cause has to go beside it.
    #[test]
    fn a_program_that_took_too_long_is_named_as_the_cause() {
        let (_poller, engine, path, _subscription, peer) = route_poller_fixture("too-long");
        engine
            .store()
            .insert_grant(&GrantInput {
                grant_id: "route-invoke-grant".to_string(),
                principal: "direct".to_string(),
                connection_id: "route-connection".to_string(),
                grantee_principal: "direct".to_string(),
                risk_ceiling: "read".to_string(),
                action_selectors: vec!["read_feed".to_string()],
                authority_kind: "invoke".to_string(),
                expires_at: None,
            })
            .expect("insert invoke grant");
        let call = || {
            let reservation = engine
                .authorize(crate::AuthorizationRequest::new(
                    "direct",
                    "route-connection",
                    "read_feed",
                    json!({}),
                ))
                .expect("authorize the read");
            engine.revalidate_and_dispatch(&reservation)
        };
        peer.push_error("child_unresponsive");
        let result = call();
        assert_eq!(result.outcome, crate::TransportOutcome::OutcomeUnknown);
        assert_eq!(
            result.unknown_cause,
            local_program_text("child_unresponsive")
        );
        assert!(result.unknown_cause.is_some());

        peer.push_error("spawn_failed");
        let result = call();
        assert_eq!(result.unknown_cause, None);
        assert_eq!(
            result.outcome,
            crate::TransportOutcome::NotSent {
                code: "spawn_failed".into(),
                message: local_program_text("spawn_failed").unwrap().into(),
            }
        );
        let _ = std::fs::remove_file(path);
    }

    /// A `spawn_failed` refusal means the local MCP adapter could not start
    /// the server process and is waiting out a cooldown; it recovers without
    /// an operator. Five such refusals driven through the real poller must
    /// not count as vendor failures, so the stored failure count stays at
    /// zero and the scheduler's circuit breaker, which suspends a watch after
    /// repeated vendor failures, leaves the watch active.
    #[test]
    fn repeated_spawn_failed_error_frames_leave_the_watch_active() {
        let (poller, engine, path, subscription_id, peer) = route_poller_fixture("spawn-failed");
        for _ in 0..5 {
            peer.push_error("spawn_failed");
        }

        for _ in 0..5 {
            assert_eq!(
                poller.poll_once("direct", &subscription_id),
                PollCycle::Inconclusive {
                    code: "spawn_failed".to_string()
                }
            );
        }

        let stored: TriggerSubscription = engine
            .store()
            .subscription("direct", &subscription_id)
            .expect("read subscription")
            .expect("subscription exists");
        assert_eq!(stored.status, "active");
        assert_eq!(stored.consecutive_vendor_failures, 0);
        let _ = std::fs::remove_file(path);
    }

    /// A successful live reply cannot increase the scheduler's vendor-failure
    /// streak; only a failure is evidence that the vendor is unhealthy.
    ///
    #[test]
    fn live_success_leaves_the_vendor_failure_streak_at_zero() {
        let (poller, engine, path, subscription_id, peer) = route_poller_fixture("slow-spawn");
        peer.push_success(
            McpRouteServedFrom::Live,
            1_710_000_000_000,
            json!({
                "structuredContent": {"items": [], "next_cursor": "after-shed"}
            }),
        );

        assert_eq!(
            poller.poll_once("direct", &subscription_id),
            PollCycle::Completed {
                inserted: 0,
                duplicates: 0
            }
        );
        let stored: TriggerSubscription = engine
            .store()
            .subscription("direct", &subscription_id)
            .expect("read subscription")
            .expect("subscription exists");
        assert_eq!(stored.status, "active");
        assert_eq!(stored.consecutive_vendor_failures, 0);
        let _ = std::fs::remove_file(path);
    }
}
