//! Fence fleet work to the machine holding the corresponding Entorhinal lease.
pub(crate) mod client;
mod clock;
mod gate;
use plexus_core::storage::ConnectorHomeLease;
use plexus_core::{PlexusStore, SubcPrefrontalRoutePeer};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use subc_protocol::ErrorBody;

pub const ROLE: &str = "connector_home";
pub(crate) const GITHUB_WATCH_ROLE: &str = "watch.github";
pub const STATUS_OP: &str = "plexus.admin.connector_home.status";

pub trait RolePeer: Send + Sync {
    fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody>;
}

pub(crate) fn role_reply(value: Value) -> Result<Value, ErrorBody> {
    if let Some(error) = value.get("error") {
        return Err(
            serde_json::from_value(error.clone()).unwrap_or_else(|_| ErrorBody {
                code: "peer_protocol_error".into(),
                message: "entorhinal returned a malformed error".into(),
                detail: None,
            }),
        );
    }
    value.get("result").cloned().ok_or_else(|| ErrorBody {
        code: "peer_protocol_error".into(),
        message: "entorhinal reply omitted result".into(),
        detail: None,
    })
}
impl RolePeer for SubcPrefrontalRoutePeer {
    fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        self.call_service(method, params).and_then(role_reply)
    }
}
struct EntorhinalPeer {
    path: std::path::PathBuf,
    connection: Mutex<Option<SubcPrefrontalRoutePeer>>,
}
impl RolePeer for EntorhinalPeer {
    fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        cached_role_call(
            &self.connection,
            || {
                SubcPrefrontalRoutePeer::connect(
                    &self.path,
                    "entorhinal",
                    subc_protocol::BindIdentity::new("plexus", "module"),
                )
                .map_err(|_| ErrorBody {
                    code: "unavailable".into(),
                    message: "entorhinal route unavailable".into(),
                    detail: None,
                })
                .map(|peer| peer.with_call_timeout(std::time::Duration::from_secs(3)))
            },
            method,
            params,
        )
    }
}

fn cached_role_call<P: RolePeer>(
    connection: &Mutex<Option<P>>,
    connect: impl FnOnce() -> Result<P, ErrorBody>,
    method: &str,
    params: Value,
) -> Result<Value, ErrorBody> {
    let mut connection = connection.lock().unwrap();
    if connection.is_none() {
        *connection = Some(connect()?);
    }
    let reply = RolePeer::call(
        connection.as_ref().expect("connected role peer"),
        method,
        params,
    );
    // A broken daemon route must be replaceable after a restart. Semantic
    // refusals keep the connection; only transport failures require a dial.
    if reply.as_ref().is_err_and(|error| {
        matches!(
            error.code.as_str(),
            "unavailable" | "outcome_unknown" | "timeout" | "transport_error"
        )
    }) {
        *connection = None;
    }
    reply
}
#[cfg(any(test, feature = "test-support"))]
struct Unavailable;
#[cfg(any(test, feature = "test-support"))]
impl RolePeer for Unavailable {
    fn call(&self, _: &str, _: Value) -> Result<Value, ErrorBody> {
        Err(ErrorBody {
            code: "unavailable".into(),
            message: "entorhinal route unavailable".into(),
            detail: None,
        })
    }
}

struct RoleAnswer {
    epoch: u64,
    known: bool,
    held_here: bool,
    held_elsewhere: bool,
    stale: bool,
    holder_name: Option<String>,
    source: Option<String>,
}

impl RoleAnswer {
    fn parse(value: &Value, role: &str) -> Result<Self, ErrorBody> {
        let malformed = || ErrorBody {
            code: "peer_protocol_error".into(),
            message: "entorhinal returned a malformed role.read reply".into(),
            detail: None,
        };
        let text = |key: &str| -> Result<Option<String>, ErrorBody> {
            match value.get(key) {
                Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                _ => Err(malformed()),
            }
        };
        if value.get("role").and_then(Value::as_str) != Some(role) {
            return Err(malformed());
        }
        // Even nullable fields must be present: a partial answer cannot establish ownership.
        text("holder")?;
        Ok(Self {
            epoch: value
                .get("epoch")
                .and_then(Value::as_u64)
                .ok_or_else(malformed)?,
            known: value
                .get("known")
                .and_then(Value::as_bool)
                .ok_or_else(malformed)?,
            held_here: value
                .get("held_here")
                .and_then(Value::as_bool)
                .ok_or_else(malformed)?,
            // Older peers omit this field and cannot confirm a peer hold.
            held_elsewhere: match value.get("held_elsewhere") {
                Some(field) => field.as_bool().ok_or_else(malformed)?,
                None => false,
            },
            stale: value
                .get("stale")
                .and_then(Value::as_bool)
                .ok_or_else(malformed)?,
            holder_name: text("holder_name")?,
            source: text("source")?,
        })
    }

    fn confirmed_in_process(&self) -> bool {
        // Entorhinal marks its cached answers stale whenever it restarts, and clears
        // the mark only after re-reading the role from its synced store. A stale
        // answer may predate another machine taking the role, so it never counts
        // as confirmation.
        !self.stale
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Snapshot {
    state: &'static str,
    held_elsewhere: bool,
    epoch: Option<u64>,
    holder_name: Option<String>,
    code: Option<String>,
    lease_refusal: Option<String>,
    source: Option<String>,
    checked_at: Option<i64>,
}
impl Default for Snapshot {
    fn default() -> Self {
        Self {
            state: "unknown",
            held_elsewhere: false,
            epoch: None,
            holder_name: None,
            code: None,
            lease_refusal: None,
            source: None,
            checked_at: None,
        }
    }
}
impl Snapshot {
    fn status(&self) -> Value {
        json!({"state":self.state, "epoch":self.epoch, "holder_name":self.holder_name, "code":self.code, "source":self.source, "checkedAt":self.checked_at})
    }
}
pub struct ConnectorHome {
    role: &'static str,
    candidate_reason: Mutex<Option<&'static str>>,
    snapshot: Mutex<Snapshot>,
    read_lane: Mutex<()>,
    peer: Arc<dyn RolePeer>,
    gate: Arc<gate::Gate>,
}

pub(crate) struct RoleHealth {
    pub status: Value,
    pub candidate: bool,
    pub refused: bool,
}

impl ConnectorHome {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(peer: Arc<dyn RolePeer>) -> Self {
        Self::with_gate(peer, true, clock::milliseconds)
    }

    fn with_gate(
        peer: Arc<dyn RolePeer>,
        legacy: bool,
        now: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> Self {
        Self {
            role: ROLE,
            candidate_reason: Mutex::new(None),
            snapshot: Mutex::new(Snapshot::default()),
            read_lane: Mutex::new(()),
            peer,
            gate: Arc::new(gate::Gate::new(legacy, now)),
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn unavailable() -> Self {
        Self::new(Arc::new(Unavailable))
    }
    pub fn production(path: &std::path::Path) -> Self {
        Self {
            // Nothing has been checked yet, so this computer can't be a candidate.
            candidate_reason: Mutex::new(Some("github_credentials_unreadable")),
            ..Self::with_gate(
                Arc::new(EntorhinalPeer {
                    path: path.to_owned(),
                    connection: Mutex::new(None),
                }),
                false,
                clock::milliseconds,
            )
        }
    }

    pub(crate) fn github_watch(path: &std::path::Path) -> Self {
        Self {
            role: GITHUB_WATCH_ROLE,
            candidate_reason: Mutex::new(Some("watch_state_unavailable")),
            ..Self::production(path)
        }
    }

    #[cfg(test)]
    pub(crate) fn github_watch_for_test(
        peer: Arc<dyn RolePeer>,
        candidate_reason: Option<&'static str>,
    ) -> Self {
        Self {
            role: GITHUB_WATCH_ROLE,
            candidate_reason: Mutex::new(candidate_reason),
            ..Self::new(peer)
        }
    }
    /// Refresh the operator's role snapshot. This only changes admission on
    /// Entorhinal versions that explicitly decline to serve leases.
    pub fn refresh(&self) -> Result<Value, ErrorBody> {
        // Serialize requests and updates so concurrent readers cannot apply answers out of order.
        let _read = self.read_lane.lock().unwrap();
        let reply = self
            .peer
            .call("role.read", json!({"role":self.role}))
            .and_then(|value| {
                RoleAnswer::parse(&value, self.role)?;
                Ok(value)
            });
        let mut next = self.snapshot.lock().unwrap();
        let before = next.clone();
        match &reply {
            Ok(value) => {
                let answer = RoleAnswer::parse(value, self.role).expect("validated role answer");
                if answer.confirmed_in_process() {
                    next.state = if !answer.known {
                        "unknown"
                    } else if answer.held_here {
                        "held"
                    } else {
                        "not_held"
                    };
                    next.held_elsewhere = answer.held_elsewhere;
                    next.epoch = Some(answer.epoch);
                    next.holder_name = answer.holder_name;
                    next.source = answer.source;
                    next.code = None;
                    next.checked_at = Some(plexus_core::storage::now_ms());
                } else {
                    // Preserve confirmed role state, but a stale hub view no
                    // longer confirms that a peer's lease is live.
                    next.held_elsewhere = false;
                }
            }
            Err(error) if error.code == "claim_integrity_failed" => {
                next.state = "integrity_failed";
                next.held_elsewhere = false;
                next.code = Some(error.code.clone());
                next.checked_at = Some(plexus_core::storage::now_ms());
            }
            Err(_) => {}
        }
        if (
            before.state,
            before.epoch,
            &before.holder_name,
            &before.source,
            &before.code,
        ) != (
            next.state,
            next.epoch,
            &next.holder_name,
            &next.source,
            &next.code,
        ) {
            plexus_core::diag!(info wire: "{}: {} -> {} epoch={:?} holder_name={:?}", self.role, before.state, next.state, next.epoch, next.holder_name);
        }
        self.gate.legacy_decision(next.state == "held");
        reply
    }
    fn enable_legacy(&self) {
        let mut next = self.snapshot.lock().unwrap();
        // While leases decided admission, the stored `role.read` answer only
        // fed status and health. Clear it so the fallback admits nothing until
        // a fresh role read confirms this machine holds the role.
        *next = Snapshot::default();
        self.gate.enable_legacy(false);
    }
    pub(crate) fn refresh_legacy(&self) {
        if self.gate.legacy() {
            let _ = self.refresh();
        }
    }
    pub(crate) fn decisions(&self) -> tokio::sync::watch::Receiver<bool> {
        let _ = self.held();
        self.gate.decisions()
    }
    pub fn held(&self) -> bool {
        if self.gate.legacy() {
            self.snapshot.lock().unwrap().state == "held"
        } else {
            self.gate.held()
        }
    }
    pub fn status(&self) -> Value {
        self.snapshot.lock().unwrap().status()
    }
    pub(crate) fn health_status(&self) -> Value {
        self.health_snapshot().status
    }

    pub(crate) fn health_snapshot(&self) -> RoleHealth {
        let snapshot = self.snapshot.lock().unwrap();
        let reason = *self.candidate_reason.lock().unwrap();
        let candidate = reason.is_none();
        let mut status = snapshot.status();
        status["held_elsewhere"] = json!(snapshot.held_elsewhere);
        status["lease"] = self.gate.status();
        status["candidate"] = json!(candidate);
        status["candidateReason"] = json!(reason);
        if self.role == GITHUB_WATCH_ROLE {
            if let Some(code) = &snapshot.lease_refusal {
                status["state"] = json!("not_held");
                status["code"] = json!(code);
            } else if status["lease"]["holding"] == true {
                status["state"] = json!("held");
            }
        }
        RoleHealth {
            status,
            candidate,
            refused: snapshot.lease_refusal.is_some(),
        }
    }

    pub(crate) fn refusal_status(&self) -> Value {
        let mut status = self.status();
        if !self.gate.legacy() {
            status["state"] = json!(self.gate.refusal_state());
        }
        status
    }

    pub(crate) fn begin_act(&self) -> Result<Option<(gate::Permit, std::time::Duration)>, ()> {
        if self.gate.legacy() {
            return self.held().then_some(None).ok_or(());
        }
        self.gate.begin().map(Some).ok_or(())
    }

    /// The leg gate every vendor transport asks before it sends. A leg on a
    /// connection that needs no connector-home lease (see
    /// [`PlexusStore::vendor_connector_home_lease`]) goes out without a permit or a
    /// timeout clamp; every other leg needs a live lease.
    pub(crate) fn vendor_gate(
        self: &Arc<Self>,
        store: Arc<PlexusStore>,
        watcher: Arc<Self>,
    ) -> plexus_core::transport::VendorLegGate {
        let home = self.clone();
        plexus_core::transport::VendorLegGate::new(move |connection_id| {
            use plexus_core::transport::{github_watch_leg, GithubWatchLeg};
            let gate = match github_watch_leg(connection_id) {
                Some(GithubWatchLeg::Bootstrap) => return Ok(None),
                Some(GithubWatchLeg::Watching) => &watcher,
                None if !dispatch_lease(&store, connection_id).required() => return Ok(None),
                None => &home,
            };
            gate.begin_act()
                .map(|admission| {
                    admission
                        .map(|(permit, remaining)| (Box::new(permit) as Box<dyn Send>, remaining))
                })
                .map_err(|()| format!("connector home not held: {}", gate.refusal_status()))
        })
    }

    /// Whether this machine may act on `connection_id` now: always for a
    /// connection that needs no connector-home lease, otherwise only while
    /// the lease is held.
    pub(crate) fn admits(&self, store: &PlexusStore, connection_id: &str) -> bool {
        !store.connector_home_lease(connection_id).required() || self.held()
    }

    /// The tool refusal for an act classified as `lease`, or `None` when it may run.
    pub(crate) fn refusal_for(&self, lease: ConnectorHomeLease) -> Option<Value> {
        if lease.required() {
            self.refusal()
        } else {
            None
        }
    }

    /// The governance guard for this machine: an act on a connection that
    /// needs the lease is refused with the refusal state while it is not held.
    pub(crate) fn governance_guard(
        self: &Arc<Self>,
        store: Arc<PlexusStore>,
    ) -> plexus_core::governance::ConnectorHomeGuard {
        let home = self.clone();
        Arc::new(move |connection_id: &str| {
            (dispatch_lease(&store, connection_id).required() && !home.held())
                .then(|| home.refusal_status())
        })
    }

    pub(crate) fn watching_governance_guard(
        self: &Arc<Self>,
        store: Arc<PlexusStore>,
        watcher: Arc<Self>,
    ) -> plexus_core::governance::ConnectorHomeGuard {
        let usual = self.governance_guard(store);
        Arc::new(move |connection_id| {
            use plexus_core::transport::{github_watch_leg, GithubWatchLeg};
            if github_watch_leg(connection_id) == Some(GithubWatchLeg::Watching) {
                (!watcher.held()).then(|| watcher.refusal_status())
            } else {
                usual(connection_id)
            }
        })
    }

    pub fn refusal(&self) -> Option<Value> {
        if self.held() {
            return None;
        }
        Some(self.effect_refusal())
    }
    pub(crate) fn effect_refusal(&self) -> Value {
        let state = json!({"state":self.refusal_status()["state"]});
        json!({"error":{"code":"connector_home_not_held", "message":format!("connector home not held: {state}"), "connectorHome":state, "transmission":"not_sent"}})
    }
    /// Answer the operator's status request with a fresh role read, the lease,
    /// and `admitted`: whether plexus would send an outside effect right now.
    /// The role read alone can say `held` while plexus still refuses (no lease
    /// notice acknowledged yet, or a lease that lapsed), so `admitted` is the
    /// field that answers "is plexus acting". `candidate` says whether this
    /// computer asks for the lease at all, and `candidateReason` why it doesn't.
    pub fn live_status(&self) -> Value {
        let live = self.refresh();
        let mut status = self.status();
        status["lease"] = self.gate.status();
        status["admitted"] = json!(self.held());
        let reason = *self.candidate_reason.lock().unwrap();
        status["candidate"] = json!(reason.is_none());
        status["candidateReason"] = json!(reason);
        match live {
            Ok(role) => json!({"result":{"role":role, "connectorHome":status}}),
            Err(error) => json!({"error":error,"connectorHome":status}),
        }
    }
    /// Development and test helper that admits connector effects; production never calls it.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_admitted() -> Self {
        let home = Self::unavailable();
        *home.snapshot.lock().unwrap() = Snapshot {
            state: "held",
            epoch: Some(1),
            ..Snapshot::default()
        };
        home.gate.legacy_decision(true);
        home
    }
}
/// Whether calls to one tool have an effect outside this store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolEffect {
    /// Every call reaches outside the store.
    Always,
    /// Only the listed ops reach outside the store.
    Ops(&'static [&'static str]),
    /// Every call except the listed store-only actions reaches outside.
    Except(&'static [&'static str]),
    /// No call reaches outside the store.
    Never,
}

/// Which connection a tool call acts on, for tools whose lease is decided by
/// that connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActConnection {
    /// `invoke op=call` names it in `connection`.
    InvokeArgument,
    /// The stored request named by `request_id`.
    Request,
    /// The connection the binding ticket `ticket_id` completes.
    Ticket,
    /// The call held under `arguments.call_key` by `carrier` (or the caller).
    WithdrawnCall,
}

/// Whether a tool's outside effects need the connector-home lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolLease {
    /// Operator connections and legacy paired bot work.
    Required,
    /// Search through this computer's own provider connections.
    NotNeeded,
    /// Decided by the connection the call acts on; one that cannot be found
    /// needs the lease.
    ByConnection(ActConnection),
}

/// The decision for every tool served on the tool route. An effect is a
/// vendor call (including public search backends), a phone consent card filed
/// or withdrawn through prefrontal, or an approved request executed. The
/// lease column says whether the effect waits for this machine to hold the
/// connector home. Named plugin tools are not listed: a call to one is
/// decided by the plugin's connection.
///
/// A tool missing from this table requires the gate as a safe fallback. A test
/// also requires every advertised tool to have an entry so adding a tool forces
/// an explicit effect decision.
pub const TOOL_EFFECTS: &[(&str, ToolEffect, ToolLease)] = &[
    (
        "invoke",
        ToolEffect::Always,
        ToolLease::ByConnection(ActConnection::InvokeArgument),
    ),
    ("web_search", ToolEffect::Always, ToolLease::NotNeeded),
    // Calls grep.app, a public backend outside this machine.
    (
        crate::manifest::CODE_SEARCH_TOOL,
        ToolEffect::Always,
        ToolLease::NotNeeded,
    ),
    // Both bindings.read and bindings.read_for_agent only inspect the store.
    (
        "github",
        ToolEffect::Ops(&["bot_request"]),
        ToolLease::Required,
    ),
    (
        "github_read",
        ToolEffect::Except(&["github.bindings.list"]),
        ToolLease::Required,
    ),
    // Every call posts a reaction on GitHub as the agent's bot.
    ("github_react", ToolEffect::Always, ToolLease::Required),
    // A flow can request a fleet watch from any computer. Only the two
    // authorized bootstrap reads run on the submitting computer.
    ("github_watch", ToolEffect::Always, ToolLease::NotNeeded),
    (
        "connections",
        ToolEffect::Ops(&["connect"]),
        ToolLease::ByConnection(ActConnection::Ticket),
    ),
    (
        "requests",
        ToolEffect::Ops(&["approve", "deny"]),
        ToolLease::ByConnection(ActConnection::Request),
    ),
    (
        "tool.withdraw",
        ToolEffect::Always,
        ToolLease::ByConnection(ActConnection::WithdrawnCall),
    ),
    ("catalog", ToolEffect::Never, ToolLease::NotNeeded),
    ("events", ToolEffect::Never, ToolLease::NotNeeded),
    ("events_get", ToolEffect::Never, ToolLease::NotNeeded),
];

thread_local! {
    static LOCAL_BOT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Exempt the confirmed resident-bot dispatch on this blocking thread only.
/// Setup, legacy paired calls and scheduler polls keep their existing fences.
pub(crate) fn with_local_bot<T>(call: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            LOCAL_BOT.set(self.0);
        }
    }
    let _reset = Reset(LOCAL_BOT.replace(true));
    call()
}

fn dispatch_lease(store: &PlexusStore, connection_id: &str) -> ConnectorHomeLease {
    if LOCAL_BOT.get() {
        store.vendor_connector_home_lease(connection_id)
    } else {
        store.connector_home_lease(connection_id)
    }
}

/// Whether this tool call has an effect outside this store; see [`TOOL_EFFECTS`].
/// `op` is the operation, or the action for `github_read`.
pub fn tool_effect(name: &str, op: Option<&str>) -> bool {
    match TOOL_EFFECTS
        .iter()
        .find(|(tool, _, _)| *tool == name)
        .map(|(_, effect, _)| *effect)
    {
        Some(ToolEffect::Always) => true,
        Some(ToolEffect::Ops(ops)) => op.is_some_and(|op| ops.contains(&op)),
        Some(ToolEffect::Except(ops)) => !op.is_some_and(|op| ops.contains(&op)),
        Some(ToolEffect::Never) => false,
        None => true,
    }
}

/// A tool call, as the connector-home check needs to see it.
pub(crate) struct ToolAct<'a> {
    pub name: &'a str,
    /// The operation, or the action for `github_read`.
    pub op: Option<&'a str>,
    pub arguments: &'a serde_json::Map<String, Value>,
    pub principal: &'a str,
    /// The connection of a named plugin tool, when the call is one.
    pub plugin_connection: Option<&'a str>,
}

/// The `connector_home_not_held` refusal for a tool call whose outside
/// effect needs the lease this machine lacks, or `None` when it may run.
/// A named plugin tool is decided by its connection; any other tool by its
/// [`TOOL_EFFECTS`] entry. A tool missing from the table, or a connection
/// that cannot be found, needs the lease.
pub(crate) fn tool_call_refusal(
    home: &ConnectorHome,
    store: &PlexusStore,
    act: &ToolAct<'_>,
) -> Option<Value> {
    if !tool_effect(act.name, act.op) {
        return None;
    }
    if let Some(connection_id) = act.plugin_connection {
        return home.refusal_for(store.connector_home_lease(connection_id));
    }
    let lease = TOOL_EFFECTS
        .iter()
        .find(|(tool, _, _)| *tool == act.name)
        .map_or(ToolLease::Required, |(_, _, lease)| *lease);
    let text = |field: &str| act.arguments.get(field).and_then(Value::as_str);
    let lease = match lease {
        ToolLease::Required => ConnectorHomeLease::Required,
        ToolLease::NotNeeded => ConnectorHomeLease::NotNeeded,
        ToolLease::ByConnection(ActConnection::InvokeArgument) => text("connection")
            .map_or(ConnectorHomeLease::Required, |connection| {
                store.vendor_connector_home_lease(connection)
            }),
        ToolLease::ByConnection(ActConnection::Request) => text("request_id")
            .map_or(ConnectorHomeLease::Required, |request_id| {
                store.request_connector_home_lease(act.principal, request_id)
            }),
        ToolLease::ByConnection(ActConnection::Ticket) => text("ticket_id")
            .map_or(ConnectorHomeLease::Required, |ticket_id| {
                store.ticket_connector_home_lease(act.principal, ticket_id)
            }),
        ToolLease::ByConnection(ActConnection::WithdrawnCall) => {
            text("call_key").map_or(ConnectorHomeLease::Required, |call_key| {
                let carrier = text("carrier").unwrap_or(act.principal);
                store.keyed_request_connector_home_lease(carrier, call_key)
            })
        }
    };
    home.refusal_for(lease)
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Peer(Arc<AtomicUsize>);
    impl RolePeer for Peer {
        fn call(&self, _: &str, _: Value) -> Result<Value, ErrorBody> {
            match self.0.load(Ordering::SeqCst) {
                0 => Ok(json!({})),
                1 => Err(ErrorBody {
                    code: "claim_integrity_failed".into(),
                    message: "refused".into(),
                    detail: None,
                }),
                _ => Err(ErrorBody {
                    code: "unavailable".into(),
                    message: "disconnected".into(),
                    detail: None,
                }),
            }
        }
    }

    #[test]
    fn role_route_is_reused_until_a_transport_failure() {
        let connections = AtomicUsize::new(0);
        let state = Arc::new(AtomicUsize::new(0));
        let connection = Mutex::new(None);
        let call = || {
            cached_role_call(
                &connection,
                || {
                    connections.fetch_add(1, Ordering::SeqCst);
                    Ok(Peer(state.clone()))
                },
                "role.read",
                json!({}),
            )
        };
        call().unwrap();
        call().unwrap();
        state.store(1, Ordering::SeqCst);
        assert!(call().is_err());
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        state.store(2, Ordering::SeqCst);
        assert!(call().is_err());
        state.store(0, Ordering::SeqCst);
        call().unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }
}
