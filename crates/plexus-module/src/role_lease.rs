//! Limit GitHub watching to the one computer that holds Entorhinal's
//! `watch.github` lease.
pub(crate) mod client;
mod clock;
mod gate;
use plexus_core::SubcPrefrontalRoutePeer;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use subc_protocol::ErrorBody;

pub(crate) const GITHUB_WATCH_ROLE: &str = "watch.github";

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
    holder: Option<String>,
    holder_name: Option<String>,
    source: Option<String>,
}

impl RoleAnswer {
    fn parse(value: &Value) -> Result<Self, ErrorBody> {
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
        if value.get("role").and_then(Value::as_str) != Some(GITHUB_WATCH_ROLE) {
            return Err(malformed());
        }
        // Even nullable fields must be present: a partial answer cannot establish ownership.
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
            holder: text("holder")?,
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
    holder: Option<String>,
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
            holder: None,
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
pub struct RoleLease {
    /// Why this computer doesn't ask for the role; `None` while it does.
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
    pub watcher: Option<plexus_core::causes::Thing>,
}

impl RoleLease {
    /// A role whose `peer` decides admission through `role.read`, so a test can
    /// give and take it without serving a lease stream.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(peer: Arc<dyn RolePeer>) -> Self {
        Self::with_gate(peer, true, clock::milliseconds, None)
    }

    fn with_gate(
        peer: Arc<dyn RolePeer>,
        role_read_admits: bool,
        now: impl Fn() -> Option<u64> + Send + Sync + 'static,
        candidate_reason: Option<&'static str>,
    ) -> Self {
        Self {
            candidate_reason: Mutex::new(candidate_reason),
            snapshot: Mutex::new(Snapshot::default()),
            read_lane: Mutex::new(()),
            peer,
            gate: Arc::new(gate::Gate::new(role_read_admits, now)),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn unavailable() -> Self {
        Self::new(Arc::new(Unavailable))
    }

    pub fn production(path: &std::path::Path) -> Self {
        Self::with_gate(
            Arc::new(EntorhinalPeer {
                path: path.to_owned(),
                connection: Mutex::new(None),
            }),
            false,
            clock::milliseconds,
            // Nothing has been checked yet, so this computer can't be a candidate.
            Some("watch_state_unavailable"),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        peer: Arc<dyn RolePeer>,
        candidate_reason: Option<&'static str>,
    ) -> Self {
        Self::with_gate(peer, true, clock::milliseconds, candidate_reason)
    }

    /// Refresh the role snapshot that status and health show. Only the lease
    /// decides admission.
    pub fn refresh(&self) -> Result<Value, ErrorBody> {
        // Serialize requests and updates so concurrent readers cannot apply answers out of order.
        let _read = self.read_lane.lock().unwrap();
        let reply = self
            .peer
            .call("role.read", json!({"role":GITHUB_WATCH_ROLE}))
            .and_then(|value| {
                RoleAnswer::parse(&value)?;
                Ok(value)
            });
        let mut next = self.snapshot.lock().unwrap();
        let before = next.clone();
        match &reply {
            Ok(value) => {
                let answer = RoleAnswer::parse(value).expect("validated role answer");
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
                    next.holder = answer.holder;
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
            tracing::info!(
                target: "wire",
                previous_state = before.state,
                state = next.state,
                epoch = next.epoch,
                holder_name = next.holder_name,
                "watch.github state changed"
            );
        }
        self.gate.decide_by_role_read(next.state == "held");
        reply
    }
    pub(crate) fn decisions(&self) -> tokio::sync::watch::Receiver<bool> {
        let _ = self.held();
        self.gate.decisions()
    }
    pub fn held(&self) -> bool {
        if self.gate.role_read_admits() {
            self.snapshot.lock().unwrap().state == "held"
        } else {
            self.gate.held()
        }
    }
    /// Whether another computer is confirmed to watch GitHub now.
    pub(crate) fn held_elsewhere(&self) -> bool {
        !self.held() && self.snapshot.lock().unwrap().held_elsewhere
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
        if let Some(code) = &snapshot.lease_refusal {
            status["state"] = json!("not_held");
            status["code"] = json!(code);
        } else if status["lease"]["holding"] == true {
            status["state"] = json!("held");
        }
        RoleHealth {
            status,
            candidate,
            refused: snapshot.lease_refusal.is_some(),
            watcher: snapshot
                .holder
                .as_ref()
                .map(|id| plexus_core::causes::Thing {
                    id: id.clone(),
                    name: snapshot.holder_name.clone(),
                }),
        }
    }

    pub(crate) fn refusal_status(&self) -> Value {
        let mut status = self.status();
        if !self.gate.role_read_admits() {
            status["state"] = json!(self.gate.refusal_state());
        }
        status
    }

    pub(crate) fn begin_act(&self) -> Result<Option<(gate::Permit, std::time::Duration)>, ()> {
        if self.gate.role_read_admits() {
            return self.held().then_some(None).ok_or(());
        }
        self.gate.begin().map(Some).ok_or(())
    }

    /// The leg gate every vendor transport asks before it sends. A GitHub watch
    /// leg needs a live lease, and its timeout shrinks to the time left on it.
    /// Every other leg uses this computer's own store and sign-in, so it goes
    /// out without a permit and keeps its own timeout.
    pub(crate) fn vendor_gate(self: &Arc<Self>) -> plexus_core::transport::VendorLegGate {
        use plexus_core::transport::{github_watch_leg, GithubWatchLeg, VendorLegGate};
        let watcher = self.clone();
        VendorLegGate::new(move |connection_id| {
            if github_watch_leg(connection_id) != Some(GithubWatchLeg::Watching) {
                return Ok(None);
            }
            watcher
                .begin_act()
                .map(|admission| {
                    admission
                        .map(|(permit, remaining)| (Box::new(permit) as Box<dyn Send>, remaining))
                })
                .map_err(|()| format!("GitHub watch role not held: {}", watcher.refusal_status()))
        })
    }

    /// The governance guard: a GitHub watch call is refused while this computer
    /// doesn't hold the role.
    pub(crate) fn dispatch_guard(self: &Arc<Self>) -> plexus_core::governance::DispatchGuard {
        use plexus_core::transport::{github_watch_leg, GithubWatchLeg};
        let watcher = self.clone();
        Arc::new(move |connection_id| {
            (github_watch_leg(connection_id) == Some(GithubWatchLeg::Watching) && !watcher.held())
                .then(|| plexus_core::Denial::GithubWatchNotHeld {
                    state: watcher.refusal_status(),
                })
        })
    }

    /// Test helper that holds a real lease until `now` reaches `until_ms`.
    #[cfg(test)]
    pub(crate) fn test_leased(
        now: impl Fn() -> Option<u64> + Send + Sync + 'static,
        until_ms: u64,
    ) -> Self {
        let role = Self::with_gate(Arc::new(Unavailable), false, now, None);
        let notice: gate::Notice = serde_json::from_value(json!({
            "seq": 1, "gen": 1, "holding": true, "issued_at_ms": 0, "valid_for_ms": until_ms
        }))
        .unwrap();
        role.gate.receive(notice);
        role.gate.confirm(notice);
        role
    }
    /// Test helper that holds the role; production never calls it.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_admitted() -> Self {
        let home = Self::unavailable();
        *home.snapshot.lock().unwrap() = Snapshot {
            state: "held",
            epoch: Some(1),
            ..Snapshot::default()
        };
        home.gate.decide_by_role_read(true);
        home
    }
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
