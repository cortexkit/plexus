use super::{role_reply, RoleLease, GITHUB_WATCH_ROLE};
use crate::blocking_section;
use crate::relay_key::{self, SignIn};
use futures_util::future::BoxFuture;
use plexus_core::credentials::{vault_start, CredentialError, PermanentCredentialError};
use plexus_core::PlexusStore;
use serde_json::{json, Value};
use std::{future, path::Path, sync::Arc, time::Duration};
use subc_client_rs::{
    CallError, CallOptions, SubcConsumer, SubscribeOptions, Subscription, SubscriptionEnd,
};
use subc_protocol::{error_codes, BindIdentity, ErrorBody, RouteTarget};
use tokio::sync::mpsc;
use tokio::time::Instant;

#[cfg(test)]
pub(crate) mod tests;

const CALL_BOUND: Duration = Duration::from_secs(3);
const RETRY: Duration = Duration::from_secs(3);
const CHECK_DEADLINE: Duration = Duration::from_millis(200);
const CHECK_CANDIDATE: Duration = Duration::from_secs(30);
type Reply<'a> = BoxFuture<'a, Result<Value, ErrorBody>>;

fn request_bytes(method: &str, params: Value) -> Vec<u8> {
    json!({"method": method, "params": params})
        .to_string()
        .into_bytes()
}

fn failure(code: &str, message: &str) -> ErrorBody {
    ErrorBody {
        code: code.into(),
        message: message.into(),
        detail: None,
    }
}

fn malformed() -> ErrorBody {
    failure(
        "peer_protocol_error",
        "entorhinal sent an invalid role lease reply",
    )
}

fn unavailable() -> ErrorBody {
    failure("unavailable", "entorhinal role lease route unavailable")
}

enum Exit {
    Stopped,
    Ended(ErrorBody),
    Refused(ErrorBody),
}

// If the daemon stops the task before it can run its close path, dropping the
// consumer releases the route and this guard still invalidates local admission.
struct Disconnect<'a>(&'a RoleLease);
impl Drop for Disconnect<'_> {
    fn drop(&mut self) {
        self.0.gate.disconnect();
    }
}

/// What the vault has for watching GitHub.
#[derive(Debug, PartialEq, Eq)]
enum GithubKeys {
    Complete,
    /// The person's own key isn't there.
    NoOperatorKey,
    /// It is there, but the person has to sign in again. GitHub's keys end
    /// after a year.
    OperatorKeyRefused,
    /// The key is there, but a relay sign-in that this computer needs beside
    /// it isn't.
    NoRelay,
}

/// `relays` says whether the webhook relay keys count as well.
fn github_keys(
    credentials: &dyn plexus_core::CredentialSource,
    relays: bool,
) -> Result<GithubKeys, Unread> {
    let mut unread = match github_key(credentials, OPERATOR_GITHUB) {
        Ok(KeyState::Usable) => false,
        Ok(KeyState::Refused) => return Ok(GithubKeys::OperatorKeyRefused),
        Ok(KeyState::Missing) => return Ok(GithubKeys::NoOperatorKey),
        Err(Unread) => true,
    };
    let relay_keys: &[SignIn] = if relays { &SignIn::ALL } else { &[] };
    for sign_in in relay_keys {
        match relay_key_state(credentials, *sign_in) {
            Ok(KeyState::Usable) => {}
            Ok(_) => return Ok(GithubKeys::NoRelay),
            Err(Unread) => unread = true,
        }
    }
    if unread {
        Err(Unread)
    } else {
        Ok(GithubKeys::Complete)
    }
}

/// Whether a computer without a key that works may take the role for
/// CortexKit's GitHub app alone. The relay's sign-in is enough for that.
///
/// Where the key is missing, that doesn't count while one of the person's
/// computers polls something: this one couldn't go on with it, and would take
/// the watching away from the computer that has the key. Where the key is there
/// but refused, no computer can poll with it, because the vault gives all of
/// them the same record, and the app's notices must not end with it. Known
/// limit: if two computers hold different keys under this name, the one with
/// the refused key can take the role from the one whose key works.
fn app_alone(
    credentials: &dyn plexus_core::CredentialSource,
    store: &PlexusStore,
    key_refused: bool,
) -> Result<(), Ineligible> {
    if !key_refused {
        match store.github_watches_need_key(plexus_core::now_ms()) {
            Ok(false) => {}
            Ok(true) => return Err(Ineligible::definite("github_keys_unavailable")),
            Err(_) => return Err(Ineligible::unread("watch_state_unreadable")),
        }
    }
    match relay_key_state(credentials, SignIn::PublicApp) {
        Ok(KeyState::Usable) => Ok(()),
        Ok(_) => Err(Ineligible::definite("github_keys_unavailable")),
        Err(Unread) => Err(Ineligible::unread("github_keys_unreadable")),
    }
}

pub(crate) async fn run_github_watch(
    role: Arc<RoleLease>,
    store: Arc<PlexusStore>,
    connection_file: &Path,
    stop: mpsc::Receiver<()>,
    credentials: Arc<dyn plexus_core::CredentialSource>,
    ready: tokio::sync::watch::Receiver<bool>,
) {
    let overview = store.subscribe_connections_overview();
    run_role(
        role,
        store,
        connection_file,
        stop,
        Eligibility {
            credentials,
            ready,
            refused: Default::default(),
            overview,
            checked_structure: 0,
            unread: false,
            started: Instant::now(),
        },
    )
    .await;
}

/// Which computers may take the role. A computer that isn't eligible doesn't
/// open the lease route, so Entorhinal never gives it the role.
struct Eligibility {
    credentials: Arc<dyn plexus_core::CredentialSource>,
    ready: tokio::sync::watch::Receiver<bool>,
    refused: std::collections::BTreeSet<String>,
    overview: tokio::sync::watch::Receiver<plexus_core::storage::OverviewChanges>,
    checked_structure: u64,
    unread: bool,
    started: Instant,
}

impl Eligibility {
    async fn check(&mut self, store: &Arc<PlexusStore>) -> Option<Ineligible> {
        let result = self.reason(store).await;
        self.unread = result.as_ref().is_some_and(|found| found.unread);
        result
    }

    async fn reason(&mut self, store: &Arc<PlexusStore>) -> Option<Ineligible> {
        // Record the generation before reading authority so a commit during the
        // check still wakes the next pass.
        self.checked_structure = self.overview.borrow().structure;
        if !*self.ready.borrow() {
            return Some(Ineligible::definite("watch_state_unavailable"));
        }
        let credentials = self.credentials.clone();
        let store = store.clone();
        let settling = self.settling();
        let authority = tokio::task::spawn_blocking(move || {
            // Where the person's own key brought the watching, polling alone is
            // the normal way, and webhooks are an extra that not everybody
            // sets up. Elsewhere a computer without the relay keys would take
            // over work that it does worse than the one it takes it from.
            let relays = match store.github_key_connections() {
                Ok(connections) => connections.is_empty(),
                Err(_) => return Err(Ineligible::unread("watch_state_unreadable")),
            };
            let keys_unread = match github_keys(credentials.as_ref(), relays) {
                Ok(GithubKeys::Complete) => None,
                // Nothing can be polled, so the connections and grants that
                // polling needs don't matter.
                Ok(GithubKeys::NoOperatorKey) if !settling => {
                    return app_alone(credentials.as_ref(), &store, false)
                        .map(|()| (Default::default(), None))
                }
                Ok(GithubKeys::OperatorKeyRefused) => {
                    return app_alone(credentials.as_ref(), &store, true)
                        .map(|()| (Default::default(), None))
                }
                Ok(GithubKeys::NoOperatorKey | GithubKeys::NoRelay) => {
                    return Err(Ineligible::definite("github_keys_unavailable"))
                }
                Err(Unread) => Some(Ineligible::unread("github_keys_unreadable")),
            };
            // Even when the vault gives no answer, a missing connection or
            // grant is a reason to stop watching.
            match store.github_watch_authority(plexus_core::now_ms()) {
                Ok(authority) => Ok((authority, keys_unread)),
                Err(_) => Err(keys_unread.unwrap_or(Ineligible::unread("watch_state_unreadable"))),
            }
        })
        .await
        .unwrap_or(Err(Ineligible::unread("watch_state_unreadable")));
        let result = match authority {
            Ok((authority, keys_unread)) => {
                for id in authority.missing_grants.difference(&self.refused) {
                    tracing::warn!(
                        target: "scheduler",
                        connection = %id,
                        "GitHub watching refused locally: required poll grant is missing"
                    );
                }
                self.refused = authority.missing_grants;
                if authority.missing_connection {
                    Some(Ineligible::definite("github_connection_unavailable"))
                } else if !self.refused.is_empty() {
                    Some(Ineligible::definite("github_poll_grant_missing"))
                } else {
                    keys_unread
                }
            }
            Err(ineligible) => Some(ineligible),
        };
        if !*self.ready.borrow() && result.as_ref().is_none_or(|found| found.unread) {
            Some(Ineligible::definite("watch_state_unavailable"))
        } else {
            result
        }
    }

    /// Right after a start a missing key can also mean that the vault doesn't
    /// know this module yet.
    fn settling(&self) -> bool {
        vault_start::next_check(self.started.elapsed()).is_some()
    }

    async fn next_check(&mut self) {
        let wait = if self.unread || self.settling() {
            RETRY
        } else {
            CHECK_CANDIDATE
        };
        tokio::select! {
            _ = self.ready.changed() => {},
            _ = self.overview.wait_for(|signal| signal.structure != self.checked_structure) => {},
            _ = tokio::time::sleep(wait) => {},
        }
    }

    /// Wait until this computer must close its lease route.
    async fn wait_until_ineligible(
        &mut self,
        role: &RoleLease,
        store: &Arc<PlexusStore>,
    ) -> &'static str {
        let mut logged = false;
        loop {
            self.next_check().await;
            match self.check(store).await {
                None => logged = false,
                // The vault restarts often. Moving the role each time would
                // interrupt GitHub watching on a computer that can still do it.
                Some(ineligible) if ineligible.unread && role.gate.granted() => {
                    if !logged {
                        tracing::warn!(
                            target: "wire",
                            reason = ineligible.reason,
                            "watch.github kept while its eligibility check fails"
                        );
                        logged = true;
                    }
                }
                Some(ineligible) => return ineligible.reason,
            }
        }
    }
}

/// The operator's documented GitHub credential.
const OPERATOR_GITHUB: &str = "apikey:github";

/// The store or the vault gave no usable answer.
#[derive(Debug, PartialEq, Eq)]
struct Unread;

/// What the vault answers about one record.
enum KeyState {
    Usable,
    /// The person has to sign in again.
    Refused,
    Missing,
}

fn github_key(
    credentials: &dyn plexus_core::CredentialSource,
    id: &str,
) -> Result<KeyState, Unread> {
    key_state(credentials.get_by_id(id).map(drop))
}

fn relay_key_state(
    credentials: &dyn plexus_core::CredentialSource,
    sign_in: SignIn,
) -> Result<KeyState, Unread> {
    key_state(relay_key::read(credentials, sign_in, |_| false).map(drop))
}

fn key_state(read: Result<(), CredentialError>) -> Result<KeyState, Unread> {
    match read {
        Ok(()) => Ok(KeyState::Usable),
        Err(CredentialError::AuthRequired) => Ok(KeyState::Refused),
        Err(CredentialError::Permanent(
            PermanentCredentialError::NotFound | PermanentCredentialError::RefreshUnsupported,
        )) => Ok(KeyState::Missing),
        Err(_) => Err(Unread),
    }
}

/// Why this computer may not take a role now.
struct Ineligible {
    reason: &'static str,
    /// The check got no answer. That is no reason to give up a role this
    /// computer already holds.
    unread: bool,
}

impl Ineligible {
    fn definite(reason: &'static str) -> Self {
        Self {
            reason,
            unread: false,
        }
    }

    fn unread(reason: &'static str) -> Self {
        Self {
            reason,
            unread: true,
        }
    }
}

async fn run_role(
    role: Arc<RoleLease>,
    store: Arc<PlexusStore>,
    connection_file: &Path,
    mut stop: mpsc::Receiver<()>,
    mut eligibility: Eligibility,
) {
    let _disconnect = Disconnect(&role);
    let mut last_error = None;
    loop {
        let ineligible = tokio::select! {
            _ = stop.recv() => return,
            ineligible = eligibility.check(&store) => ineligible,
        };
        *role.candidate_reason.lock().unwrap() = ineligible.as_ref().map(|found| found.reason);
        if ineligible.is_some() {
            tokio::select! {
                _ = stop.recv() => return,
                _ = eligibility.next_check() => continue,
            }
        }
        let exit = tokio::select! {
            exit = open(&role, &store, connection_file, &mut stop) => exit,
            reason = eligibility.wait_until_ineligible(&role, &store) => {
                *role.candidate_reason.lock().unwrap() = Some(reason);
                Exit::Ended(failure(reason, "this computer is not eligible for the role"))
            },
        };
        // Keep the last refusal while retrying. Only a new outcome replaces it;
        // opening a new route alone says nothing about whether it will be allowed.
        role.snapshot.lock().unwrap().lease_refusal = match &exit {
            Exit::Refused(error) => Some(error.code.clone()),
            Exit::Stopped | Exit::Ended(_) => None,
        };
        role.gate.disconnect();
        match exit {
            Exit::Stopped => return,
            Exit::Refused(error) | Exit::Ended(error)
                if last_error.as_deref() != Some(error.code.as_str()) =>
            {
                tracing::warn!(
                    target: "wire",
                    refusal_code = %error.code,
                    "watch.github lease unavailable"
                );
                last_error = Some(error.code);
            }
            Exit::Refused(_) | Exit::Ended(_) => {}
        }
        tokio::select! {
            _ = stop.recv() => return,
            _ = tokio::time::sleep(RETRY) => {}
        }
    }
}

async fn open(
    role: &RoleLease,
    store: &PlexusStore,
    connection_file: &Path,
    stop: &mut mpsc::Receiver<()>,
) -> Exit {
    let connected = tokio::select! {
        _ = stop.recv() => return Exit::Stopped,
        connected = tokio::time::timeout(CALL_BOUND, SubcConsumer::connect(connection_file, Default::default())) => connected,
    };
    let Ok(Ok(consumer)) = connected else {
        return Exit::Ended(unavailable());
    };
    let options = CallOptions {
        timeout: CALL_BOUND,
        route_retry_deadline: CALL_BOUND,
        ..Default::default()
    };
    let route = tokio::select! {
        _ = stop.recv() => return Exit::Stopped,
        route = consumer.open_route(RouteTarget::ManagementSurface { module_id: "entorhinal".into() }, BindIdentity::new("plexus", "module"), options.clone()) => route,
    };
    let Ok(route) = route else {
        return Exit::Ended(unavailable());
    };
    let result = match consumer
        .subscribe_route(
            &route,
            request_bytes("role.lease", json!({"role": GITHUB_WATCH_ROLE})),
            SubscribeOptions {
                route_open_timeout: CALL_BOUND,
                ..Default::default()
            },
        )
        .await
    {
        Ok(mut stream) => {
            watch(role, store, &mut stream, stop, |method, params| {
                let options = options.clone();
                let consumer = &consumer;
                let route = &route;
                Box::pin(async move {
                    let bytes = consumer
                        .request(route, request_bytes(method, params), options)
                        .await
                        .map_err(|error| match error {
                            CallError::Module(body) => body,
                            _ => unavailable(),
                        })?;
                    role_reply(serde_json::from_slice(&bytes).map_err(|_| malformed())?)
                })
            })
            .await
        }
        Err(_) => Exit::Ended(unavailable()),
    };
    role.gate.disconnect();
    let _ = tokio::time::timeout(
        CALL_BOUND,
        consumer.close_handle(&route, Default::default()),
    )
    .await;
    result
}

async fn watch<'a>(
    role: &RoleLease,
    store: &PlexusStore,
    stream: &mut Subscription,
    stop: &mut mpsc::Receiver<()>,
    call: impl Fn(&'static str, Value) -> Reply<'a>,
) -> Exit {
    let mut tick = tokio::time::interval(CHECK_DEADLINE);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut highest = None;
    let mut last_seq = None;
    let mut yielding = None;
    loop {
        if yielding.is_none() {
            yielding = role.gate.wait_for_yield().map(|gen| {
                call(
                    "role.lease.yield",
                    json!({"role": GITHUB_WATCH_ROLE, "gen": gen}),
                )
            });
        }
        tokio::select! {
            biased;
            _ = stop.recv() => return Exit::Stopped,
            payload = stream.events().recv() => {
                let Some(payload) = payload else { return ended(stream.ended().await, last_seq.is_some()); };
                let notice = match serde_json::from_slice::<super::gate::Notice>(&payload) {
                    Ok(notice) => notice,
                    Err(_) => {
                        // A malformed notice still gets an ack if its sequence is readable.
                        if let Some(seq) = serde_json::from_slice::<Value>(&payload).ok()
                            .and_then(|value| value.get("seq").and_then(Value::as_u64)) {
                            role.gate.disconnect();
                            let _ = call("role.lease.ack", json!({"role": GITHUB_WATCH_ROLE, "seq": seq})).await;
                        }
                        return Exit::Ended(malformed());
                    }
                };
                role.gate.receive(notice);
                let mut ack = call("role.lease.ack", json!({"role": GITHUB_WATCH_ROLE, "seq": notice.seq}));
                let reply = loop {
                    tokio::select! {
                        _ = stop.recv() => return Exit::Stopped,
                        reply = &mut ack => break reply,
                        yielded = yield_reply(&mut yielding) => {
                            yielding = None;
                            role.gate.finish_yield(yielded);
                        }
                    }
                };
                match reply {
                    Ok(ack) if ack.get("acknowledged").and_then(Value::as_bool) == Some(true) => {},
                    Ok(_) => return Exit::Ended(malformed()),
                    Err(error) => return Exit::Ended(error),
                }
                if last_seq.is_some_and(|seq| notice.seq <= seq) {
                    continue;
                }
                last_seq = Some(notice.seq);
                if highest != Some(notice.gen) {
                    match blocking_section(|| store.observe_role_generation(GITHUB_WATCH_ROLE, notice.gen)) {
                        Ok(true) => highest = Some(notice.gen),
                        Ok(false) => continue,
                        Err(_) => return Exit::Ended(failure("store_failure", "cannot journal role lease generation")),
                    }
                }
                // Acknowledgement and the generation journal, not just receipt
                // of a frame, establish the new lease decision.
                let mut snapshot = role.snapshot.lock().unwrap();
                role.gate.confirm(notice);
                snapshot.lease_refusal = None;
            }
            yielded = yield_reply(&mut yielding) => {
                yielding = None;
                role.gate.finish_yield(yielded);
            }
            _ = role.gate.drained.notified() => {}
            _ = tick.tick() => {}
        }
    }
}

async fn yield_reply(pending: &mut Option<Reply<'_>>) -> Option<bool> {
    match pending {
        Some(reply) => reply
            .await
            .ok()
            .and_then(|reply| reply.get("yielded").and_then(Value::as_bool)),
        None => future::pending().await,
    }
}

fn ended(end: SubscriptionEnd, got_notice: bool) -> Exit {
    match end {
        SubscriptionEnd::Error(error) => lease_reply_error(error),
        // Some management handlers encode the refusal in a unary reply instead
        // of sending an Error frame. Never accept a unary success as a watch.
        SubscriptionEnd::Response(bytes) if !got_notice => {
            match serde_json::from_slice(&bytes).map(role_reply) {
                Ok(Err(error)) => lease_reply_error(error),
                _ => Exit::Ended(malformed()),
            }
        }
        _ => Exit::Ended(unavailable()),
    }
}

fn lease_reply_error(error: ErrorBody) -> Exit {
    match error.code.as_str() {
        // A route failure can arrive as an error frame without a target reply.
        "unavailable"
        | "timeout"
        | "transport_error"
        | "outcome_unknown"
        | "peer_protocol_error"
        | error_codes::MODULE_TIMEOUT
        | error_codes::TARGET_UNAVAILABLE
        | error_codes::MODULE_WARMING
        | error_codes::MODULE_RELOADING
        | error_codes::ROUTE_BUSY => Exit::Ended(error),
        _ => Exit::Refused(error),
    }
}
