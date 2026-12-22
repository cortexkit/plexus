use super::{role_reply, ConnectorHome, ROLE};
use crate::blocking_section;
use futures_util::future::BoxFuture;
use plexus_core::credentials::{CkcredRoutePeer, CredentialError, PermanentCredentialError};
use plexus_core::PlexusStore;
use serde_json::{json, Value};
use std::{future, path::Path, sync::Arc, time::Duration};
use subc_client_rs::{
    CallError, CallOptions, SubcConsumer, SubscribeOptions, Subscription, SubscriptionEnd,
};
use subc_protocol::{error_codes, BindIdentity, ErrorBody, RouteTarget};
use tokio::sync::mpsc;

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
    Unsupported(ErrorBody),
}

// If the daemon stops the task before it can run its close path, dropping the
// consumer releases the route and this guard still invalidates local admission.
struct Disconnect<'a>(&'a ConnectorHome);
impl Drop for Disconnect<'_> {
    fn drop(&mut self) {
        self.0.gate.disconnect();
    }
}

/// Run the `connector_home` lease while this computer has a GitHub credential
/// to serve it with.
pub(crate) async fn run_connector_home(
    home: Arc<ConnectorHome>,
    store: Arc<PlexusStore>,
    connection_file: &Path,
    stop: mpsc::Receiver<()>,
    credentials: Arc<dyn plexus_core::CredentialSource>,
    vault: Option<Arc<dyn CkcredRoutePeer>>,
    ready: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let eligibility = Eligibility::ConnectorHome(HomeEligibility {
        credentials,
        vault,
        ready,
        unread: false,
    });
    run_role(home, store, connection_file, stop, eligibility).await;
}

fn github_keys_available(credentials: &dyn plexus_core::CredentialSource) -> Result<bool, Unread> {
    let mut unread = false;
    for id in [OPERATOR_GITHUB, "relay:github", "relay:github-apps"] {
        match github_key_present(credentials, id) {
            Ok(true) => continue,
            Ok(false) => return Ok(false),
            Err(Unread) => unread = true,
        }
    }
    if unread {
        Err(Unread)
    } else {
        Ok(true)
    }
}

pub(crate) async fn run_github_watch(
    role: Arc<ConnectorHome>,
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
        Eligibility::GithubWatch(GithubEligibility {
            credentials,
            ready,
            refused: Default::default(),
            overview,
            checked_structure: 0,
            unread: false,
        }),
    )
    .await;
}

struct GithubEligibility {
    credentials: Arc<dyn plexus_core::CredentialSource>,
    ready: tokio::sync::watch::Receiver<bool>,
    refused: std::collections::BTreeSet<String>,
    overview: tokio::sync::watch::Receiver<plexus_core::storage::OverviewChanges>,
    checked_structure: u64,
    unread: bool,
}

impl GithubEligibility {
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
        let authority = tokio::task::spawn_blocking(move || {
            let keys_unread = match github_keys_available(credentials.as_ref()) {
                Ok(true) => None,
                Ok(false) => return Err(Ineligible::definite("github_keys_unavailable")),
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
                    plexus_core::diag!(warn scheduler: "GitHub watching refused locally for {id}: required poll grant is missing");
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

    async fn next_check(&mut self) {
        let wait = if self.unread { RETRY } else { CHECK_CANDIDATE };
        tokio::select! {
            _ = self.ready.changed() => {},
            _ = self.overview.wait_for(|signal| signal.structure != self.checked_structure) => {},
            _ = tokio::time::sleep(wait) => {},
        }
    }
}

/// The operator's documented GitHub credential. It can be in the vault before
/// any connection uses it.
const OPERATOR_GITHUB: &str = "apikey:github";

struct HomeEligibility {
    credentials: Arc<dyn plexus_core::CredentialSource>,
    vault: Option<Arc<dyn CkcredRoutePeer>>,
    ready: Option<tokio::sync::watch::Receiver<bool>>,
    /// The last check could not get an answer, so ask again soon.
    unread: bool,
}

impl HomeEligibility {
    async fn check(&mut self, store: &Arc<PlexusStore>) -> Option<Ineligible> {
        let credentials = self.credentials.clone();
        let vault = self.vault.clone();
        let store = store.clone();
        let found = tokio::task::spawn_blocking(move || {
            github_credential_here(&store, credentials.as_ref(), vault.as_deref())
        })
        .await
        .unwrap_or(Err(Unread));
        self.unread = found.is_err();
        match found {
            Ok(true) => None,
            Ok(false) => Some(Ineligible {
                reason: "github_credentials_unavailable",
                unread: false,
            }),
            Err(Unread) => Some(Ineligible {
                reason: "github_credentials_unreadable",
                unread: true,
            }),
        }
    }

    async fn next_check(&mut self, store: &PlexusStore) {
        let wait = if self.unread { RETRY } else { CHECK_CANDIDATE };
        let ready_closed = tokio::select! {
            changed = async {
                match &mut self.ready {
                    Some(ready) => ready.changed().await,
                    None => future::pending().await,
                }
            } => changed.is_err(),
            _ = store.github_handles_changed() => false,
            _ = tokio::time::sleep(wait) => false,
        };
        if ready_closed {
            // A closed channel reports a change on every poll.
            self.ready = None;
        }
    }
}

/// The store or the vault gave no usable answer.
#[derive(Debug, PartialEq, Eq)]
struct Unread;

fn github_key_present(
    credentials: &dyn plexus_core::CredentialSource,
    id: &str,
) -> Result<bool, Unread> {
    match credentials.get_by_id(id) {
        Ok(_) => Ok(true),
        Err(
            CredentialError::AuthRequired
            | CredentialError::Permanent(
                PermanentCredentialError::NotFound | PermanentCredentialError::RefreshUnsupported,
            ),
        ) => Ok(false),
        Err(_) => Err(Unread),
    }
}

/// Whether this computer has a GitHub credential that connector home could act
/// with. A credential that is in the vault but not set up in Plexus yet counts:
/// importing the first App and adding the first operator GitHub connection both
/// need the role, so requiring them first would lock out a new installation.
fn github_credential_here(
    store: &PlexusStore,
    credentials: &dyn plexus_core::CredentialSource,
    vault: Option<&dyn CkcredRoutePeer>,
) -> Result<bool, Unread> {
    let mut identities = store.github_identities().map_err(|_| Unread)?;
    let listed = vault
        .and_then(|vault| vault.call("credential.list_scoped", json!({})).ok())
        .and_then(|reply| reply.pointer("/result/credentials")?.as_array().cloned());
    let mut unread = listed.is_none();
    // The vault also lists retired records and ones that need a new sign-in.
    let app_here = listed.iter().flatten().any(|row| {
        row["state"] == "active"
            && row["id"].as_str().is_some_and(|id| {
                id.strip_prefix("github_app:").is_some_and(|slug| {
                    identities.handles.contains(id)
                        || crate::web_search_auto::listed_app_id(&row["github_app"], slug).is_some()
                })
            })
    });
    if app_here {
        return Ok(true);
    }
    identities.connections.insert(OPERATOR_GITHUB.into());
    for id in &identities.connections {
        match github_key_present(credentials, id) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(Unread) => unread = true,
        }
    }
    if unread {
        Err(Unread)
    } else {
        Ok(false)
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

/// Which computers may take a role. A computer that isn't eligible doesn't open
/// the lease route, so Entorhinal never gives it the role.
enum Eligibility {
    GithubWatch(GithubEligibility),
    ConnectorHome(HomeEligibility),
}

impl Eligibility {
    async fn check(&mut self, store: &Arc<PlexusStore>) -> Option<Ineligible> {
        match self {
            Self::GithubWatch(check) => check.check(store).await,
            Self::ConnectorHome(check) => check.check(store).await,
        }
    }

    async fn next_check(&mut self, store: &PlexusStore) {
        match self {
            Self::GithubWatch(check) => check.next_check().await,
            Self::ConnectorHome(check) => check.next_check(store).await,
        }
    }

    /// Wait until this computer must close its lease route.
    async fn wait_until_ineligible(
        &mut self,
        home: &ConnectorHome,
        store: &Arc<PlexusStore>,
    ) -> &'static str {
        let mut logged = false;
        loop {
            self.next_check(store).await;
            match self.check(store).await {
                None => logged = false,
                // The vault restarts often. Moving the role each time would
                // interrupt GitHub work on a computer that can still do it.
                Some(ineligible) if ineligible.unread && home.gate.granted() => {
                    if !logged {
                        plexus_core::diag!(warn wire: "{} kept while its eligibility check fails ({})", home.role, ineligible.reason);
                        logged = true;
                    }
                }
                Some(ineligible) => return ineligible.reason,
            }
        }
    }
}

async fn run_role(
    home: Arc<ConnectorHome>,
    store: Arc<PlexusStore>,
    connection_file: &Path,
    mut stop: mpsc::Receiver<()>,
    mut eligibility: Eligibility,
) {
    let _disconnect = Disconnect(&home);
    let mut last_error = None;
    loop {
        let ineligible = tokio::select! {
            _ = stop.recv() => return,
            ineligible = eligibility.check(&store) => ineligible,
        };
        *home.candidate_reason.lock().unwrap() = ineligible.as_ref().map(|found| found.reason);
        if ineligible.is_some() {
            tokio::select! {
                _ = stop.recv() => return,
                _ = eligibility.next_check(&store) => continue,
            }
        }
        let exit = tokio::select! {
            exit = open(&home, &store, connection_file, &mut stop) => exit,
            reason = eligibility.wait_until_ineligible(&home, &store) => {
                *home.candidate_reason.lock().unwrap() = Some(reason);
                Exit::Ended(failure(reason, "this computer is not eligible for the role"))
            },
        };
        // Keep the last refusal while retrying. Only a new outcome replaces it;
        // opening a new route alone says nothing about whether it will be allowed.
        home.snapshot.lock().unwrap().lease_refusal = match &exit {
            Exit::Refused(error) | Exit::Unsupported(error) => Some(error.code.clone()),
            Exit::Stopped | Exit::Ended(_) => None,
        };
        home.gate.disconnect();
        match exit {
            Exit::Stopped => return,
            Exit::Unsupported(error) if home.role == ROLE => {
                plexus_core::diag!(warn wire: "entorhinal does not support connector-home leases ({}); using role.read", error.code);
                home.enable_legacy();
                let _ = blocking_section(|| home.refresh());
                return;
            }
            Exit::Unsupported(error) | Exit::Refused(error) | Exit::Ended(error)
                if last_error.as_deref() != Some(error.code.as_str()) =>
            {
                plexus_core::diag!(warn wire: "{} lease unavailable ({})", home.role, error.code);
                last_error = Some(error.code);
            }
            Exit::Unsupported(_) | Exit::Refused(_) | Exit::Ended(_) => {}
        }
        tokio::select! {
            _ = stop.recv() => return,
            _ = tokio::time::sleep(RETRY) => {}
        }
    }
}

async fn open(
    home: &ConnectorHome,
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
            request_bytes("role.lease", json!({"role": home.role})),
            SubscribeOptions {
                route_open_timeout: CALL_BOUND,
                ..Default::default()
            },
        )
        .await
    {
        Ok(mut stream) => {
            watch(home, store, &mut stream, stop, |method, params| {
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
    home.gate.disconnect();
    let _ = tokio::time::timeout(
        CALL_BOUND,
        consumer.close_handle(&route, Default::default()),
    )
    .await;
    result
}

async fn watch<'a>(
    home: &ConnectorHome,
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
            yielding = home
                .gate
                .wait_for_yield()
                .map(|gen| call("role.lease.yield", json!({"role": home.role, "gen": gen})));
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
                            home.gate.disconnect();
                            let _ = call("role.lease.ack", json!({"role": home.role, "seq": seq})).await;
                        }
                        return Exit::Ended(malformed());
                    }
                };
                home.gate.receive(notice);
                let mut ack = call("role.lease.ack", json!({"role": home.role, "seq": notice.seq}));
                let reply = loop {
                    tokio::select! {
                        _ = stop.recv() => return Exit::Stopped,
                        reply = &mut ack => break reply,
                        yielded = yield_reply(&mut yielding) => {
                            yielding = None;
                            home.gate.finish_yield(yielded);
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
                    match blocking_section(|| store.observe_role_generation(home.role, notice.gen)) {
                        Ok(true) => highest = Some(notice.gen),
                        Ok(false) => continue,
                        Err(_) => return Exit::Ended(failure("store_failure", "cannot journal role lease generation")),
                    }
                }
                // Acknowledgement and the generation journal, not just receipt
                // of a frame, establish the new lease decision.
                let mut snapshot = home.snapshot.lock().unwrap();
                home.gate.confirm(notice);
                snapshot.lease_refusal = None;
            }
            yielded = yield_reply(&mut yielding) => {
                yielding = None;
                home.gate.finish_yield(yielded);
            }
            _ = home.gate.drained.notified() => {}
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
        SubscriptionEnd::Error(error) => lease_reply_error(error, got_notice),
        // Some management handlers encode the refusal in a unary reply instead
        // of sending an Error frame. Never accept a unary success as a watch.
        SubscriptionEnd::Response(bytes) if !got_notice => {
            match serde_json::from_slice(&bytes).map(role_reply) {
                Ok(Err(error)) => lease_reply_error(error, false),
                _ => Exit::Ended(malformed()),
            }
        }
        _ => Exit::Ended(unavailable()),
    }
}

fn lease_reply_error(error: ErrorBody, got_notice: bool) -> Exit {
    match error.code.as_str() {
        "unknown_method" | "unsupported" if !got_notice => Exit::Unsupported(error),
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
