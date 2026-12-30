//! Health probes of the stored connections, in a task of their own.
//!
//! A probe reads a server's tool list, and a server that accepts and never
//! answers holds it for up to a minute. Nothing else waits for that: polling
//! runs in the trigger scheduler, and the counts in the health report are read
//! from the store there.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use plexus_core::poller::VendorLegWatch;
use plexus_core::storage::ConnectionSummary;
use plexus_core::{CallEnd, CatalogError, DiscoveredAction};
use tokio::sync::mpsc;

use crate::{blocking_section, health_probe_principals, ModuleState};

/// How often the connections are probed.
///
/// Sixty seconds bounds how long a recovered server stays marked as degraded;
/// no caller depends on a shorter time.
pub(crate) const HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(60);
/// How often a service on the network that works is looked at again while
/// nothing says that it changed.
///
/// Some servers answer with a tool list of hundreds of kilobytes, so reading
/// each list in every pass takes gigabytes a day. A service whose actions come
/// with Plexus has no list to read, but looking at it fetches its credential
/// from the vault only to find that it's there. A failed call, a new sign-in,
/// an install and an app that opens the server's page have it looked at sooner.
const REMOTE_LIST_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// The longest wait between two probes of a connection that keeps failing.
const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
/// A pass begins a little earlier or later than the one before it.
const PASS_JITTER: Duration = Duration::from_secs(5);

/// Owner and connection id.
type Key = (String, String);

/// Which connections wait longer than one pass, because their probes failed or
/// their lists were read, and which are to be probed at once.
#[derive(Default)]
pub(crate) struct ProbeWaits {
    state: Mutex<Waits>,
    asked: tokio::sync::Notify,
    polled: tokio::sync::Notify,
}

#[derive(Default)]
struct Waits {
    failing: BTreeMap<Key, Failing>,
    /// The last good look at each service on the network.
    listed: BTreeMap<Key, Listed>,
    asked: BTreeSet<Key>,
    /// When a page last had a program on this computer asked for its tools.
    programs_asked: BTreeMap<Key, Instant>,
    /// How often [`ProbeWaits::forget`] was called for a connection.
    changes: BTreeMap<Key, u64>,
}

/// One reading of a connection's tools, from its start on.
struct Reading {
    key: Key,
    started: Instant,
    /// The connection's count in [`Waits::changes`] at the start.
    changes: u64,
}

struct Listed {
    read_at: Instant,
    /// How long after that a pass reads it again.
    wait: Duration,
}

struct Failing {
    failures: u32,
    probed_at: Instant,
}

/// What a probe found out about a server.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Probed {
    /// A service on the network works. It sent its tool list, or its actions
    /// come with Plexus and its credential is there.
    Remote,
    /// A server on this computer works. Looking again costs little, and finds
    /// out that its settings or its program changed.
    Local,
    /// The server was never asked, because the credential, the manifest or the
    /// store couldn't be read, or it answered for an earlier sign-in. The same
    /// goes for a pause that it asked for. That says nothing about the server.
    NotAsked,
    Failed,
}

/// The wait from one failed probe to the next: every pass at first, then
/// doubling.
fn wait_after(failures: u32) -> Duration {
    HEALTH_PROBE_INTERVAL
        .saturating_mul(1 << failures.saturating_sub(1).min(10))
        .min(LONGEST_WAIT)
}

impl ProbeWaits {
    fn lock(&self) -> MutexGuard<'_, Waits> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The scheduler finished a pass of polls. The first probes wait for this:
    /// after an update they can change the stored tools, and a poll that was
    /// authorized just before is then refused and waits for its next turn.
    pub(crate) fn polls_done(&self) {
        self.polled.notify_one();
    }

    /// Probe this connection now instead of at the next pass.
    pub(crate) fn ask(&self, principal: &str, connection_id: &str) {
        if self
            .lock()
            .asked
            .insert((principal.into(), connection_id.into()))
        {
            self.asked.notify_one();
        }
    }

    /// Something about this connection changed, such as its sign-in, so its
    /// earlier probes say nothing about the next one. Neither does one that is
    /// still waiting for its answer.
    pub(crate) fn forget(&self, principal: &str, connection_id: &str) {
        let key = (principal.into(), connection_id.into());
        let mut waits = self.lock();
        waits.failing.remove(&key);
        waits.listed.remove(&key);
        *waits.changes.entry(key).or_default() += 1;
    }

    fn begin(&self, key: Key, started: Instant) -> Reading {
        let changes = self.lock().changes.get(&key).copied().unwrap_or_default();
        Reading {
            key,
            started,
            changes,
        }
    }

    /// An app shows this server's tools, so read them again unless that
    /// happened within the last minute.
    pub(crate) fn shown(&self, principal: &str, connection_id: &str) {
        self.shown_at(principal, connection_id, Instant::now());
    }

    fn shown_at(&self, principal: &str, connection_id: &str, now: Instant) {
        self.read_again(principal, connection_id, now, REMOTE_LIST_INTERVAL);
    }

    /// An app shows the tools of a program on this computer. Says whether to ask
    /// the program itself for them at once. The adapter starts it anew for that,
    /// and a page reads the list again whenever something on it changes, so this
    /// happens at most once a minute.
    fn program_shown_at(&self, key: Key, now: Instant) -> bool {
        let mut waits = self.lock();
        let lately = waits
            .programs_asked
            .get(&key)
            .is_some_and(|asked| now.saturating_duration_since(*asked) < HEALTH_PROBE_INTERVAL);
        if !lately {
            waits.programs_asked.insert(key, now);
        }
        !lately
    }

    /// Read a list again at once if it is older than a minute. A younger one
    /// is read again after `wait`, counted from its last reading.
    fn read_again(&self, principal: &str, connection_id: &str, now: Instant, wait: Duration) {
        let key = (principal.to_owned(), connection_id.to_owned());
        let mut waits = self.lock();
        let Some(listed) = waits.listed.get_mut(&key) else {
            return;
        };
        if now.saturating_duration_since(listed.read_at) < HEALTH_PROBE_INTERVAL {
            listed.wait = listed.wait.min(wait);
        } else if waits.asked.insert(key) {
            drop(waits);
            self.asked.notify_one();
        }
    }

    /// What an ordinary call says about its connection.
    ///
    /// Where the probes fail, an answer means that the server is back, so it is
    /// probed at once. A call that couldn't be sent goes back to a probe in
    /// every pass, because a probe is also what registers a connection's
    /// address again. Where they succeed, a call without an answer has the
    /// server probed at once, so that a broken one is shown as broken. All of
    /// this costs at most one probe a minute: a server may answer calls and
    /// still fail its probes, or the other way round. So a call that fails
    /// right after a good probe has the next pass look again.
    pub(crate) fn call_ended(&self, principal: &str, connection_id: &str, end: CallEnd) {
        self.call_ended_at(principal, connection_id, end, Instant::now());
    }

    fn call_ended_at(&self, principal: &str, connection_id: &str, end: CallEnd, now: Instant) {
        if end != CallEnd::Answered {
            self.read_again(principal, connection_id, now, HEALTH_PROBE_INTERVAL);
        }
        if end == CallEnd::Other {
            return;
        }
        let mut waits = self.lock();
        // Nearly every call ends here: no connection is failing.
        if waits.failing.is_empty() {
            return;
        }
        let key = (principal.to_owned(), connection_id.to_owned());
        let Some(failing) = waits.failing.get_mut(&key) else {
            return;
        };
        failing.failures = 1;
        let probed_lately =
            now.saturating_duration_since(failing.probed_at) < HEALTH_PROBE_INTERVAL;
        if end == CallEnd::Answered && !probed_lately && waits.asked.insert(key) {
            drop(waits);
            self.asked.notify_one();
        }
    }

    fn due(&self, key: &Key, asked: Option<&BTreeSet<Key>>, now: Instant) -> bool {
        match asked {
            Some(asked) => asked.contains(key),
            None => {
                let waits = self.lock();
                let over = |since: Instant, wait: Duration| {
                    now.saturating_duration_since(since) + PASS_JITTER >= wait
                };
                match (waits.failing.get(key), waits.listed.get(key)) {
                    (Some(failing), _) => over(failing.probed_at, wait_after(failing.failures)),
                    (None, Some(listed)) => over(listed.read_at, listed.wait),
                    (None, None) => true,
                }
            }
        }
    }

    /// Let one pass interval go by for the connections that failed, and the
    /// time until the next reading for the others.
    #[cfg(test)]
    pub(crate) fn pass_interval_for_test(&self) {
        let mut waits = self.lock();
        waits.listed.clear();
        for failing in waits.failing.values_mut() {
            if let Some(earlier) = failing.probed_at.checked_sub(HEALTH_PROBE_INTERVAL) {
                failing.probed_at = earlier;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn asked_for_test(&self) -> Vec<String> {
        let asked = self.take_asked();
        asked
            .into_iter()
            .map(|(_, connection)| connection)
            .collect()
    }

    fn take_asked(&self) -> BTreeSet<Key> {
        std::mem::take(&mut self.lock().asked)
    }

    fn finished(&self, reading: Reading, probed: Probed) {
        let Reading {
            key,
            started,
            changes,
        } = reading;
        let mut waits = self.lock();
        if waits.changes.get(&key).copied().unwrap_or_default() != changes {
            return;
        }
        waits.listed.remove(&key);
        let earlier = waits.failing.remove(&key);
        match probed {
            Probed::Failed => {
                let failures = earlier.map_or(0, |failing| failing.failures);
                waits.failing.insert(
                    key,
                    Failing {
                        failures: failures.saturating_add(1),
                        probed_at: started,
                    },
                );
            }
            Probed::Remote => {
                let listed = Listed {
                    read_at: started,
                    wait: REMOTE_LIST_INTERVAL,
                };
                waits.listed.insert(key, listed);
            }
            Probed::Local | Probed::NotAsked => {}
        }
    }
}

/// The connections a probe looks at, with their owners.
///
/// `degraded` is probed alongside `active`, and that is the whole point of the
/// probe rather than an edge case.
///
/// A refresh failure sets `degraded`, and only a successful refresh clears it.
/// Skipping non-active connections would make that recovery unreachable: the
/// other readings of a list follow an install or a sign-in, or come before a
/// write, and a connection that nobody changes or writes to has none of them.
///
/// Without this, a connection can stay degraded indefinitely, across restarts,
/// while its vendor is reachable the whole time. Every other status is
/// deliberately skipped: `revoked` and `pending` describe authority, not
/// health, and probing them would resurrect a connection an operator
/// deliberately stopped, so a revoked one is neither probed nor logged. No
/// production path writes any further status, so none is probed for recovery.
fn probed_connections(state: &ModuleState, principal: &str) -> Vec<ConnectionSummary> {
    match state.store().list_connections(principal) {
        Ok(connections) => connections
            .into_iter()
            .filter(|summary| summary.status == "active" || summary.status == "degraded")
            .collect(),
        Err(error) => {
            tracing::warn!(
                target: "health",
                %principal,
                %error,
                "health probe connection listing failed"
            );
            Vec::new()
        }
    }
}

/// Publish how many connections there are and how many are degraded. This reads
/// the store only, so the figures stay current while a probe waits for a
/// server.
pub(crate) fn count_connections(state: &ModuleState, principals: &[String]) {
    let (mut total, mut degraded) = (0, 0);
    for principal in principals {
        for summary in probed_connections(state, principal) {
            total += 1;
            degraded += u64::from(summary.status == "degraded");
        }
    }
    if let Ok(names) = state.store().connection_display_names() {
        *state
            .health
            .connection_display_names
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = names;
    }
    state.health.stamp_connections(total, degraded);
}

/// An app opened the page of this connection's server, so its tools are read
/// again. If a program was asked a moment ago, the next regular pass asks it
/// once more: the person may have changed it since, and the page then shows the
/// change without being opened again.
pub(crate) fn page_opened(state: &ModuleState, principal: &str, connection_id: &str) {
    let waits = &state.runtime.probe_waits;
    let transport = &state.runtime.local_mcp;
    if !transport.has_connection(connection_id) {
        waits.shown(principal, connection_id);
    } else {
        transport.ask_program_next(connection_id);
        if waits.program_shown_at((principal.into(), connection_id.into()), Instant::now()) {
            waits.ask(principal, connection_id);
        }
    }
}

/// Read one connection's tools with `read` and remember how it went, so that
/// the passes don't ask a server again whose list was just read, whoever read
/// it. Only the check before a write reads a list without this: it knows
/// nothing of the passes, and costs one reading more at most.
pub(crate) fn read_tools(
    state: &ModuleState,
    principal: &str,
    connection_id: &str,
    read: impl FnOnce() -> Result<Vec<DiscoveredAction>, CatalogError>,
) -> Result<Vec<DiscoveredAction>, CatalogError> {
    let waits = &state.runtime.probe_waits;
    let reading = waits.begin((principal.into(), connection_id.into()), Instant::now());
    let result = read();
    let probed = match &result {
        Ok(_) => {
            let remote = state.store().network_connections(principal);
            if remote.is_ok_and(|remote| remote.contains(connection_id)) {
                Probed::Remote
            } else {
                Probed::Local
            }
        }
        Err(
            CatalogError::Credential
            | CatalogError::CredentialAuthRequired
            | CatalogError::Manifest
            | CatalogError::Store(_)
            | CatalogError::DamagedStore(_)
            | CatalogError::Superseded,
        ) => Probed::NotAsked,
        // Asking the vault makes it look for the other computer, which can stay
        // off all night, so the waits grow. A call that gets through has the
        // connection looked at again at once.
        Err(CatalogError::CredentialHomeUnreachable) => Probed::Failed,
        // Nothing is sent before the pause is over, so the passes may go on
        // trying. Without a time the waits grow as after a failure.
        Err(error) if error.pause().is_some_and(|pause| !pause.is_zero()) => Probed::NotAsked,
        Err(_) => Probed::Failed,
    };
    waits.finished(reading, probed);
    result
}

/// Probe every connection that is due, or only the ones that were asked for.
pub(crate) fn run_health_probes_for(
    state: &ModuleState,
    principals: &[String],
    asked_only: bool,
    stop_requested: impl Fn() -> bool,
) {
    let waits = &state.runtime.probe_waits;
    // A whole pass covers what was asked for as well.
    let asked = waits.take_asked();
    for principal in principals {
        for summary in probed_connections(state, principal) {
            let key = (principal.clone(), summary.connection_id);
            if summary.status != "active" {
                // Something else than a probe found it broken, for example the
                // check before a write. Only a probe can clear that.
                waits.lock().listed.remove(&key);
            }
            let due = asked.contains(&key)
                || waits.due(&key, asked_only.then_some(&asked), Instant::now());
            if !due {
                continue;
            }
            if stop_requested() {
                return;
            }
            let result = read_tools(state, principal, &key.1, || {
                state.runtime.reconciler.health_probe_connection(
                    principal,
                    &key.1,
                    state.runtime.credential_source().as_ref(),
                )
            });
            state
                .health
                .log_connection_probe(principal, &key.1, result.map(|_| ()));
        }
    }
}

/// Go through the connections every minute and probe those whose time has come,
/// and single ones when asked. Also returns
/// the vendor call the task is waiting on, for shutdown to report.
pub(crate) fn spawn(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> (tokio::task::JoinHandle<()>, VendorLegWatch) {
    let legs = VendorLegWatch::default();
    let probe_legs = legs.clone();
    let task = tokio::spawn(async move {
        // A task of its own can see the shutdown while a probe blocks this one.
        // The JoinSet ends it with this task.
        let stopping = Arc::new(AtomicBool::new(false));
        let mut stop_listener = tokio::task::JoinSet::new();
        let stop_flag = Arc::clone(&stopping);
        stop_listener.spawn(async move {
            stop.recv().await;
            stop_flag.store(true, Ordering::Relaxed);
        });
        // A poll that hangs must not keep the probes away for good.
        let waits = &state.runtime.probe_waits;
        tokio::select! {
            biased;
            _ = stop_listener.join_next() => return,
            _ = tokio::time::timeout(HEALTH_PROBE_INTERVAL, waits.polled.notified()) => {}
        }
        let mut tick = tokio::time::interval(HEALTH_PROBE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let asked_only = tokio::select! {
                biased;
                _ = stop_listener.join_next() => return,
                _ = tick.tick() => false,
                () = state.runtime.probe_waits.asked.notified() => true,
            };
            // A probe makes blocking vendor calls, and replacing a session
            // drops a `reqwest::blocking` client with its own runtime, which
            // panics on an async worker.
            blocking_section(|| {
                let pass = catch_unwind(AssertUnwindSafe(|| {
                    let principals = health_probe_principals(&state);
                    plexus_core::poller::watch_vendor_calls(&probe_legs, "health probe", || {
                        run_health_probes_for(&state, &principals, asked_only, || {
                            stopping.load(Ordering::Relaxed)
                        });
                    });
                }));
                if pass.is_err() {
                    tracing::error!(
                        target: "health",
                        "a health probe pass panicked; the next pass starts over"
                    );
                }
                if !asked_only {
                    // Start-up and the probes read whole tool lists, far more
                    // than the module needs in between.
                    subc_os::release_free_memory();
                }
            });
        }
    });
    (task, legs)
}

#[cfg(test)]
#[path = "health_probes_tests.rs"]
mod tests;
