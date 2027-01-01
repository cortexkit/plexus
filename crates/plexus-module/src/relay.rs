//! GitHub's hosted webhook stream. Polling remains the reconciliation mechanism.
use crate::health::Finding;
use crate::{
    github_app::{GithubApp, SignInUse},
    relay_key::{self, KeyMark, RelayKey, SignIn},
    role_lease::RoleLease,
    ModuleState,
};
use cortexkit_tls::proxy::{ConnectOptions, ProxyStream};
use futures_util::{SinkExt, StreamExt};
use plexus_core::causes::Why;
use plexus_core::{
    connect_problem::ConnectProblem,
    storage::relay::{
        canonical_app_id, changes_app_repositories, AppRelayMetadata, CommitOutcome, CoverageReset,
        Event, Hello, Stub, GITHUB_APPS_SOURCE,
    },
    CredentialSource, PlexusStore,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{
        self,
        client::IntoClientRequest,
        http::{HeaderValue, StatusCode},
        protocol::{frame::coding::CloseCode, CloseFrame},
        Message,
    },
    Connector, MaybeTlsStream, WebSocketStream,
};
use zeroize::Zeroizing;

pub const URL: &str = "wss://hooks.cortexkit.io/v1/relay/github/ws";
pub const STATUS_OP: &str = "relay.status";
const SOURCE: &str = "github";
const APPS_URL: &str = "wss://hooks.cortexkit.io/v1/relay/github-apps/ws";
const CREDENTIAL_RECHECK: Duration = Duration::from_secs(300);
const REJECTED_SIGN_IN_RETRY: Duration = Duration::from_secs(3600);
/// Backstop for rechecking admission while on standby. A published admission
/// change wakes the relay without waiting for this timer.
const NOT_HOME_RECHECK: Duration = Duration::from_secs(30);
const INITIAL_CREDENTIAL_RECHECK: Duration = Duration::from_secs(5);
const HEALTHY_RELAY_WINDOW: Duration = Duration::from_secs(3600);
// Require deliveries throughout the healthy hour, not just one event followed
// by a live socket. Quiet installations safely keep normal polling; even an
// established relay loses slow polling after fifteen minutes without a delivery.
const DELIVERY_SILENCE_LIMIT: Duration = Duration::from_secs(900);
const CLEAN_RECONNECT_WINDOW: Duration = Duration::from_secs(300);
const PING_PERIOD: Duration = Duration::from_secs(30);
const RECEIVE_DEADLINE: Duration = Duration::from_secs(60);
const CONNECT_BOUND: Duration = Duration::from_secs(30);
/// How much of `CONNECT_BOUND` opening the stream may take. It ends sooner, so
/// that a proxy that accepts and never answers is still named as the cause.
const OPEN_BOUND: Duration = Duration::from_secs(25);
// Two minutes before the poll START leaves room for the relay's 60-second
// receive watchdog plus a 30-second vendor request and 30-second vault read.
// Pings are not deliveries, and the hosted service promises no delivery SLA:
// this is a conservative fallback threshold, not proof an event is lost forever.
const POLL_MISS_GRACE_MS: i64 = 120_000;
const SUMMARY_PERIOD: Duration = Duration::from_secs(3600);
/// How long an event waits for the app's watches after this computer took over.
/// It ends before the relay gives up on a silent connection. The next
/// connection gets the event again.
const APP_WATCHES_BOUND: Duration = Duration::from_secs(30);
const SUPERSEDED_MESSAGE: &str =
    "The relay was superseded by another computer that also watches GitHub.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connected,
    Reconnecting,
    NotHome,
    NoCredential,
    CredentialRejected,
    SourceNotServed,
}
impl State {
    fn name(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::NotHome => "not_home",
            Self::NoCredential => "no_credential",
            Self::CredentialRejected => "credential_rejected",
            Self::SourceNotServed => "source_not_served",
        }
    }
    fn message(self) -> Option<&'static str> {
        match self {
            Self::Connected => None,
            Self::Reconnecting => {
                Some("Plexus lost its connection to the relay and is reconnecting.")
            }
            Self::NotHome => {
                Some("This computer doesn't watch GitHub; the relay is deliberately stopped.")
            }
            Self::NoCredential => {
                Some("Plexus has no relay credential for GitHub. Use Connect GitHub.")
            }
            Self::CredentialRejected => {
                Some("The relay refused Plexus's credential. Use Connect GitHub again.")
            }
            Self::SourceNotServed => {
                Some("The relay doesn't serve GitHub events for this account.")
            }
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Github,
    Apps,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::Github => SOURCE,
            Self::Apps => GITHUB_APPS_SOURCE,
        }
    }

    fn sign_in(self) -> SignIn {
        match self {
            Self::Github => SignIn::PublicApp,
            Self::Apps => SignIn::Bots,
        }
    }
}

struct SourceSnapshot {
    state: State,
    last_event_at: Option<String>,
    unacknowledged_event: bool,
    superseded: bool,
    connected_since: Option<Instant>,
    stream_id: Option<String>,
    disconnected_at: Option<Instant>,
    /// Why the last connection couldn't be opened, if the person can do something
    /// about it.
    problem: Option<ConnectProblem>,
}

impl Default for SourceSnapshot {
    fn default() -> Self {
        Self {
            state: State::NoCredential,
            last_event_at: None,
            unacknowledged_event: false,
            superseded: false,
            connected_since: None,
            stream_id: None,
            disconnected_at: None,
            problem: None,
        }
    }
}

struct Snapshot {
    github: SourceSnapshot,
    apps: SourceSnapshot,
    healthy_since: Option<Instant>,
    last_delivery: Option<Instant>,
    missed_events: u64,
    last_clock_reset: &'static str,
    logged_slow: bool,
    reconcile_pending: bool,
    activity: Activity,
    #[cfg(test)]
    after_event_commit: Option<Box<dyn FnOnce() + Send>>,
}

impl Snapshot {
    fn source(&self, source: Source) -> &SourceSnapshot {
        match source {
            Source::Github => &self.github,
            Source::Apps => &self.apps,
        }
    }

    fn source_mut(&mut self, source: Source) -> &mut SourceSnapshot {
        match source {
            Source::Github => &mut self.github,
            Source::Apps => &mut self.apps,
        }
    }

    fn sources(&self) -> [&SourceSnapshot; 2] {
        [&self.github, &self.apps]
    }

    fn connected_since(&self) -> Option<Instant> {
        self.sources()
            .into_iter()
            .filter_map(|source| source.connected_since)
            .max()
    }
}

// The single-source polling tests exercise the GitHub socket directly.
#[cfg(test)]
impl std::ops::Deref for Snapshot {
    type Target = SourceSnapshot;

    fn deref(&self) -> &Self::Target {
        &self.github
    }
}

#[cfg(test)]
impl std::ops::DerefMut for Snapshot {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.github
    }
}

#[derive(Default)]
struct Activity {
    stored: u64,
    dropped: BTreeMap<(String, String), u64>,
}
pub struct Status(
    Mutex<Snapshot>,
    tokio::sync::Notify,
    Arc<AppRelayMetadata>,
    GithubApp,
);
impl Default for Status {
    fn default() -> Self {
        Self(
            Mutex::new(Snapshot {
                github: SourceSnapshot::default(),
                apps: SourceSnapshot::default(),
                healthy_since: None,
                last_delivery: None,
                missed_events: 0,
                last_clock_reset: "process_started",
                logged_slow: false,
                reconcile_pending: false,
                activity: Activity::default(),
                #[cfg(test)]
                after_event_commit: None,
            }),
            tokio::sync::Notify::new(),
            Arc::default(),
            GithubApp::default(),
        )
    }
}
impl Status {
    #[cfg(test)]
    fn committed(&self, outcome: CommitOutcome, event: String) {
        self.source_committed(Source::Github, outcome, event);
    }

    fn source_committed(&self, source: Source, outcome: CommitOutcome, event: String) {
        let mut status = self.0.lock().unwrap();
        Self::source_delivered_at(&mut status, source, Instant::now());
        match outcome {
            CommitOutcome::Stored => status.activity.stored += 1,
            CommitOutcome::Dropped(reason) => {
                *status
                    .activity
                    .dropped
                    .entry((format!("{reason:?}"), event))
                    .or_default() += 1;
            }
            CommitOutcome::CursorOnly => {}
        }
        self.1.notify_one();
    }

    #[cfg(test)]
    fn delivered_at(status: &mut Snapshot, now: Instant) {
        Self::source_delivered_at(status, Source::Github, now);
    }

    fn source_delivered_at(status: &mut Snapshot, source: Source, now: Instant) {
        Self::observe(status, now);
        // Dropped and cursor-only frames prove the delivery pipe works too.
        if status.source(source).state == State::Connected {
            if Self::covers_polling(status, now) {
                status.healthy_since.get_or_insert(now);
            }
            status.last_delivery = Some(now);
        }
        Self::observe(status, now);
    }

    fn log_summary(&self) {
        let activity = std::mem::take(&mut self.0.lock().unwrap().activity);
        if activity.stored == 0 && activity.dropped.is_empty() {
            return;
        }
        let dropped: Vec<_> = activity
            .dropped
            .into_iter()
            .map(|((reason, event), count)| json!({"reason": reason, "event": event, "count": count}))
            .collect();
        tracing::info!(
            target: "relay",
            stored_count = activity.stored,
            dropped = %json!(dropped),
            "relay activity summary"
        );
    }

    #[cfg(test)]
    fn set(&self, state: State) {
        self.transition(Source::Github, state, None);
    }
    #[cfg(test)]
    fn rejected(&self, cause: RejectionCause) {
        self.transition(Source::Github, State::CredentialRejected, Some(cause));
    }
    fn transition(&self, source: Source, state: State, cause: Option<RejectionCause>) {
        let changed = {
            let mut status = self.0.lock().unwrap();
            let now = Instant::now();
            Self::observe(&mut status, now);
            let changed = status.source(source).state != state;
            if changed {
                if state == State::Connected {
                    status.source_mut(source).connected_since = Some(now);
                    status.source_mut(source).disconnected_at = None;
                } else if state == State::Reconnecting
                    && status.source(source).state == State::Connected
                    && Self::slow_at(&status, now)
                {
                    // Cursor replay can bridge a short transport outage without a full poll.
                    status.source_mut(source).disconnected_at = Some(now);
                    status.source_mut(source).connected_since = None;
                } else {
                    let prior = status.source(source);
                    let reconcile =
                        prior.state == State::Connected || prior.disconnected_at.is_some();
                    Self::fall_back(&mut status, state.name(), reconcile);
                    status.source_mut(source).connected_since = None;
                }
            }
            let current = status.source_mut(source);
            current.state = state;
            if state != State::Reconnecting {
                current.superseded = false;
                current.problem = None;
            }
            Self::observe(&mut status, now);
            changed
        };
        self.1.notify_one();
        if changed {
            log_transition(source, state, cause);
        }
    }
    #[cfg(test)]
    fn superseded(&self) {
        self.source_superseded(Source::Github);
    }
    fn source_superseded(&self, source: Source) {
        let changed = {
            let mut status = self.0.lock().unwrap();
            Self::observe(&mut status, Instant::now());
            let prior = status.source(source);
            let changed = prior.state != State::Reconnecting;
            let reconcile = prior.state == State::Connected || prior.disconnected_at.is_some();
            Self::fall_back(&mut status, "superseded", reconcile);
            let current = status.source_mut(source);
            current.state = State::Reconnecting;
            current.superseded = true;
            current.connected_since = None;
            Self::observe(&mut status, Instant::now());
            changed
        };
        self.1.notify_one();
        if changed {
            log_transition(source, State::Reconnecting, None);
        }
    }
    /// What the latest attempt to open a connection says about the way there.
    fn source_problem(&self, source: Source, problem: Option<ConnectProblem>) {
        let changed = {
            let mut status = self.0.lock().unwrap();
            let before = &mut status.source_mut(source).problem;
            std::mem::replace(before, problem) != problem
        };
        if let Some(problem) = problem.filter(|_| changed) {
            tracing::warn!(
                target: "relay",
                source = source.name(),
                cause = problem.code(),
                "the relay can't be reached through this computer's network"
            );
        }
    }
    fn event(&self, source: Source, received: String) {
        let mut status = self.0.lock().unwrap();
        let current = status.source_mut(source);
        current.last_event_at = Some(received);
        current.unacknowledged_event = false;
    }
    fn receiving_event(&self, source: Source) {
        self.0
            .lock()
            .unwrap()
            .source_mut(source)
            .unacknowledged_event = true;
    }
    fn reset_connection_backoff(&self, source: Source, failure: Failure, failures: &mut u32) {
        let status = self.0.lock().unwrap();
        let current = status.source(source);
        reset_failure_count(
            current.state,
            failure,
            current.unacknowledged_event,
            failures,
        );
    }
    #[cfg(test)]
    fn reset_clock(&self, reason: &'static str) {
        self.reset_source_clock(Source::Github, reason);
    }
    fn reset_source_clock(&self, source: Source, reason: &'static str) {
        let mut status = self.0.lock().unwrap();
        Self::observe(&mut status, Instant::now());
        status.healthy_since = None;
        status.last_clock_reset = reason;
        // A relay overflow marker (events lost on this source) triggers a catch-up for this
        // source's coverage only; it doesn't clear an outage still open on the other source.
        status.source_mut(source).disconnected_at = None;
        Self::observe(&mut status, Instant::now());
        self.1.notify_one();
    }
    #[cfg(test)]
    fn connected(&self, stream: String, reset: Option<CoverageReset>) {
        self.connected_at(stream, reset, Instant::now());
    }
    #[cfg(test)]
    fn connected_at(&self, stream: String, reset: Option<CoverageReset>, now: Instant) {
        self.source_connected_at(Source::Github, stream, reset, now);
    }
    fn source_connected_at(
        &self,
        source: Source,
        stream: String,
        reset: Option<CoverageReset>,
        now: Instant,
    ) {
        let mut status = self.0.lock().unwrap();
        Self::observe(&mut status, now);
        let prior = status.source(source);
        let disconnected = prior.disconnected_at;
        let clean_resume = disconnected
            .is_some_and(|since| now.saturating_duration_since(since) <= CLEAN_RECONNECT_WINDOW)
            && prior.stream_id.as_ref() == Some(&stream)
            && reset.is_none();
        if clean_resume {
            tracing::info!(
                target: "relay",
                reason = "clean_resume",
                disconnect_ms = now.saturating_duration_since(disconnected.unwrap()).as_millis(),
                is_stream_unchanged = true,
                reset = "none",
                "GitHub polling kept relay_slow"
            );
        } else if disconnected.is_some() || reset.is_some() {
            let reason = reset.map_or("stream_changed", |reset| reset.name());
            // A reset hello already queued reconciliation in its store transaction.
            Self::fall_back(&mut status, reason, reset.is_none());
            if reset.is_some() {
                status.reconcile_pending = false;
            }
        }
        let current = status.source_mut(source);
        current.unacknowledged_event = false;
        let changed = current.state != State::Connected;
        current.connected_since = if changed {
            Some(now)
        } else {
            current.connected_since
        };
        current.state = State::Connected;
        current.stream_id = Some(stream);
        current.disconnected_at = None;
        current.superseded = false;
        current.problem = None;
        Self::observe(&mut status, now);
        drop(status);
        self.1.notify_one();
        if changed {
            log_transition(source, State::Connected, None);
        }
    }
    fn fall_back(status: &mut Snapshot, reason: &'static str, reconcile: bool) {
        status.healthy_since = None;
        status.github.disconnected_at = None;
        status.apps.disconnected_at = None;
        status.last_clock_reset = reason;
        status.reconcile_pending |= reconcile;
    }
    fn observe(status: &mut Snapshot, now: Instant) -> bool {
        if status.sources().into_iter().any(|source| {
            source
                .disconnected_at
                .is_some_and(|since| now.saturating_duration_since(since) > CLEAN_RECONNECT_WINDOW)
        }) {
            Self::fall_back(status, "reconnect_timeout", true);
        }
        if status.healthy_since.is_some()
            && status
                .last_delivery
                .is_some_and(|last| now.saturating_duration_since(last) >= DELIVERY_SILENCE_LIMIT)
        {
            Self::fall_back(status, "relay_delivery_stale", true);
        }
        let slow = Self::slow_at(status, now);
        if slow != status.logged_slow {
            tracing::info!(
                target: "relay",
                mode = if slow { "relay_slow" } else { "normal" },
                reason = if slow { "healthy_relay_window_elapsed" } else { status.last_clock_reset },
                "GitHub polling mode changed"
            );
            status.logged_slow = slow;
        }
        slow
    }
    fn polling_deadline(&self) -> Option<Instant> {
        let status = self.0.lock().unwrap();
        let reconnect = status
            .sources()
            .into_iter()
            .filter_map(|source| source.disconnected_at)
            .min()
            .map(|since| since + CLEAN_RECONNECT_WINDOW + Duration::from_nanos(1));
        let delivery = status
            .healthy_since
            .zip(status.last_delivery)
            .map(|(since, last)| {
                let expires = last + DELIVERY_SILENCE_LIMIT;
                if status.logged_slow {
                    expires
                } else {
                    (since + HEALTHY_RELAY_WINDOW).min(expires)
                }
            });
        reconnect.into_iter().chain(delivery).min()
    }
    fn take_reconcile(&self) -> bool {
        let mut status = self.0.lock().unwrap();
        Self::observe(&mut status, Instant::now());
        std::mem::take(&mut status.reconcile_pending)
    }
    fn slow_at(status: &Snapshot, now: Instant) -> bool {
        Self::covers_polling(status, now)
            && status
                .healthy_since
                .is_some_and(|since| now.saturating_duration_since(since) >= HEALTHY_RELAY_WINDOW)
            && status
                .last_delivery
                .is_some_and(|last| now.saturating_duration_since(last) < DELIVERY_SILENCE_LIMIT)
    }
    fn covers_polling(status: &Snapshot, now: Instant) -> bool {
        let mut provisioned = status
            .sources()
            .into_iter()
            .filter(|source| source.state != State::NoCredential)
            .peekable();
        provisioned.peek().is_some()
            && provisioned.all(|source| {
                source.state == State::Connected
                    || source.disconnected_at.is_some_and(|since| {
                        now.saturating_duration_since(since) <= CLEAN_RECONNECT_WINDOW
                    })
            })
    }
    pub(crate) fn polling_status(&self) -> Value {
        let mut s = self.0.lock().unwrap();
        let now = Instant::now();
        let slow = Self::observe(&mut s, now);
        self.1.notify_one();
        json!({
            "mode": if slow { "relay_slow" } else { "normal" },
            "relay_state": s.github.state.name(),
            "connected_for_ms": s.connected_since().map(|since| now.saturating_duration_since(since).as_millis()),
            "healthy_for_ms": s.healthy_since.map(|since| now.saturating_duration_since(since).as_millis()),
            "delivering": Self::covers_polling(&s, now) && s.connected_since().is_some() && s.healthy_since.is_some(),
            "last_delivery_age_ms": s.last_delivery.map(|last| now.saturating_duration_since(last).as_millis()),
            "missed_events": s.missed_events,
            "last_clock_reset": s.last_clock_reset,
        })
    }
    pub fn status(&self) -> Value {
        let mut s = self.0.lock().unwrap();
        Self::observe(&mut s, Instant::now());
        let mut sources = vec![Self::source_status(&s, Source::Github)];
        if s.apps.state != State::NoCredential {
            sources.push(Self::source_status(&s, Source::Apps));
        }
        json!({"sources":sources})
    }
    fn source_status(s: &Snapshot, source: Source) -> Value {
        let state = s.source(source);
        json!({"source":source.name(),"state":state.state.name(),"last_event_at":state.last_event_at,"message":Self::message(s, source)})
    }
    pub(crate) fn app(&self) -> &GithubApp {
        &self.3
    }
    pub(crate) fn apps_state(&self) -> &'static str {
        match self.state(Source::Apps) {
            State::NoCredential => "disabled",
            state => state.name(),
        }
    }
    pub(crate) fn observe_app_ids(
        &self,
        store: &PlexusStore,
        ids: BTreeMap<String, i64>,
    ) -> Result<(), cortexkit_store::StoreError> {
        store.observe_relay_app_ids(&self.2, ids)
    }
    fn state(&self, source: Source) -> State {
        self.0.lock().unwrap().source(source).state
    }
    fn message(s: &Snapshot, source: Source) -> Option<Cow<'static, str>> {
        let status = s.source(source);
        if let Some(finding) = Self::degraded_source(s, source) {
            return Some(finding.text.into());
        }
        Self::state_message(status)
    }

    fn state_message(status: &SourceSnapshot) -> Option<Cow<'static, str>> {
        let message = status.state.message()?;
        Some(match status.problem {
            Some(problem) => format!("{message} {}", problem.text()).into(),
            None => message.into(),
        })
    }

    fn degraded_source(s: &Snapshot, source: Source) -> Option<Finding> {
        let status = s.source(source);
        if status.superseded {
            Some(Finding::degrades(SUPERSEDED_MESSAGE, Why::RelayReplaced))
        } else if status.state == State::Connected
            && s.last_clock_reset == "relay_missed_events"
            && s.healthy_since.is_none()
        {
            Some(Finding::degrades("The GitHub relay is connected but not delivering events; normal polling is active.", Why::RelaySilent))
        } else {
            let why = match status.state {
                State::CredentialRejected => Why::RelaySignIn,
                State::SourceNotServed => Why::RelayNotForAccount,
                _ => return None,
            };
            Some(Finding::degrades(
                Self::state_message(status)?.into_owned(),
                why,
            ))
        }
    }
    /// What the person should know while GitHub's notices can't come in because of
    /// this computer's network. It doesn't make the module degraded, as no
    /// reconnecting does: a degraded computer loses the GitHub watching role.
    pub(crate) fn unreachable_note(&self) -> Option<Finding> {
        let snapshot = self.0.lock().unwrap();
        let problem = snapshot
            .sources()
            .into_iter()
            .filter(|source| source.state == State::Reconnecting)
            .find_map(|source| source.problem)?;
        let mut finding = Finding::note(
            format!(
                "notices from GitHub can't come in through CortexKit's server: {}",
                problem.cause()
            ),
            Why::RelayUnreachable,
        );
        finding.after = problem.why(None).cause();
        Some(finding)
    }
    pub(crate) fn degraded_finding(&self) -> Option<Finding> {
        let mut snapshot = self.0.lock().unwrap();
        Self::observe(&mut snapshot, Instant::now());
        [Source::Github, Source::Apps]
            .into_iter()
            .find_map(|source| Self::degraded_source(&snapshot, source))
    }
}

impl plexus_core::scheduler::RelayPollingHealth for Status {
    fn slow_polling(&self) -> bool {
        let slow = Self::observe(&mut self.0.lock().unwrap(), Instant::now());
        self.1.notify_one();
        slow
    }

    fn record_poll_inserts(&self, activity_at_ms: &[i64], poll_started_at_ms: i64) {
        self.polled_at(
            activity_at_ms,
            poll_started_at_ms,
            plexus_core::storage::now_ms(),
            Instant::now(),
        );
    }
}

#[cfg(test)]
pub(crate) fn health_cause_cases() -> Vec<(&'static str, Finding)> {
    let status = Status::default();
    let mut cases = Vec::new();
    for (state, superseded, reset, code) in [
        (State::Connected, true, "process_started", "relay_replaced"),
        (
            State::Connected,
            false,
            "relay_missed_events",
            "relay_silent",
        ),
        (
            State::CredentialRejected,
            false,
            "process_started",
            "relay_sign_in",
        ),
        (
            State::SourceNotServed,
            false,
            "process_started",
            "relay_not_for_account",
        ),
    ] {
        let mut snapshot = status.0.lock().unwrap();
        snapshot.github.state = state;
        snapshot.github.superseded = superseded;
        snapshot.last_clock_reset = reset;
        cases.push((
            code,
            Status::degraded_source(&snapshot, Source::Github).unwrap(),
        ));
    }
    {
        let mut snapshot = status.0.lock().unwrap();
        snapshot.github.state = State::Reconnecting;
        snapshot.github.problem = ConnectProblem::from_code("proxy_unreachable");
    }
    let note = status.unreachable_note().unwrap();
    assert_eq!(note.after.as_ref().unwrap().code, "proxy_unreachable");
    cases.push(("relay_unreachable", note));
    cases
}

impl Status {
    fn polled_at(
        &self,
        activity_at_ms: &[i64],
        poll_started_at_ms: i64,
        now_ms: i64,
        now: Instant,
    ) {
        let mut status = self.0.lock().unwrap();
        Self::observe(&mut status, now);
        let Some(connected) = status.connected_since() else {
            return;
        };
        let connected_ms = now
            .saturating_duration_since(connected)
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let misses = activity_at_ms
            .iter()
            .filter(|&&activity| {
                poll_started_at_ms.saturating_sub(activity) > POLL_MISS_GRACE_MS
                    && activity >= now_ms.saturating_sub(connected_ms)
            })
            .count() as u64;
        if misses == 0 {
            return;
        }
        status.missed_events = status.missed_events.saturating_add(misses);
        Self::fall_back(&mut status, "relay_missed_events", true);
        tracing::warn!(
            target: "relay",
            reason = "relay_missed_events",
            missed_count = misses,
            "GitHub relay connected but not delivering"
        );
        Self::observe(&mut status, now);
        self.1.notify_one();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RejectionCause {
    Close4001,
    Http401AtConnect,
    InvalidAuthorizationHeader,
}

/// A key that the relay refused. It's tried once more every hour, because the
/// relay can be wrong, too.
struct Rejection {
    key: KeyMark,
    cause: RejectionCause,
    retry_at: tokio::time::Instant,
}

/// The keys of one source that the relay refused last: this computer's own one
/// and the shared one.
#[derive(Default)]
struct Rejections(Vec<Rejection>);

impl Rejections {
    fn of(&mut self, key: &RelayKey) -> Option<&mut Rejection> {
        let key = key.mark();
        self.0.iter_mut().find(|rejection| rejection.key == key)
    }

    fn holds(&mut self, key: &RelayKey) -> bool {
        self.of(key).is_some()
    }

    fn not_to_use_now(&self) -> Vec<KeyMark> {
        let now = tokio::time::Instant::now();
        self.0
            .iter()
            .filter(|rejection| now < rejection.retry_at)
            .map(|rejection| rejection.key.clone())
            .collect()
    }

    fn add(&mut self, key: &RelayKey, cause: RejectionCause) {
        self.accepted(key);
        self.0.truncate(1);
        self.0.insert(
            0,
            Rejection {
                key: key.mark(),
                cause,
                retry_at: tokio::time::Instant::now() + REJECTED_SIGN_IN_RETRY,
            },
        );
    }

    fn accepted(&mut self, key: &RelayKey) {
        let key = key.mark();
        self.0.retain(|rejection| rejection.key != key);
    }
}

impl RejectionCause {
    fn name(self) -> &'static str {
        match self {
            Self::Close4001 => "close_4001",
            Self::Http401AtConnect => "http_401_at_connect",
            Self::InvalidAuthorizationHeader => "invalid_authorization_header",
        }
    }
}

fn log_transition(source: Source, state: State, cause: Option<RejectionCause>) {
    if source == Source::Apps {
        match (state, cause) {
            (State::NoCredential, _) => {}
            (State::Connected | State::NotHome, _) => {
                tracing::info!(
                    target: "relay",
                    state = state.name(),
                    "relay github-apps state changed"
                )
            }
            (_, Some(cause)) => {
                tracing::warn!(
                    target: "relay",
                    state = state.name(),
                    cause = cause.name(),
                    "relay github-apps state changed"
                )
            }
            (_, None) => {
                tracing::warn!(
                    target: "relay",
                    state = state.name(),
                    "relay github-apps state changed"
                )
            }
        }
        return;
    }
    match (state, cause) {
        (State::Connected | State::NotHome, _) => {
            tracing::info!(target: "relay", state = state.name(), "relay state changed");
        }
        (State::CredentialRejected, Some(cause)) => {
            tracing::warn!(
                target: "relay",
                state = state.name(),
                cause = cause.name(),
                "relay state changed"
            );
        }
        _ => tracing::warn!(target: "relay", state = state.name(), "relay state changed"),
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireFrame<E> {
    Hello(Hello),
    Event(E),
}

#[derive(Deserialize)]
struct AppEvent {
    #[serde(default)]
    app_id: Value,
    #[serde(flatten)]
    event: Event<Option<i64>>,
}

enum Delivery {
    Github(Event),
    Apps(AppEvent),
}

impl Delivery {
    fn fields(&self) -> (u64, bool, String, String) {
        fn fields<I>(e: &Event<I>) -> (u64, bool, String, String) {
            (
                e.seq,
                matches!(e.stub, Some(Stub::Overflow)),
                e.received_at.clone(),
                e.event.clone(),
            )
        }
        match self {
            Self::Github(event) => fields(event),
            Self::Apps(app) => fields(&app.event),
        }
    }

    fn changes_app_repositories(&self) -> bool {
        matches!(self, Self::Github(event) if changes_app_repositories(event))
    }

    /// `None` leaves the event open, because this computer doesn't know yet
    /// whether a project has its repository.
    fn commit(
        &self,
        db: &PlexusStore,
        stream: &str,
        metadata: &AppRelayMetadata,
        app_watches_current: bool,
    ) -> Result<Option<CommitOutcome>, cortexkit_store::StoreError> {
        match self {
            Self::Github(event) => {
                db.commit_relay_event_or_leave_open(SOURCE, stream, event, app_watches_current)
            }
            Self::Apps(app) => db
                .commit_app_relay_event(
                    stream,
                    &app.event,
                    app.app_id.as_str().and_then(canonical_app_id),
                    metadata,
                )
                .map(Some),
        }
    }
}

fn read_frame(source: Source, text: &str) -> serde_json::Result<WireFrame<Delivery>> {
    match source {
        Source::Github => Ok(match serde_json::from_str::<WireFrame<Event>>(text)? {
            WireFrame::Hello(hello) => WireFrame::Hello(hello),
            WireFrame::Event(event) => WireFrame::Event(Delivery::Github(event)),
        }),
        Source::Apps => Ok(match serde_json::from_str::<WireFrame<AppEvent>>(text)? {
            WireFrame::Hello(hello) => WireFrame::Hello(hello),
            WireFrame::Event(event) => WireFrame::Event(Delivery::Apps(event)),
        }),
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Reconnecting,
    /// Reconnecting as well, and the person can do something about the cause.
    Unreachable(ConnectProblem),
    Rejected(RejectionCause),
    SourceNotServed,
    Superseded,
    NotHome,
}

type Socket = WebSocketStream<MaybeTlsStream<ProxyStream>>;

fn credential_failure_state(error: &plexus_core::CredentialError) -> State {
    if matches!(
        error,
        plexus_core::CredentialError::Permanent(plexus_core::PermanentCredentialError::NotFound)
    ) {
        State::NoCredential
    } else {
        State::Reconnecting
    }
}

fn reset_failure_count(
    state: State,
    failure: Failure,
    unacknowledged_event: bool,
    failures: &mut u32,
) {
    // A successful hello alone cannot clear the backoff for a webhook that
    // keeps breaking the connection before we can acknowledge it.
    if state == State::Connected && failure != Failure::Superseded && !unacknowledged_event {
        *failures = 0;
    }
}

fn local_store_failed<T>(
    operation: &str,
    result: Result<Result<T, cortexkit_store::StoreError>, tokio::task::JoinError>,
) -> bool {
    match result {
        Ok(Ok(_)) => false,
        Ok(Err(error)) => {
            tracing::warn!(target: "relay", operation, %error, "relay store failure");
            true
        }
        Err(error) => {
            tracing::warn!(target: "relay", operation, %error, "relay worker failure");
            true
        }
    }
}

async fn dial(url: &str, credential: &[u8], watcher: &Arc<RoleLease>) -> Result<Socket, Failure> {
    if !watcher.held() {
        return Err(Failure::NotHome);
    }
    let mut request = url
        .into_client_request()
        .map_err(|_| Failure::Reconnecting)?;
    let mut bearer = Zeroizing::new(b"Bearer ".to_vec());
    bearer.extend_from_slice(credential);
    let mut header = HeaderValue::from_bytes(&bearer)
        .map_err(|_| Failure::Rejected(RejectionCause::InvalidAuthorizationHeader))?;
    header.set_sensitive(true);
    request.headers_mut().insert("Authorization", header);
    plexus_core::tls::install_provider();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .expect("install_provider installed the default crypto provider");
    // client_config starts with no ALPN, matching tokio-tungstenite's previous
    // default rustls config: the WebSocket upgrade is HTTP/1.1 without ALPN.
    let tls = cortexkit_tls::client_config(provider.clone())
        .expect("the aws-lc-rs provider supports the default TLS protocol versions");
    let connector = Connector::Rustls(Arc::new(tls));
    // Do not format transport errors: peer replies may echo the Authorization header.
    let config = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(1_048_576))
        .max_frame_size(Some(1_048_576));
    let uri = request.uri();
    let scheme = uri.scheme_str().ok_or(Failure::Reconnecting)?.to_owned();
    let host = uri.host().ok_or(Failure::Reconnecting)?.to_owned();
    #[cfg(any(test, feature = "test-support"))]
    if !plexus_core::tests_stay_here::allows(&host) {
        return Err(Failure::Reconnecting);
    }
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "ws" { 80 } else { 443 });
    let started = tokio::time::Instant::now();
    let leg = watcher.begin_act().map_err(|()| Failure::NotHome)?;
    let connect_timeout = leg.as_ref().map_or(CONNECT_BOUND, |(_, remaining)| {
        CONNECT_BOUND.min(remaining.saturating_sub(started.elapsed()))
    });
    let open_until = (started + connect_timeout.min(OPEN_BOUND)).into_std();
    // Asking the computer's settings and its proxy is part of connecting: it needs
    // the lease and ends with it, too.
    let connect = async {
        let stream = ConnectOptions::new()
            .deadline(open_until)
            .proxy_tls(provider)
            .connect(&scheme, &host, port)
            .await
            .map_err(|error| unreachable(&error))?;
        client_async_tls_with_config(request, stream, Some(config), Some(connector))
            .await
            .map_err(connection_failure)
    };
    tokio::time::timeout(connect_timeout, connect)
        .await
        .map_err(|_| Failure::Reconnecting)?
        .map(|(socket, _)| {
            // The credential id is not secret. Logging it lets an operator match
            // this connection against the vault's current record and the relay's
            // list of live credentials when checking a rotation.
            if let Some(id) = credential_id(credential) {
                tracing::info!(target: "relay", credential_id = %id, "relay connection opened");
            }
            socket
        })
}

/// The public id inside a relay credential,
/// `ckwr_<account>.<id>.<key_id>.<mac>.<secret>`: the second dot-separated
/// field, a 26-character ULID. The relay requires exactly five fields. Returns
/// `None` for anything else, so a credential in an unexpected format is never
/// logged in part. The MAC and secret fields are never returned.
fn credential_id(credential: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(credential).ok()?;
    if !text.starts_with("ckwr_") {
        return None;
    }
    let fields: Vec<&str> = text.split('.').collect();
    if fields.len() != 5 {
        return None;
    }
    let id = fields[1];
    // Crockford base32, as ULIDs use: digits and upper-case letters except I, L, O, U.
    let is_ulid = id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)));
    is_ulid.then_some(id)
}

/// The cause of a failed connection as one of our fixed names; the error's own text
/// goes nowhere.
fn unreachable(error: &(dyn std::error::Error + 'static)) -> Failure {
    ConnectProblem::of(error).map_or(Failure::Reconnecting, Failure::Unreachable)
}

fn connection_failure(error: tungstenite::Error) -> Failure {
    match error {
        tungstenite::Error::Http(response) if response.status() == StatusCode::UNAUTHORIZED => {
            Failure::Rejected(RejectionCause::Http401AtConnect)
        }
        tungstenite::Error::Http(response)
            if response.status() == StatusCode::NOT_FOUND
                && response.body().as_deref() == Some(b"{\"error\":\"unknown_source\"}") =>
        {
            Failure::SourceNotServed
        }
        // A refused certificate. The library's own error skips the one inside when
        // it's asked for its sources.
        tungstenite::Error::Io(error) => unreachable(&error),
        _ => Failure::Reconnecting,
    }
}

async fn protocol_error<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
) -> Failure {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Library(4400),
            reason: "invalid relay protocol".into(),
        })))
        .await;
    tracing::warn!(target: "relay", "relay protocol error; reconnecting");
    Failure::Reconnecting
}

#[cfg(test)]
async fn consume<S: AsyncRead + AsyncWrite + Unpin>(
    socket: WebSocketStream<S>,
    store: Arc<PlexusStore>,
    status: &Status,
    watcher: &RoleLease,
) -> Failure {
    let sign_in = status.app().sign_in_use(SignIn::PublicApp);
    consume_source(
        Source::Github,
        socket,
        store,
        status,
        watcher,
        false,
        sign_in,
    )
    .await
}

async fn consume_source<S: AsyncRead + AsyncWrite + Unpin>(
    source: Source,
    mut socket: WebSocketStream<S>,
    store: Arc<PlexusStore>,
    status: &Status,
    watcher: &RoleLease,
    fleet: bool,
    mut sign_in: SignInUse,
) -> Failure {
    let mut stream = None;
    let mut next = 0;
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_PERIOD, PING_PERIOD);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut claim = watcher.decisions();
    let mut received_at = tokio::time::Instant::now();
    loop {
        let message = tokio::select! {
            _ = tokio::time::sleep_until(received_at + RECEIVE_DEADLINE) => return Failure::Reconnecting,
            _ = async { let _ = claim.wait_for(|held| !*held).await; } => return Failure::NotHome,
            // The next connection reads the sign-in again, or finds that it is gone.
            _ = sign_in.replaced() => return Failure::Reconnecting,
            _ = ping.tick() => { if !matches!(tokio::time::timeout_at(received_at + RECEIVE_DEADLINE, socket.send(Message::Ping(Vec::new().into()))).await, Ok(Ok(()))) { return Failure::Reconnecting; } continue; }
            message = socket.next() => message,
        };
        received_at = tokio::time::Instant::now();
        match message {
            Some(Ok(Message::Text(text))) => {
                let Ok(frame) = read_frame(source, &text) else {
                    return protocol_error(&mut socket).await;
                };
                match frame {
                    WireFrame::Hello(hello) if stream.is_none() => {
                        // Validate source before opening a cursor, admitting an event or sending an ack.
                        if hello.source != source.name() {
                            return protocol_error(&mut socket).await;
                        }
                        next = hello.oldest_seq.max(hello.last_acked_seq.saturating_add(1));
                        let db = Arc::clone(&store);
                        let stream_id = hello.stream_id.clone();
                        let hello_result = tokio::task::spawn_blocking(move || {
                            if fleet {
                                db.fleet_relay_hello(source.name(), &hello)
                            } else {
                                db.relay_hello(source.name(), &hello)
                            }
                        })
                        .await;
                        let reset = match hello_result {
                            Ok(Ok(reset)) => reset,
                            failure => {
                                local_store_failed("hello", failure);
                                return Failure::Reconnecting;
                            }
                        };
                        stream = Some(stream_id);
                        status.source_connected_at(
                            source,
                            stream.as_ref().unwrap().clone(),
                            reset,
                            Instant::now(),
                        );
                    }
                    WireFrame::Event(mut event) if stream.is_some() => {
                        let (seq, overflow, received, event_type) = event.fields();
                        let list_changed = event.changes_app_repositories();
                        status.receiving_event(source);
                        if seq != next {
                            return protocol_error(&mut socket).await;
                        }
                        let give_up = tokio::time::Instant::now() + APP_WATCHES_BOUND;
                        // One received frame at a time bounds our queue below the relay's 64-frame window.
                        let outcome = loop {
                            let stream_id = stream.as_ref().unwrap().clone();
                            let db = Arc::clone(&store);
                            let metadata = Arc::clone(&status.2);
                            let current = status.app().watches_current();
                            let committed = tokio::task::spawn_blocking(move || {
                                event
                                    .commit(&db, &stream_id, &metadata, current)
                                    .map(|outcome| (outcome, event))
                            })
                            .await;
                            match committed {
                                Ok(Ok((Some(outcome), _))) => break outcome,
                                Ok(Ok((None, open))) => event = open,
                                failure => {
                                    local_store_failed("event commit", failure);
                                    return Failure::Reconnecting;
                                }
                            }
                            tokio::select! {
                                _ = status.app().until_watches_current() => {}
                                _ = async { let _ = claim.wait_for(|held| !*held).await; } => return Failure::NotHome,
                                _ = sign_in.replaced() => return Failure::Reconnecting,
                                _ = tokio::time::sleep_until(give_up) => {
                                    log_event_left_open(seq);
                                    return Failure::Reconnecting;
                                }
                            }
                        };
                        // Count stored and dropped outcomes after commit, even if the acknowledgement fails.
                        let committed_marker = overflow && outcome == CommitOutcome::CursorOnly;
                        status.source_committed(source, outcome, event_type);
                        if committed_marker {
                            status.reset_source_clock(source, "overflow");
                        }
                        if list_changed {
                            status.app().read_list();
                        }
                        #[cfg(test)]
                        if let Some(after_commit) =
                            status.0.lock().unwrap().after_event_commit.take()
                        {
                            after_commit();
                        }
                        if fleet {
                            if let Err(failure) = await_checkpoint(
                                &store,
                                source,
                                stream.as_ref().unwrap(),
                                seq,
                                watcher,
                            )
                            .await
                            {
                                return failure;
                            }
                        }
                        // In fleet mode even a committed local frame needs a hub checkpoint before acknowledgement.
                        let Ok(leg) = watcher.begin_act() else {
                            return Failure::NotHome;
                        };
                        let send = socket.send(Message::Text(
                            format!("{{\"type\":\"ack\",\"through_seq\":{seq}}}").into(),
                        ));
                        let acknowledged = match leg {
                            Some((_permit, time)) => {
                                matches!(tokio::time::timeout(time, send).await, Ok(Ok(())))
                            }
                            None => send.await.is_ok(),
                        };
                        if !acknowledged {
                            return Failure::Reconnecting;
                        }
                        status.event(source, received);
                        next = seq + 1;
                    }
                    _ => return protocol_error(&mut socket).await,
                }
            }
            Some(Ok(Message::Close(frame))) => {
                return match frame.map(|frame| u16::from(frame.code)) {
                    Some(4001) => Failure::Rejected(RejectionCause::Close4001),
                    Some(4009) => Failure::Superseded,
                    _ => Failure::Reconnecting,
                }
            }
            Some(Ok(Message::Ping(_))) => {
                if socket.flush().await.is_err() {
                    return Failure::Reconnecting;
                }
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(_)) => return protocol_error(&mut socket).await,
            _ => return Failure::Reconnecting,
        }
    }
}

// The generator that lists every log sentence can't see one inside `select!`.
fn log_event_left_open(seq: u64) {
    tracing::warn!(
        target: "relay",
        seq,
        "the GitHub app's repositories aren't matched with the projects yet; the event waits at the relay"
    );
}

async fn await_checkpoint(
    store: &Arc<PlexusStore>,
    source: Source,
    stream: &str,
    seq: u64,
    watcher: &RoleLease,
) -> Result<(), Failure> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !watcher.held() {
                return Err(Failure::NotHome);
            }
            let db = store.clone();
            let stream = stream.to_owned();
            match tokio::task::spawn_blocking(move || {
                db.fleet_relay_checkpoint(source.name(), &stream, seq)
            })
            .await
            {
                Ok(Ok(true)) => return Ok(()),
                Ok(Ok(false)) => tokio::time::sleep(Duration::from_millis(25)).await,
                _ => return Err(Failure::Reconnecting),
            }
        }
    })
    .await
    .unwrap_or(Err(Failure::Reconnecting))
}

#[cfg(test)]
pub(super) async fn await_github_checkpoint_for_test(
    store: &Arc<PlexusStore>,
    stream: &str,
    seq: u64,
    watcher: &RoleLease,
) -> bool {
    await_checkpoint(store, Source::Github, stream, seq, watcher)
        .await
        .is_ok()
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_with_urls(state, stop, URL, APPS_URL)
}

pub(super) fn spawn_with_urls(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
    github_url: impl AsRef<str> + Send + 'static,
    apps_url: impl AsRef<str> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let github_url = github_url.as_ref();
        let apps_url = apps_url.as_ref();
        let Some(ready) = &state.runtime.fleet_watch_ready else {
            return run_sources(
                github_url,
                Some(apps_url),
                state.store().clone(),
                state.runtime.credential_source().clone(),
                state.runtime.watch_github.clone(),
                &state.health.relay,
                stop,
            )
            .await;
        };
        let mut ready = ready.subscribe();
        let mut stop = stop;
        loop {
            tokio::select! {
                _ = stop.recv() => return,
                online = ready.wait_for(|ready| *ready) => { if online.is_err() { return; } },
            }
            let (_stop, on_disconnect) = mpsc::channel(1);
            tokio::select! {
                _ = stop.recv() => return,
                _ = ready.wait_for(|ready| !*ready) => {},
                _ = run_sources_inner(
                    github_url, Some(apps_url), state.store().clone(), state.runtime.credential_source().clone(),
                    state.runtime.watch_github.clone(), &state.health.relay, on_disconnect, true,
                ) => return,
            }
        }
    })
}

#[cfg(test)]
async fn run(
    url: &str,
    store: Arc<PlexusStore>,
    credentials: Arc<dyn CredentialSource>,
    watcher: Arc<RoleLease>,
    status: &Status,
    stop: mpsc::Receiver<()>,
) {
    run_sources(url, None, store, credentials, watcher, status, stop).await;
}

async fn run_sources(
    github_url: &str,
    apps_url: Option<&str>,
    store: Arc<PlexusStore>,
    credentials: Arc<dyn CredentialSource>,
    watcher: Arc<RoleLease>,
    status: &Status,
    stop: mpsc::Receiver<()>,
) {
    run_sources_inner(
        github_url,
        apps_url,
        store,
        credentials,
        watcher,
        status,
        stop,
        false,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_sources_inner(
    github_url: &str,
    apps_url: Option<&str>,
    store: Arc<PlexusStore>,
    credentials: Arc<dyn CredentialSource>,
    watcher: Arc<RoleLease>,
    status: &Status,
    mut stop: mpsc::Receiver<()>,
    fleet: bool,
) {
    let github = run_connections(
        Source::Github,
        github_url,
        store.clone(),
        credentials.clone(),
        watcher.clone(),
        status,
        fleet,
    );
    let apps = async {
        match apps_url {
            Some(url) => {
                run_connections(
                    Source::Apps,
                    url,
                    store.clone(),
                    credentials,
                    watcher,
                    status,
                    fleet,
                )
                .await
            }
            None => std::future::pending().await,
        }
    };
    tokio::pin!(github, apps);
    // The outer relay loop survives reconnects and credential waits without a separate task.
    let mut summary =
        tokio::time::interval_at(tokio::time::Instant::now() + SUMMARY_PERIOD, SUMMARY_PERIOD);
    summary.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let deadline = status.polling_deadline();
        tokio::select! {
            _ = stop.recv() => return,
            _ = &mut github => return,
            _ = &mut apps => return,
            _ = summary.tick() => status.log_summary(),
            _ = status.1.notified() => {},
            _ = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending().await,
                }
            } => {},
        }
        // Run even while credential lookup, dialing or receiving a hello is stalled.
        if status.take_reconcile() {
            let db = store.clone();
            local_store_failed(
                "disconnect reconcile",
                tokio::task::spawn_blocking(move || db.relay_disconnected()).await,
            );
        }
    }
}

async fn run_connections(
    source: Source,
    url: &str,
    store: Arc<PlexusStore>,
    credentials: Arc<dyn CredentialSource>,
    watcher: Arc<RoleLease>,
    status: &Status,
    fleet: bool,
) {
    let mut rejections = Rejections::default();
    let mut failures = 0u32;
    let mut delay = Duration::ZERO;
    let mut credential_recheck = INITIAL_CREDENTIAL_RECHECK;
    let mut claim = watcher.decisions();
    let mut sign_in = status.app().sign_in_news(source.sign_in());
    let mut standing_by = false;
    loop {
        tokio::select! {
            _ = claim.changed() => {},
            // The status owns the sender, so this can't end.
            _ = sign_in.changed() => { credential_recheck = INITIAL_CREDENTIAL_RECHECK; },
            _ = tokio::time::sleep(delay) => {},
        }
        if !watcher.held() {
            standing_by = true;
            if status.state(source) != State::NotHome {
                status.transition(source, State::NotHome, None);
            }
            delay = NOT_HOME_RECHECK;
            continue;
        }
        if std::mem::take(&mut standing_by) && source == Source::Github {
            status.app().took_over();
        }
        sign_in.borrow_and_update();
        let sign_in_use = status.app().sign_in_use(source.sign_in());
        let provider = credentials.clone();
        let not_now = rejections.not_to_use_now();
        let credential = tokio::task::spawn_blocking(move || {
            relay_key::read(provider.as_ref(), source.sign_in(), |key| {
                not_now.contains(key)
            })
        })
        .await;
        let credential = match credential {
            Ok(Ok(credential)) => credential,
            Ok(Err(error)) => {
                let state = credential_failure_state(&error);
                if source == Source::Github {
                    if state != State::NoCredential {
                        tracing::warn!(
                            target: "relay",
                            code = error.class(),
                            "relay credential lookup failed"
                        );
                    } else if status.state(source) != State::NoCredential {
                        // Webhooks are optional, so a computer without the key
                        // is in order. The next lookups find the same.
                        tracing::info!(
                            target: "relay",
                            "no relay key is stored; GitHub is watched by polling alone until there is one"
                        );
                    }
                    status.transition(source, state, None);
                } else if state == State::NoCredential
                    || status.state(source) != State::NoCredential
                {
                    status.transition(source, state, None);
                }
                delay = credential_recheck_delay(&mut credential_recheck);
                continue;
            }
            Err(error) => {
                if source == Source::Github || status.state(source) != State::NoCredential {
                    tracing::warn!(
                        target: "relay",
                        %error,
                        "relay credential lookup worker failed"
                    );
                    status.transition(source, State::Reconnecting, None);
                }
                delay = credential_recheck_delay(&mut credential_recheck);
                continue;
            }
        };
        let rejected = rejections.of(&credential);
        let retrying_rejection = rejected.is_some();
        if let Some(rejection) = rejected {
            status.transition(source, State::CredentialRejected, Some(rejection.cause));
            let now = tokio::time::Instant::now();
            if now < rejection.retry_at {
                delay =
                    credential_recheck_delay(&mut credential_recheck).min(rejection.retry_at - now);
                continue;
            }
            rejection.retry_at = now + REJECTED_SIGN_IN_RETRY;
        }
        credential_recheck = INITIAL_CREDENTIAL_RECHECK;
        // A periodic retry of a source the relay does not serve keeps that
        // state rather than flapping through `reconnecting` on every attempt.
        if !retrying_rejection && status.state(source) != State::SourceNotServed {
            status.transition(source, State::Reconnecting, None);
        }
        let failure = async {
            let socket =
                tokio::time::timeout(CONNECT_BOUND, dial(url, credential.secret(), &watcher))
                    .await
                    .map_err(|_| Failure::Reconnecting)??;
            Ok::<_, Failure>(
                consume_source(
                    source,
                    socket,
                    store.clone(),
                    status,
                    &watcher,
                    fleet,
                    sign_in_use,
                )
                .await,
            )
        }
        .await
        .unwrap_or_else(|failure| failure);
        status.reset_connection_backoff(source, failure, &mut failures);
        if status.state(source) == State::Connected && failure != Failure::Superseded {
            rejections.accepted(&credential);
            credential_recheck = INITIAL_CREDENTIAL_RECHECK;
        }
        match failure {
            Failure::Rejected(cause) => {
                rejections.add(&credential, cause);
                if cause != RejectionCause::InvalidAuthorizationHeader {
                    credential.report_ended(credentials.as_ref());
                }
                if source == Source::Github {
                    status.app().sign_in_refused(credential.mark());
                }
                status.transition(source, State::CredentialRejected, Some(cause));
                delay = credential_recheck_delay(&mut credential_recheck);
            }
            // The relay may start serving this source later (the account
            // enables it), so ask again at the credential recheck interval
            // instead of parking until a restart.
            Failure::SourceNotServed => {
                status.transition(source, State::SourceNotServed, None);
                delay = CREDENTIAL_RECHECK;
            }
            Failure::Superseded => {
                status.source_superseded(source);
                status.transition(source, State::Reconnecting, None);
                if !watcher.held() {
                    delay = CREDENTIAL_RECHECK;
                } else {
                    failures = failures.saturating_add(1);
                    delay = backoff(failures);
                }
            }
            Failure::NotHome => {
                status.transition(source, State::NotHome, None);
                delay = NOT_HOME_RECHECK;
            }
            Failure::Reconnecting | Failure::Unreachable(_) => {
                if !rejections.holds(&credential) {
                    status.transition(source, State::Reconnecting, None);
                }
                status.source_problem(
                    source,
                    match failure {
                        Failure::Unreachable(problem) => Some(problem),
                        _ => None,
                    },
                );
                failures = failures.saturating_add(1);
                delay = backoff(failures);
            }
        }
    }
}

fn backoff(failures: u32) -> Duration {
    Duration::from_millis(plexus_core::backoff::doubling_ms(
        1_000, failures, 9, 300_000,
    ))
}
/// Kept apart from `backoff`: the connection loop carries this delay itself as
/// its state (reset to `INITIAL_CREDENTIAL_RECHECK` once a usable credential is
/// read), not a failure count, and its base is five seconds rather than one.
fn credential_recheck_delay(next: &mut Duration) -> Duration {
    let delay = *next;
    *next = (*next * 2).min(CREDENTIAL_RECHECK);
    delay
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "relay_tls_tests.rs"]
mod tls_tests;

#[cfg(test)]
#[path = "relay_proxy_tests.rs"]
mod proxy_tests;
