//! Keep the repositories of CortexKit's public GitHub app current on this
//! computer, and match them with the person's projects.
//!
//! Every computer with the relay's sign-in does this by itself. It costs
//! nothing, a computer that takes over the watching knows at once what belongs
//! to whom, and all of them can show it. The list comes from CortexKit's relay
//! and not from GitHub, so it doesn't need the GitHub watching role.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use plexus_core::clock::due_or_now;
use plexus_core::credentials::{vault_start, CredentialError, PermanentCredentialError};
use plexus_core::github_app_list::{self, AppListError};
use plexus_core::repository_ownership::{run_app_and_report, OwnershipResume, StopReason};
use plexus_core::storage::github_app::AppSignIn;
use serde_json::Value;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;

use crate::relay_key::{self, KeyMark, SignIn};
use crate::web_search_auto::retry_delay_ms;
use crate::ModuleState;

const URL: &str = "https://hooks.cortexkit.io/v1/relay/github/repositories";

const HOUR_MS: i64 = 3_600_000;
/// The person's computers were often started together. Up to this much more
/// than an hour keeps them from all asking in the same second.
const SPREAD_MS: u32 = 600_000;
/// Several events can come at once, for example one per repository.
const PAUSE_MS: i64 = 10_000;
/// How often to look in the vault while nothing says that a sign-in came or
/// changed. An older vault doesn't list these records.
const RECHECK_MS: i64 = 300_000;
const REFUSED_KEY_RETRY: Duration = Duration::from_secs(3600);
/// How long after a takeover events of an unknown repository are left at the
/// relay. While one waits, every later event waits behind it, so a list that
/// can't be read or matched for longer mustn't stop them all.
const UNPLACED_BOUND: Duration = Duration::from_secs(10 * 60);

/// What the vault's list says about one of the sign-ins.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
enum Listed {
    /// The list can't answer, because it doesn't show the permission to read
    /// this record. An older vault, and any vault shortly after a start.
    #[default]
    Unknown,
    Absent,
    Active {
        incarnation: String,
        record_version: u64,
    },
    /// The record is there, but the vault knows that it doesn't work.
    Refused,
}

fn listed(reply: &Value, id: &str) -> Listed {
    let rows = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array);
    let Some(rows) = rows else {
        return Listed::Unknown;
    };
    let Some(row) = rows.iter().find(|row| row["id"] == id) else {
        let may_read = reply
            .pointer("/result/grant_tuples")
            .and_then(Value::as_array)
            .is_some_and(|grants| {
                grants.iter().any(|grant| {
                    grant["operation"] == "read"
                        && grant["selector_kind"] == "exact"
                        && grant["selector"] == id
                })
            });
        return if may_read {
            Listed::Absent
        } else {
            Listed::Unknown
        };
    };
    match row["state"].as_str() {
        Some("needs_reauth" | "retired" | "corrupt") => Listed::Refused,
        Some("active") => row["incarnation"]
            .as_str()
            .zip(row["record_version"].as_u64())
            .map_or(Listed::Unknown, |(incarnation, record_version)| {
                Listed::Active {
                    incarnation: incarnation.into(),
                    record_version,
                }
            }),
        _ => Listed::Unknown,
    }
}

/// What the list says about the key that [`relay_key::read`] finds. While the
/// computer's own key works, it doesn't matter when the shared one is deleted.
fn listed_key(reply: &Value, sign_in: SignIn) -> Listed {
    let own = listed(reply, sign_in.own());
    if matches!(own, Listed::Active { .. }) {
        return own;
    }
    match listed(reply, sign_in.shared()) {
        Listed::Absent if own == Listed::Refused => own,
        shared => shared,
    }
}

/// Counts what the vault's list told about a sign-in.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SignInNews {
    /// Anything new, which ends a wait for a sign-in.
    any: u64,
    /// The sign-in that was known before is another one now, or gone. An open
    /// connection still uses the old one.
    replaced: u64,
}

/// Tells an open connection when the sign-in it uses is replaced or gone. Make
/// it before reading the sign-in, so that no change in between is lost.
pub(crate) struct SignInUse {
    news: watch::Receiver<SignInNews>,
    replaced_before: u64,
}

impl SignInUse {
    pub(crate) async fn replaced(&mut self) {
        let before = self.replaced_before;
        let gone = self
            .news
            .wait_for(|news| news.replaced != before)
            .await
            .is_err();
        if gone {
            std::future::pending::<()>().await;
        }
    }
}

/// What the other tasks tell the one in this file.
#[derive(Default)]
struct Requests {
    listed: [Listed; 2],
    read_list: bool,
    match_projects: bool,
    /// How often this computer began to receive the app's events, and when it
    /// did last.
    takeovers: u64,
    taken_over_at: Option<Instant>,
    /// The keys that the relay refused last, one of this computer's own and the
    /// shared one. They are tried once more after an hour, because the person
    /// can switch GitHub on again at the relay.
    refused: Vec<(KeyMark, Instant)>,
}

impl Requests {
    fn refuse(&mut self, key: KeyMark) {
        self.accepted(&key);
        self.refused.truncate(1);
        self.refused.insert(0, (key, Instant::now()));
    }

    fn accepted(&mut self, key: &KeyMark) {
        self.refused.retain(|(refused, _)| refused != key);
    }

    fn is_refused(&self, key: &KeyMark) -> bool {
        self.refused
            .iter()
            .any(|(refused, at)| refused == key && at.elapsed() < REFUSED_KEY_RETRY)
    }
}

#[derive(Default)]
pub(crate) struct GithubApp {
    requests: Mutex<Requests>,
    wake: Notify,
    news: [watch::Sender<SignInNews>; 2],
    /// The latest takeover since which the list was read completely and its
    /// repositories were matched with the projects.
    current_since: watch::Sender<u64>,
}

impl GithubApp {
    fn requests(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn sign_in_news(&self, sign_in: SignIn) -> watch::Receiver<SignInNews> {
        self.news[sign_in as usize].subscribe()
    }

    pub(crate) fn sign_in_use(&self, sign_in: SignIn) -> SignInUse {
        let news = self.sign_in_news(sign_in);
        let replaced_before = news.borrow().replaced;
        SignInUse {
            news,
            replaced_before,
        }
    }

    /// Follow the vault's list of what this module may use.
    pub(crate) fn observe_vault_list(&self, reply: &Value) {
        for sign_in in SignIn::ALL {
            let index = sign_in as usize;
            let now = listed_key(reply, sign_in);
            let before = {
                let mut requests = self.requests();
                if now == Listed::Unknown || now == requests.listed[index] {
                    continue;
                }
                if sign_in == SignIn::PublicApp {
                    requests.read_list = true;
                }
                std::mem::replace(&mut requests.listed[index], now)
            };
            self.news[index].send_modify(|news| {
                news.any += 1;
                if before != Listed::Unknown {
                    news.replaced += 1;
                }
            });
            self.wake.notify_one();
        }
    }

    /// The app may see other repositories now.
    pub(crate) fn read_list(&self) {
        self.requests().read_list = true;
        self.wake.notify_one();
    }

    /// This computer begins to receive the app's events. Its list can be an
    /// hour old, so until a new one is matched with the projects, a repository
    /// without a watch may be one that it just doesn't know yet.
    pub(crate) fn took_over(&self) {
        {
            let mut requests = self.requests();
            requests.takeovers += 1;
            requests.taken_over_at = Some(Instant::now());
            requests.read_list = true;
        }
        self.wake.notify_one();
    }

    /// Whether a repository without a watch of the app is taken to have none:
    /// because it is known, or because it took too long to find out.
    pub(crate) fn watches_current(&self) -> bool {
        let requests = self.requests();
        *self.current_since.borrow() == requests.takeovers
            || requests
                .taken_over_at
                .is_some_and(|at| at.elapsed() >= UNPLACED_BOUND)
    }

    pub(crate) async fn until_watches_current(&self) {
        let takeovers = self.requests().takeovers;
        let mut since = self.current_since.subscribe();
        // The sender lives in `self`, so the wait can't end without a value.
        let _ = since.wait_for(|since| *since == takeovers).await;
    }

    #[cfg(test)]
    pub(crate) fn wants_the_list(&self) -> bool {
        self.requests().read_list
    }

    /// The projects or their folders changed.
    pub(crate) fn match_projects(&self) {
        self.requests().match_projects = true;
        self.wake.notify_one();
    }

    /// The relay refused this sign-in when it was used for the events.
    pub(crate) fn sign_in_refused(&self, key: KeyMark) {
        {
            let mut requests = self.requests();
            requests.refuse(key);
            requests.read_list = true;
        }
        self.wake.notify_one();
    }
}

/// When to do what next. All times are wall-clock milliseconds.
struct Schedule {
    started: Instant,
    spread_ms: i64,
    next_read: i64,
    /// Not even an event may cause a reading before this.
    earliest_read: i64,
    read_delay: Option<i64>,
    next_match: i64,
    match_delay: Option<i64>,
    resume: OwnershipResume,
    /// The takeover after which the stored list was read.
    listed_since: u64,
}

impl Schedule {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            spread_ms: i64::from(getrandom::u32().unwrap_or_default() % SPREAD_MS),
            next_read: 0,
            earliest_read: 0,
            read_delay: None,
            next_match: 0,
            match_delay: None,
            resume: Default::default(),
            listed_since: 0,
        }
    }

    fn wait(&self, now: i64) -> Duration {
        let next = self.next_read.min(self.next_match);
        Duration::from_millis(next.saturating_sub(now).clamp(0, HOUR_MS * 2) as u64)
    }

    /// It asks the vault, the relay and the project registry, so it blocks.
    fn round(&mut self, state: &ModuleState, url: &str, now: i64) {
        let longest = HOUR_MS + i64::from(SPREAD_MS);
        self.earliest_read = due_or_now(self.earliest_read, longest, now);
        self.next_read = due_or_now(self.next_read, longest, now);
        self.next_match = due_or_now(self.next_match, longest, now);
        let app = state.health.relay.app();
        let (read, matching, takeovers, unusable) = {
            let mut requests = app.requests();
            (
                std::mem::take(&mut requests.read_list),
                std::mem::take(&mut requests.match_projects),
                requests.takeovers,
                matches!(
                    requests.listed[SignIn::PublicApp as usize],
                    Listed::Absent | Listed::Refused
                ),
            )
        };
        let listed_since = self.listed_since;
        if read {
            self.next_read = self.next_read.min(self.earliest_read.max(now));
        }
        // The pauses are for the relay. What the vault says about the sign-in
        // counts at once, and nobody asks the relay without one that works.
        let due = self.next_read <= now || (read && unusable);
        let changed = due && self.read(state, url, now, takeovers);
        // Events may wait for the match after a takeover, also when the list
        // is the same as before.
        let taken_over = self.listed_since != listed_since;
        if matching {
            self.resume.projects_changed();
        }
        if matching || changed || taken_over || self.next_match <= now {
            self.match_projects(state, now);
        }
    }

    /// Read the list if there is a sign-in. `takeovers` is the number of them
    /// before this reading. Returns whether the list changed.
    fn read(&mut self, state: &ModuleState, url: &str, now: i64, takeovers: u64) -> bool {
        let store = state.store();
        let app = state.health.relay.app();
        let listed = app.requests().listed[SignIn::PublicApp as usize].clone();
        // Another sign-in doesn't end a pause that the relay asked for.
        self.next_read = now.saturating_add(RECHECK_MS).max(self.earliest_read);
        let credentials = state.runtime.credential_source();
        let credential = match &listed {
            Listed::Absent => {
                self.signed_out(state);
                return false;
            }
            Listed::Refused => {
                store.set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
                return false;
            }
            Listed::Active { .. } | Listed::Unknown => {
                relay_key::read(credentials.as_ref(), SignIn::PublicApp, |key| {
                    app.requests().is_refused(key)
                })
            }
        };
        let credential = match credential {
            Ok(credential) => credential,
            Err(CredentialError::AuthRequired) => {
                store.set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
                return false;
            }
            Err(CredentialError::Permanent(PermanentCredentialError::NotFound))
                if listed == Listed::Unknown =>
            {
                let since_start = self.started.elapsed();
                match vault_start::next_check(since_start) {
                    // The vault may not know this module yet.
                    Some(check) => {
                        let wait = (check - since_start).as_millis() as i64;
                        self.next_read = now.saturating_add(wait.max(1));
                    }
                    None => self.signed_out(state),
                }
                return false;
            }
            // The vault is locked or restarting, or it contradicts its list.
            Err(_) => {
                self.next_read = now.saturating_add(retry_delay_ms(None));
                return false;
            }
        };
        if app.requests().is_refused(&credential.mark()) {
            store.set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
            return false;
        }
        store.set_github_app_sign_in(Some(AppSignIn::Connected));
        self.earliest_read = now.saturating_add(PAUSE_MS);
        match github_app_list::read(url, credential.secret()) {
            Ok(github_app_list::AppRepositoryList {
                repositories: listed,
                ended,
                held,
            }) => {
                app.requests().accepted(&credential.mark());
                self.read_delay = None;
                self.next_read = now.saturating_add(HOUR_MS + self.spread_ms);
                match store.replace_github_app_list(&listed, &ended, &held, now) {
                    Ok(changed) => {
                        self.listed_since = takeovers;
                        if changed {
                            tracing::info!(
                                target: "relay",
                                repository_count = listed.len(),
                                "the GitHub app may see other repositories now"
                            );
                        }
                        changed
                    }
                    Err(error) => {
                        tracing::warn!(
                            target: "relay",
                            %error,
                            "the GitHub app's repositories could not be stored"
                        );
                        self.next_read = now.saturating_add(retry_delay_ms(None));
                        false
                    }
                }
            }
            Err(AppListError::Refused) => {
                app.requests().refuse(credential.mark());
                self.failed(state, "unauthorized", RECHECK_MS, now);
                credential.report_ended(credentials.as_ref());
                if credential.is_own() {
                    // The shared key may still work.
                    return self.read(state, url, now, takeovers);
                }
                store.set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
                false
            }
            Err(AppListError::RateLimited(after)) => {
                let after = i64::try_from(after.as_millis())
                    .unwrap_or(HOUR_MS)
                    .clamp(1_000, HOUR_MS);
                self.earliest_read = now.saturating_add(after);
                self.failed(state, "rate_limited", after, now);
                false
            }
            Err(AppListError::Failed(code)) => {
                let delay = retry_delay_ms(self.read_delay);
                self.read_delay = Some(delay);
                self.failed(state, &code, delay, now);
                false
            }
        }
    }

    fn failed(&mut self, state: &ModuleState, code: &str, delay: i64, now: i64) {
        self.next_read = now.saturating_add(delay);
        tracing::warn!(
            target: "relay",
            code,
            retry_after_ms = delay,
            "the GitHub app's repositories could not be read; the last list stays"
        );
        if let Err(error) = state.store().note_github_app_list_error(code, now) {
            tracing::warn!(
                target: "relay",
                %error,
                "the failed reading of the GitHub app's repositories could not be stored"
            );
        }
    }

    /// The person disconnected the app, or never connected it.
    fn signed_out(&mut self, state: &ModuleState) {
        let store = state.store();
        if let Err(error) = store.clear_github_app() {
            tracing::warn!(
                target: "relay",
                %error,
                "the watches of the disconnected GitHub app could not be ended yet"
            );
            return;
        }
        state.health.relay.app().requests().refused.clear();
        store.set_github_app_sign_in(None);
    }

    fn match_projects(&mut self, state: &ModuleState, now: i64) {
        let registry = state.runtime.repository_registry.as_ref();
        let stopped = registry.and_then(|registry| {
            run_app_and_report(state.store(), registry.as_ref(), now, &self.resume)
        });
        if stopped.is_none() {
            let app = state.health.relay.app();
            app.current_since.send_replace(self.listed_since);
        }
        self.matched(stopped, now);
    }

    fn matched(&mut self, stopped: Option<StopReason>, now: i64) {
        let delay = match stopped {
            None => {
                self.match_delay = None;
                HOUR_MS + self.spread_ms
            }
            // Every answer came. There is only more to ask, so the waits don't
            // grow.
            Some(StopReason::OutOfTime) => {
                self.match_delay = None;
                retry_delay_ms(None)
            }
            // Right after a start the registry may not answer yet. Until it
            // does, nobody hears of a repository that was just connected.
            Some(StopReason::NoAnswer) => {
                let delay = retry_delay_ms(self.match_delay);
                self.match_delay = Some(delay);
                delay
            }
        };
        self.next_match = now.saturating_add(delay);
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_with_url(state, stop, URL.into())
}

fn spawn_with_url(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    url: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut schedule = Schedule::new();
        loop {
            tokio::select! {
                _ = stop.recv() => return,
                _ = state.health.relay.app().wake.notified() => {}
                _ = tokio::time::sleep(schedule.wait(plexus_core::now_ms())) => {}
            }
            let (state, url) = (state.clone(), url.clone());
            let round = tokio::task::spawn_blocking(move || {
                schedule.round(&state, &url, plexus_core::now_ms());
                schedule
            });
            tokio::select! {
                _ = stop.recv() => return,
                finished = round => match finished {
                    Ok(finished) => schedule = finished,
                    Err(error) => {
                        log_worker_failure(&error);
                        return;
                    }
                },
            }
        }
    })
}

// The generator that lists every log sentence can't see one inside `select!`.
fn log_worker_failure(error: &tokio::task::JoinError) {
    tracing::error!(
        target: "relay",
        %error,
        "the task for the GitHub app's repositories ended; they stay as they are until a restart"
    );
}

#[cfg(test)]
#[path = "github_app_tests.rs"]
pub(crate) mod tests;
