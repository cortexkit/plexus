//! Keep GitHub watches and their projects aligned with repository
//! ownership reported by the entorhinal project registry.
//!
//! A repository can be in several projects of the person. All of them hear about
//! it, so a second project neither ends a watch nor keeps one from being made.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use cortexkit_project_identity::{
    EnumerateParams, EnumerateReply, Outcome, Project, Request, ResolveRemoteParams,
    ResolveRemoteReply, ResolveRemoteStatus, RootIdentity,
};
use cortexkit_store::StoreError;
#[cfg(test)]
use serde_json::json;
use serde_json::Value;

use crate::github_identity::PrefrontalRoutePeer;
use crate::storage::github_app::FormerNames;
use crate::storage::{PlexusStore, WatchConsent, WatchProjects};

pub const RECONCILE_INTERVAL_MS: i64 = 3_600_000;
/// How long after a pass that ran out of time the next one goes on.
const CONTINUE_AFTER_MS: i64 = 60_000;

/// Whether `wait_ms` have passed since `at`. A time that lies in the future was
/// written while the clock was wrong, and counts as long ago.
fn has_passed(at: i64, wait_ms: i64, now_ms: i64) -> bool {
    !(0..wait_ms).contains(&now_ms.saturating_sub(at))
}

/// How long the answers of a round of several passes count. Normally a message
/// says when the projects changed, but it can get lost.
const ROUND_MAX_MS: i64 = 30 * 60_000;
pub const OWNERSHIP_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The connections that automatic watches poll. The ones that only read who
/// commented aren't among them.
pub(crate) const WATCHING_CONNECTIONS: [&str; 4] = [
    "conn-github",
    "conn-github-prs",
    "conn-github-releases",
    crate::poller::GITHUB_ACTIONS_CONNECTION,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteResolution {
    Found(String),
    None,
    /// Folders of several projects have it.
    Several(BTreeSet<String>),
    Unavailable,
}

/// Ownership replies determine project labels; they do not grant permission
/// to call external services.
pub trait RepositoryRegistry: Send + Sync {
    fn resolve_remote(&self, owner: &str, repo: &str) -> RemoteResolution;
    fn enumerate(&self) -> Option<EnumerateReply>;
}

/// Entorhinal uses management requests with `method` and `params`, and wraps
/// read replies (including their incarnation) in `result`.
pub struct EntorhinalRepositoryRegistry {
    peer: Arc<dyn PrefrontalRoutePeer>,
}
impl EntorhinalRepositoryRegistry {
    pub fn new(peer: Arc<dyn PrefrontalRoutePeer>) -> Self {
        Self { peer }
    }
}
impl RepositoryRegistry for EntorhinalRepositoryRegistry {
    fn resolve_remote(&self, owner: &str, repo: &str) -> RemoteResolution {
        let request = Request::new(
            "resolve_remote",
            ResolveRemoteParams::new(owner.into(), repo.into()),
        );
        let Ok(reply) = self.peer.call(
            &request.method,
            serde_json::to_value(request.params).expect("remote params serialize"),
        ) else {
            return RemoteResolution::Unavailable;
        };
        let Ok(Outcome::Success(reply)) =
            serde_json::from_value::<Outcome<ResolveRemoteReply>>(reply)
        else {
            return RemoteResolution::Unavailable;
        };
        match reply.result.status {
            ResolveRemoteStatus::Found(found) if !found.project_id.trim().is_empty() => {
                RemoteResolution::Found(found.project_id)
            }
            ResolveRemoteStatus::None => RemoteResolution::None,
            ResolveRemoteStatus::Ambiguous(ambiguous) => {
                let named: BTreeSet<String> = ambiguous.project_ids.into_iter().collect();
                if named.is_empty() || named.iter().any(|project| project.trim().is_empty()) {
                    return RemoteResolution::Unavailable;
                }
                RemoteResolution::Several(named)
            }
            ResolveRemoteStatus::Other(_) => RemoteResolution::Unavailable,
            _ => RemoteResolution::Unavailable,
        }
    }
    fn enumerate(&self) -> Option<EnumerateReply> {
        let request = Request::new("enumerate", EnumerateParams::new(None));
        let mut reply = self
            .peer
            .call(
                &request.method,
                serde_json::to_value(request.params).expect("enumerate params serialize"),
            )
            .ok()?;
        // Workspace approval is not used to resolve repository ownership. An
        // unexpected value there must not invalidate the project snapshot.
        if let Some(workspaces) = reply
            .pointer_mut("/result/workspaces")
            .and_then(Value::as_array_mut)
        {
            for workspace in workspaces.iter_mut().filter_map(Value::as_object_mut) {
                workspace.remove("approval");
            }
        }
        match serde_json::from_value::<Outcome<EnumerateReply>>(reply).ok()? {
            Outcome::Success(reply) => Some(reply.result),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RepositoryWatch {
    pub principal: String,
    pub id: String,
    pub action: String,
    pub owner: String,
    pub repo: String,
    pub project_id: Option<String>,
    /// The projects that have the repository beside that one, sorted.
    pub other_projects: Vec<String>,
    pub source: Option<String>,
}

impl RepositoryWatch {
    /// Whether the registry's answers decide about its projects. A label that a
    /// person set is theirs.
    fn by_registry(&self) -> bool {
        self.source.as_deref() == Some("entorhinal")
    }

    /// The project on its label and the others.
    pub(crate) fn projects(&self) -> impl Iterator<Item = &String> {
        self.project_id.iter().chain(&self.other_projects)
    }
}

#[derive(Default, Debug)]
pub struct OwnershipReport {
    pub changed: usize,
    pub created: usize,
    /// Set when the pass didn't get through.
    pub stopped: Option<Stopped>,
    pub unconfirmed_hand: Vec<String>,
    /// Watches whose project label was set by hand (`project_source = 'hand'`)
    /// that the reconciliation pass this report describes did not ask about,
    /// because it stopped before them.
    pub deferred_hand: Vec<String>,
    pub unbound_owned_remotes: Vec<String>,
    pub ci_connection_absent: bool,
}

/// Why a pass ended before it had asked about every repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The registry didn't answer a request.
    NoAnswer,
    /// Every answer came, but together they took too long.
    OutOfTime,
}

/// Where a pass stopped, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    pub reason: StopReason,
    /// The last repository it asked about, as lowercase `(owner, name)`.
    /// `None` when the registry didn't give its project list.
    pub at: Option<(String, String)>,
}

impl Stopped {
    fn unanswered(at: Option<(String, String)>) -> Self {
        Self {
            reason: StopReason::NoAnswer,
            at,
        }
    }

    /// The stop after the repository `at`, if the registry was asked about it
    /// and `elapsed` is the whole budget. An answer that was there already ends
    /// no pass, so each pass gets on by at least one new answer.
    fn when_out_of_time(
        projects: &mut Projects,
        elapsed: std::time::Duration,
        at: (String, String),
    ) -> Option<Self> {
        let asked = std::mem::take(&mut projects.asked);
        (asked && elapsed >= PASS_BUDGET).then_some(Self {
            reason: StopReason::OutOfTime,
            at: Some(at),
        })
    }
}

/// How long a pass goes on asking. The scheduler waits for it.
const PASS_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Records when the last reconciliation started, so the once-a-second scheduler
/// tick runs it once per `RECONCILE_INTERVAL_MS` (one hour), and right after
/// another repository took over a watched name. That change suspends the name's
/// watches, and only this pass creates the ones for the new repository; until
/// then, everything that happens in it goes unnoticed. A pass that got no answer
/// is not retried on the next tick; the remainder waits for the next interval.
/// One that ran out of time goes on sooner, as [`OwnershipResume`] says.
#[derive(Default)]
pub struct OwnershipThrottle(Mutex<Option<(i64, i64)>>);
impl OwnershipThrottle {
    /// `replaced` is how often a repository was replaced so far
    /// (`PlexusStore::repository_identity_changes`).
    pub fn due(&self, now_ms: i64, replaced: i64) -> bool {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.is_some_and(|(at, seen)| {
            replaced <= seen && !has_passed(at, RECONCILE_INTERVAL_MS, now_ms)
        }) {
            return false;
        }
        *last = Some((now_ms, replaced));
        true
    }
}

/// Where the next reconciliation goes on, after one that stopped early.
///
/// A pass stops at the first unanswered request because each one has already
/// waited out the call timeout, and asking every remaining repository would
/// hold the scheduler for that long per repository. Stopping alone, though,
/// let a repository whose request always goes unanswered block every one
/// after it in the fixed order, forever. So the next pass goes on just after it.
///
/// A pass that ran out of time got all its answers, so there is no reason to
/// wait an hour with the rest. The next one knows these answers and asks only
/// about the other repositories. Otherwise a computer with so many that one
/// pass can't ask about all of them would never get through.
#[derive(Default)]
pub struct OwnershipResume {
    progress: Mutex<Progress>,
    projects_changed: AtomicBool,
}

impl OwnershipResume {
    /// The projects or their folders are different now, so the next pass asks
    /// about every repository again.
    pub fn projects_changed(&self) {
        self.projects_changed.store(true, Ordering::Release);
    }

    fn begin(&self) -> MutexGuard<'_, Progress> {
        let mut progress = self
            .progress
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.projects_changed.swap(false, Ordering::AcqRel) {
            progress.forget_answers();
        }
        progress
    }

    /// Whether the last pass ran out of time and it is time to go on.
    pub(crate) fn due(&self, now_ms: i64) -> bool {
        // While another pass runs, there is nothing to start.
        self.progress.try_lock().is_ok_and(|progress| {
            progress
                .out_of_time_at_ms
                .is_some_and(|at| has_passed(at, CONTINUE_AFTER_MS, now_ms))
        })
    }
}

/// The two lists of repositories that a pass goes through.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The repositories that have a watch: whose it is now.
    #[default]
    Watched,
    /// The repositories that the projects claim: which of them need a watch.
    Claimed,
}

/// How far the passes got. Each list has a place of its own, because a place in
/// one says nothing about the other.
#[derive(Debug, Default)]
struct Progress {
    first: Phase,
    watched_after: Option<(String, String)>,
    claimed_after: Option<(String, String)>,
    /// When the last pass began, if it ran out of time.
    out_of_time_at_ms: Option<i64>,
    /// What the registry said in a round of several passes. Such a round begins
    /// with a pass that runs out of time and ends with one that gets through.
    answers: Answers,
    /// When the first pass of this round began.
    round_since_ms: Option<i64>,
    /// What repositories were called before, as the answers count it.
    former: FormerNames,
}

impl Progress {
    fn forget_answers(&mut self) {
        self.answers.clear();
        self.round_since_ms = None;
    }

    /// The next pass knows these former names. An answer is kept under the
    /// present name and covers the former ones, so with others it may be about
    /// too few folders, or about one that belongs to another repository now.
    fn go_by(&mut self, former: &FormerNames) {
        if self.former != *former {
            self.forget_answers();
            self.former = former.clone();
        }
    }

    /// The answers that a pass at `now_ms` needn't ask for.
    fn take_answers(&mut self, now_ms: i64) -> Answers {
        let counts = self
            .round_since_ms
            .is_some_and(|since| !has_passed(since, ROUND_MAX_MS, now_ms));
        if !counts {
            self.forget_answers();
        }
        std::mem::take(&mut self.answers)
    }

    /// Keep the answers of a pass that began at `now_ms`, if its round goes on.
    /// One without an answer ends no round, but it doesn't begin one either:
    /// then nothing says that asking again would take too long.
    fn keep_answers(&mut self, answers: Answers, stopped: Option<&Stopped>, now_ms: i64) {
        let goes_on = stopped.is_some_and(|stopped| {
            stopped.reason == StopReason::OutOfTime || self.round_since_ms.is_some()
        });
        if goes_on {
            self.answers = answers;
            self.round_since_ms.get_or_insert(now_ms);
        } else {
            self.forget_answers();
        }
    }

    /// Go through both lists, each from its place on. `run` goes through one of
    /// them and says where it stopped.
    ///
    /// After a stop the next pass begins with the other list. Otherwise a list
    /// that never gets through, because one repository in it is never answered
    /// or because it takes the whole budget each time, would keep the other one
    /// waiting forever. This way each list gets on in at least every second pass.
    fn run(
        &mut self,
        mut run: impl FnMut(Phase, Option<&(String, String)>) -> Result<Option<Stopped>, StoreError>,
    ) -> Result<Option<Stopped>, StoreError> {
        let order = match self.first {
            Phase::Watched => [Phase::Watched, Phase::Claimed],
            Phase::Claimed => [Phase::Claimed, Phase::Watched],
        };
        for (phase, other) in [(order[0], order[1]), (order[1], order[0])] {
            let after = match phase {
                Phase::Watched => &mut self.watched_after,
                Phase::Claimed => &mut self.claimed_after,
            };
            let Some(stopped) = run(phase, after.as_ref())? else {
                *after = None;
                continue;
            };
            if stopped.at.is_some() {
                after.clone_from(&stopped.at);
            }
            self.first = other;
            return Ok(Some(stopped));
        }
        self.first = Phase::default();
        Ok(None)
    }
}

/// Order `items` (sorted by key) to start just after `after`, wrapping round,
/// so the item at `after` itself comes last. It needn't be there any more, for
/// example because the repository has another name since the last pass.
fn resume_order<V>(items: &mut [((String, String), V)], after: Option<&(String, String)>) {
    if let Some(after) = after {
        let start = items.partition_point(|(key, _)| key <= after);
        items.rotate_left(start);
    }
}

pub fn reconcile(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
) -> Result<OwnershipReport, StoreError> {
    let started = std::time::Instant::now();
    reconcile_with_budget(store, registry, now_ms, &mut Progress::default(), || {
        started.elapsed()
    })
}

/// [`reconcile`], going on where the passes before it stopped.
fn reconcile_with_budget(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
    progress: &mut Progress,
    elapsed: impl Fn() -> std::time::Duration,
) -> Result<OwnershipReport, StoreError> {
    let mut watches = store.repository_watches()?;
    watches.extend(store.key_made_ci_watches()?);
    let former = store.github_app_former_names()?;
    progress.go_by(&former);
    let mut pass = Pass {
        store,
        projects: Projects {
            former,
            ..Projects::new(registry, progress.take_answers(now_ms))
        },
        now_ms,
        elapsed,
        hand: watches
            .iter()
            .filter(|w| w.source.as_deref() == Some("hand"))
            .map(|w| w.id.clone())
            .collect(),
        report: OwnershipReport::default(),
    };
    let stopped = progress.run(|phase, after| match phase {
        Phase::Watched => pass.update_watches(&watches, after),
        Phase::Claimed => pass.watch_claimed(after),
    })?;
    progress.keep_answers(pass.projects.into_answers(), stopped.as_ref(), now_ms);
    let mut report = pass.report;
    report.stopped = stopped;
    report.unconfirmed_hand.sort();
    report.deferred_hand = pass.hand.into_iter().collect();
    // Reload after the registry pass so newly created pairs and changed stamps
    // are visible. Hand-made pairs do not need a bot binding to acquire CI.
    let watches = store.repository_watches()?;
    let ci_watches = store.ci_repository_watches()?;
    let mut ci_watches = by_repository(&ci_watches);
    for (repository, watches) in by_repository(&watches) {
        let Some(issue) = watches.iter().find(|w| w.action == "list_issues") else {
            continue;
        };
        let existing = ci_watches.remove(&repository).unwrap_or_default();
        if existing.is_empty() {
            if !watches.iter().any(|w| w.action == "list_pull_requests") {
                continue;
            }
            match store.create_ci_repository_watch(issue, now_ms)? {
                Some(created) => report.created += created,
                None => report.ci_connection_absent = true,
            }
        } else {
            let projects = WatchProjects::with_label(
                issue.project_id.as_deref(),
                &issue.projects().cloned().collect(),
            );
            for watch in existing {
                report.changed += store.reconcile_watch_projects(
                    watch,
                    projects.as_ref(),
                    issue.source.as_deref(),
                )? as usize;
            }
        }
    }
    report.changed += store.reconcile_ci_cadence()?;
    report.changed += store.retire_replaced_repository_watches()?;
    Ok(report)
}

/// The watches of each repository, by its lowercase `(owner, name)`.
fn by_repository(watches: &[RepositoryWatch]) -> BTreeMap<(String, String), Vec<&RepositoryWatch>> {
    let mut repositories = BTreeMap::<_, Vec<_>>::new();
    for watch in watches {
        repositories
            .entry((
                watch.owner.to_ascii_lowercase(),
                watch.repo.to_ascii_lowercase(),
            ))
            .or_default()
            .push(watch);
    }
    repositories
}

/// One pass over the polled watches.
struct Pass<'a, E> {
    store: &'a PlexusStore,
    projects: Projects<'a>,
    now_ms: i64,
    elapsed: E,
    /// Watches labelled by hand that this pass hasn't asked about yet.
    hand: BTreeSet<String>,
    report: OwnershipReport,
}

impl<E: Fn() -> std::time::Duration> Pass<'_, E> {
    /// Give each of `watches` the projects that have its repository now, or end
    /// it when nothing is left that it rests on.
    fn update_watches(
        &mut self,
        watches: &[RepositoryWatch],
        after: Option<&(String, String)>,
    ) -> Result<Option<Stopped>, StoreError> {
        let mut repos: Vec<_> = by_repository(watches).into_iter().collect();
        resume_order(&mut repos, after);
        for ((owner, repo), watches) in repos {
            let repository = format!("{owner}/{repo}");
            let Some(owners) = self.projects.resolve(&owner, &repo) else {
                return Ok(Some(Stopped::unanswered(Some((owner, repo)))));
            };
            self.note_places(&repository, &owners)?;
            let named = watches
                .iter()
                .filter(|watch| watch.by_registry())
                .flat_map(|watch| watch.projects())
                .cloned()
                .collect();
            let members = Members::of(
                self.store,
                &mut self.projects,
                &repository,
                &named,
                &owners,
                self.now_ms,
            )?;
            let label = common_label(&watches, &members.now);
            for watch in watches {
                self.update_watch(watch, &owners, &members, label)?;
            }
            let stopped =
                Stopped::when_out_of_time(&mut self.projects, (self.elapsed)(), (owner, repo));
            if stopped.is_some() {
                return Ok(stopped);
            }
        }
        Ok(None)
    }

    fn update_watch(
        &mut self,
        watch: &RepositoryWatch,
        owners: &Owners,
        members: &Members,
        label: Option<&str>,
    ) -> Result<(), StoreError> {
        if self.hand.remove(&watch.id) && owners.len() != 1 {
            self.report.unconfirmed_hand.push(watch.id.clone());
        }
        let projects = if watch.by_registry() && members.now.is_empty() {
            if self.store.end_key_made_watch(watch)? {
                self.report.changed += 1;
                return Ok(());
            }
            // Watches are shared between computers. A project without a folder
            // here was set on another computer, which may know a repository of
            // it that this one doesn't, so it stays on the watch.
            let elsewhere = watch
                .projects()
                .filter(|project| members.lost_elsewhere.contains(*project))
                .cloned()
                .collect();
            WatchProjects::with_label(watch.project_id.as_deref(), &elsewhere)
        } else if watch.by_registry()
            || owners.len() == 1
            || (!owners.is_empty() && watch.source.is_none())
        {
            WatchProjects::with_label(label, &members.now)
        } else {
            // A label that a person set stays alone while several projects have
            // the repository, or none. Without an owner, a watch without a label
            // gets none either.
            return Ok(());
        };
        let source = projects.as_ref().map(|_| "entorhinal");
        self.report.changed +=
            self.store
                .reconcile_watch_projects(watch, projects.as_ref(), source)? as usize;
        Ok(())
    }

    fn note_places(&self, repository: &str, owners: &Owners) -> Result<(), StoreError> {
        for (project, elsewhere) in owners {
            self.store
                .note_repository_place(repository, project, *elsewhere)?;
        }
        Ok(())
    }

    /// Make the missing watches of the repositories that the projects claim.
    fn watch_claimed(
        &mut self,
        after: Option<&(String, String)>,
    ) -> Result<Option<Stopped>, StoreError> {
        let Some(remotes) = self.projects.listed().map(claimed_repositories) else {
            return Ok(Some(Stopped::unanswered(None)));
        };
        let mut remotes: Vec<_> = remotes.into_iter().collect();
        resume_order(&mut remotes, after);
        for ((owner, repo), claimants) in remotes {
            // A registered clone can own its origin without belonging
            // to an agent. An operator's local bot binding opts a
            // repository into automatic watches, and so does the
            // person's own GitHub key while its connections serve.
            let Some(consent) =
                self.store
                    .automatic_watch_consent(&owner, &repo, &WATCHING_CONNECTIONS)?
            else {
                self.report
                    .unbound_owned_remotes
                    .push(format!("{owner}/{repo}"));
                continue;
            };
            let Some(owners) = self.projects.resolve(&owner, &repo) else {
                return Ok(Some(Stopped::unanswered(Some((owner, repo)))));
            };
            if let Some(projects) = confirmed(&owners, &claimants) {
                self.note_places(&format!("{owner}/{repo}"), &owners)?;
                let (store, now_ms) = (self.store, self.now_ms);
                self.report.created +=
                    store.create_repository_watches(&owner, &repo, &projects, consent, now_ms)?;
                self.report.created +=
                    store.create_release_watch(&owner, &repo, &projects, now_ms)?;
                if consent == WatchConsent::Key {
                    self.report.created +=
                        store.create_key_ci_watch(&owner, &repo, &projects, now_ms)?;
                }
            }
            let stopped =
                Stopped::when_out_of_time(&mut self.projects, (self.elapsed)(), (owner, repo));
            if stopped.is_some() {
                return Ok(stopped);
            }
        }
        Ok(None)
    }
}

/// Whose each repository is, by its lowercase `(owner, name)`. An answer that
/// also covers former names is kept under the present one.
type Answers = BTreeMap<(String, String), Owners>;

/// The projects that claim each repository, by its lowercase `(owner, name)`.
type Claims = BTreeMap<(String, String), BTreeSet<String>>;

/// The registry's answers during one pass. It is asked about each repository at
/// most once. Its project list is read at most once, too, and only when
/// something depends on it.
struct Projects<'a> {
    registry: &'a dyn RepositoryRegistry,
    listed: Option<Option<EnumerateReply>>,
    resolved: Answers,
    /// The registry was asked about a repository since the budget was looked at.
    asked: bool,
    /// The names of the repositories that have or had several. A folder with one
    /// of them counts for the others.
    former: FormerNames,
    /// Somebody must have a folder with the very name that is asked about, or
    /// else nobody has the repository. This is for polled watches: one asks
    /// GitHub by the name in the folder's address, so it ends when the last
    /// folder has another address.
    by_own_name: bool,
}

impl<'a> Projects<'a> {
    /// `known` are answers that needn't be asked for again.
    fn new(registry: &'a dyn RepositoryRegistry, known: Answers) -> Self {
        Self {
            registry,
            listed: None,
            resolved: known,
            asked: false,
            former: FormerNames::default(),
            by_own_name: true,
        }
    }

    /// The answers that another pass may use. Without the project list they
    /// say nothing about other computers, so then there are none.
    fn into_answers(self) -> Answers {
        let mut answers = self.resolved;
        if matches!(self.listed, Some(None)) {
            answers.clear();
        }
        answers
    }

    fn listed(&mut self) -> Option<&EnumerateReply> {
        self.listed
            .get_or_insert_with(|| self.registry.enumerate())
            .as_ref()
    }

    /// What the projects claim, under the present names. `None` when the project
    /// list didn't come.
    fn claims(&mut self) -> Option<Claims> {
        let claimed = claimed_repositories(self.listed()?);
        Some(under_present_names(claimed, &self.former))
    }

    /// Every project that has a repository. `None` when the registry gives no
    /// answer. `resolve_remote` answers only for the folders on this computer, so
    /// the project list has to say whose checkout another computer has.
    ///
    /// A folder with another name of the same repository counts as well. A change
    /// has one notice, so when two projects have the repository under two names,
    /// the watch that finds it first has to speak to both.
    fn resolve(&mut self, owner: &str, repo: &str) -> Option<Owners> {
        let name = (owner.to_owned(), repo.to_owned());
        if let Some(known) = self.resolved.get(&name) {
            return Some(known.clone());
        }
        self.asked = true;
        let answer = self.ask(owner, repo)?;
        self.resolved.insert(name, answer.clone());
        Some(answer)
    }

    fn ask(&mut self, owner: &str, repo: &str) -> Option<Owners> {
        let names = self.former.names_of(&format!("{owner}/{repo}"));
        let mut owners = Owners::new();
        for (position, name) in names.iter().enumerate() {
            if position > 0 && owners.is_empty() && self.by_own_name {
                break;
            }
            let Some((owner, repo)) = name.split_once('/') else {
                continue;
            };
            match self.registry.resolve_remote(owner, repo) {
                RemoteResolution::None => {}
                RemoteResolution::Found(project) => {
                    owners.insert(project, false);
                }
                RemoteResolution::Several(projects) => {
                    owners.extend(projects.into_iter().map(|project| (project, false)));
                }
                RemoteResolution::Unavailable => return None,
            }
            let listed = self.listed().map(|listed| listed.projects.as_slice());
            for project in listed.unwrap_or_default() {
                if shared_repositories(project).any(|shared| shared == (owner, repo)) {
                    owners.entry(project.project_id.clone()).or_insert(true);
                }
            }
        }
        Some(owners)
    }
}

/// The project's repositories that only another computer has a checkout of, as
/// lowercase `(owner, name)`.
fn shared_repositories(project: &Project) -> impl Iterator<Item = (&str, &str)> {
    project
        .shared_repositories
        .iter()
        .flatten()
        .filter(|_| !project.project_id.is_empty())
        .filter_map(|repository| repository.split_once('/'))
        .filter(|(owner, repo)| !owner.is_empty() && !repo.is_empty())
}

/// Where a project's folder is, as far as this computer's registry shows. It
/// also lists projects of other computers, but gives roots only for the folders
/// on this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProjectFolder {
    Here,
    /// It is on this computer, but couldn't be read now.
    Unread,
    Elsewhere {
        /// Whether the registry says which repositories other computers have
        /// a checkout of. An older one doesn't.
        shares_listed: bool,
    },
    Unlisted,
}

fn project_folder(reply: &EnumerateReply, project: &str) -> ProjectFolder {
    match reply
        .projects
        .iter()
        .find(|listed| listed.project_id == project)
    {
        Some(listed) if unread(listed) => ProjectFolder::Unread,
        Some(listed) if !listed.roots.is_empty() => ProjectFolder::Here,
        Some(listed) => ProjectFolder::Elsewhere {
            shares_listed: listed.shared_repositories.is_some(),
        },
        None => ProjectFolder::Unlisted,
    }
}

/// Whether the registry couldn't look into one of the project's folders here,
/// for example because its disk is off. Such a folder is still listed. A missing
/// one has no remotes and no error; only its identity says that it is missing.
fn unread(project: &Project) -> bool {
    project
        .root_records
        .iter()
        .flatten()
        .any(|root| root.remotes_error.is_some() || root.identity == RootIdentity::Unverifiable)
}

/// Every repository that a project has a checkout of, on this computer or
/// another one, with the projects that claim it.
fn claimed_repositories(reply: &EnumerateReply) -> Claims {
    let mut claimed = BTreeMap::<_, BTreeSet<String>>::new();
    let mut claim = |owner: &str, repo: &str, project: &str| {
        claimed
            .entry((owner.to_ascii_lowercase(), repo.to_ascii_lowercase()))
            .or_default()
            .insert(project.to_owned());
    };
    for project in &reply.projects {
        let id = &project.project_id;
        if id.is_empty() {
            continue;
        }
        for (owner, repo) in shared_repositories(project) {
            claim(owner, repo, id);
        }
        for root in project.root_records.iter().flatten() {
            for remote in &root.remotes {
                if remote.owned && !remote.owner.is_empty() && !remote.repo.is_empty() {
                    claim(&remote.owner, &remote.repo, id);
                }
            }
        }
    }
    claimed
}

/// The same claims, with one on a former name as one on the present name. Two
/// projects, one with the old address and one with the new one, then claim one
/// repository together.
fn under_present_names(claims: Claims, former: &FormerNames) -> Claims {
    let mut present = Claims::new();
    for ((owner, repo), projects) in claims {
        let name = format!("{owner}/{repo}");
        let key = match former.present(&name).split_once('/') {
            Some((owner, repo)) => (owner.to_owned(), repo.to_owned()),
            None => (owner, repo),
        };
        present.entry(key).or_default().extend(projects);
    }
    present
}

/// Which of the repositories in `among` (lowercase `owner/name`) belong to one
/// of `projects` and to no other project, by one reply of the registry. This is
/// for the one bot that may write to a repository, so it is stricter than what
/// decides who hears about one. `None`
/// means that the registry couldn't read a folder of these projects. That must
/// not look like "they have no repositories".
pub fn repositories_of(
    reply: &EnumerateReply,
    projects: &BTreeSet<String>,
    among: &BTreeSet<String>,
) -> Option<BTreeSet<String>> {
    if folders_unread(reply, projects) {
        return None;
    }
    Some(
        claimed_repositories(reply)
            .into_iter()
            .filter(|(_, claimants)| claimants.len() == 1 && claimants.is_subset(projects))
            .map(|((owner, repo), _)| format!("{owner}/{repo}"))
            .filter(|repository| among.contains(repository))
            .collect(),
    )
}

/// Whose a repository is, seen from some projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// One of them has it. Other projects can have it as well.
    Theirs,
    /// None of them has it.
    NotTheirs,
}

/// Which projects claim which repositories, from one reply of the registry, so
/// that a caller with several repositories asks it once. Each can be asked for by
/// its present name or a former one.
pub struct RepositoryClaims {
    /// Lowercase `(owner, name)` as it is now, with at least one project each.
    claimants: Claims,
    former: FormerNames,
    /// Projects with a folder that the registry couldn't look into. They may
    /// have more repositories than it says.
    unread: BTreeSet<String>,
}

impl RepositoryClaims {
    /// `None` when the registry doesn't answer.
    pub fn read(registry: &dyn RepositoryRegistry, former: FormerNames) -> Option<Self> {
        let reply = registry.enumerate()?;
        Some(Self {
            claimants: under_present_names(claimed_repositories(&reply), &former),
            former,
            unread: reply
                .projects
                .iter()
                .filter(|project| folder_unread(project))
                .map(|project| project.project_id.clone())
                .collect(),
        })
    }

    fn known(&self, repository: &str) -> BTreeSet<String> {
        self.former
            .present(repository)
            .split_once('/')
            .and_then(|(owner, repo)| self.claimants.get(&(owner.to_owned(), repo.to_owned())))
            .cloned()
            .unwrap_or_default()
    }

    /// Every project that claims `repository`, a lowercase `owner/name`.
    /// `None` means that none is known, but that it may be in a folder that
    /// couldn't be read.
    pub fn of(&self, repository: &str) -> Option<BTreeSet<String>> {
        let claimants = self.known(repository);
        (!claimants.is_empty() || self.unread.is_empty()).then_some(claimants)
    }

    /// Whose `repository` (a lowercase `owner/name`) is, seen from `projects`.
    /// `None` means that it may be in a folder of these projects that couldn't be
    /// read.
    pub fn seen_from(&self, projects: &BTreeSet<String>, repository: &str) -> Option<Claim> {
        let claimants = self.known(repository);
        if !claimants.is_disjoint(projects) {
            return Some(Claim::Theirs);
        }
        self.unread
            .is_disjoint(projects)
            .then_some(Claim::NotTheirs)
    }
}

fn folders_unread(reply: &EnumerateReply, projects: &BTreeSet<String>) -> bool {
    reply
        .projects
        .iter()
        .filter(|project| projects.contains(&project.project_id))
        .any(folder_unread)
}

/// Whether the project may have repositories that the registry doesn't name.
fn folder_unread(project: &Project) -> bool {
    project.root_records.is_none() || unread(project)
}

pub fn run_and_report(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
    resume: &OwnershipResume,
) {
    let started = std::time::Instant::now();
    run_with_budget(store, registry, now_ms, resume, || started.elapsed());
}

fn run_with_budget(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
    resume: &OwnershipResume,
    elapsed: impl Fn() -> std::time::Duration,
) {
    let mut progress = resume.begin();
    let result = reconcile_with_budget(store, registry, now_ms, &mut progress, elapsed);
    progress.out_of_time_at_ms = result
        .as_ref()
        .ok()
        .and_then(|report| report.stopped.as_ref())
        .filter(|stopped| stopped.reason == StopReason::OutOfTime)
        .map(|_| now_ms);
    match result {
        Ok(report) => {
            tracing::info!(
                target: "scheduler",
                changed_count = report.changed,
                created_count = report.created,
                unconfirmed_hand_set_watches = ?report.unconfirmed_hand,
                deferred_hand_set_watches = ?report.deferred_hand,
                owned_remotes_without_bot = ?report.unbound_owned_remotes,
                "repository ownership reconciled"
            );
            match report.stopped.map(|stopped| stopped.reason) {
                Some(StopReason::NoAnswer) => tracing::warn!(
                    target: "scheduler",
                    "repository ownership stopped at unanswered entorhinal call; remainder deferred to next hour"
                ),
                Some(StopReason::OutOfTime) => tracing::info!(
                    target: "scheduler",
                    "repository ownership used up its time; the rest follows in a minute"
                ),
                None => {}
            }
            if report.ci_connection_absent {
                tracing::warn!(
                    target: "scheduler",
                    "ci_connection_absent: CI watches skipped; conn-github-actions or its direct poll authority is unavailable"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                target: "scheduler",
                %error,
                "repository ownership reconciliation failed"
            )
        }
    }
}

#[path = "repository_members.rs"]
mod members;
use members::{common_label, confirmed, Members, Owners};
#[path = "app_repository_ownership.rs"]
mod app;
pub use app::run_app_and_report;

#[cfg(test)]
#[path = "repository_ownership_tests.rs"]
mod tests;

#[cfg(test)]
mod resume_tests {
    use super::*;
    use crate::governance::AUTHORITY_POLL;
    use crate::storage::{CatalogActionInput, GrantInput};
    use crate::Ceiling;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    /// Answers every repository except the ones it is told never to answer.
    #[derive(Default)]
    struct Registry {
        unanswered: BTreeSet<(String, String)>,
        calls: Mutex<Vec<(String, String)>>,
    }
    impl RepositoryRegistry for Registry {
        fn resolve_remote(&self, owner: &str, repo: &str) -> RemoteResolution {
            let key = (owner.to_string(), repo.to_string());
            self.calls.lock().unwrap().push(key.clone());
            if self.unanswered.contains(&key) {
                RemoteResolution::Unavailable
            } else {
                RemoteResolution::Found(format!("project-{repo}"))
            }
        }
        fn enumerate(&self) -> Option<EnumerateReply> {
            Some(EnumerateReply::new(vec![], vec![], 0, "test".into()))
        }
    }

    /// A store with issue watches on `owner/a`, `owner/b` and `owner/c`.
    fn store_with_watches() -> PlexusStore {
        static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let store = crate::test_scratch::open_store(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: format!(
                "ownership-resume-{}",
                ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: crate::test_scratch::store_path(),
            },
        })
        .unwrap();
        let source = subc_jsonc::jsonc_to_json(include_str!("../../../catalog/github.jsonc"))
            .expect("shipped catalog is valid JSONC");
        let manifest =
            crate::manifest::ingest_value(serde_json::from_str(&source).unwrap()).unwrap();
        store
            .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
            .unwrap();
        store
            .insert_connection("direct", "conn-github", "github", "pending", &json!({}))
            .unwrap();
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: "conn-github".into(),
                principal: "direct".into(),
                name: "list_issues".into(),
                title: None,
                schema: json!({"type":"object","properties":{
                    "owner":{"type":"string"},"repo":{"type":"string"},"since":{"type":"string"},
                    "orderBy":{"type":"string"},"direction":{"type":"string"},
                    "perPage":{"type":"integer"},"after":{"type":"string"}},
                    "required":["owner","repo"]}),
                schema_hash: "hash-list_issues".into(),
                risk: "read".into(),
                severity: "S2".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        let ticket = store
            .create_binding_ticket_bounded(
                "direct",
                "conn-github",
                "credential_reference",
                b"test:conn-github",
                &Ceiling::unrestricted_for_tests(),
            )
            .unwrap();
        store
            .connect_with_ticket("direct", &ticket.ticket_id)
            .unwrap()
            .unwrap();
        store
            .insert_grant(&GrantInput {
                grant_id: "poll-conn-github".into(),
                principal: "direct".into(),
                connection_id: "conn-github".into(),
                grantee_principal: "direct".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["*".into()],
                authority_kind: AUTHORITY_POLL.into(),
                expires_at: None,
            })
            .unwrap();
        for repo in ["a", "b", "c"] {
            store
                .subscribe_with_cursor_state(
                    "direct",
                    "conn-github",
                    "list_issues",
                    300,
                    &json!({}),
                    &json!({"owner": "owner", "repo": repo}),
                )
                .unwrap()
                .unwrap();
        }
        store
    }

    fn projects(store: &PlexusStore) -> BTreeMap<String, Option<String>> {
        store
            .repository_watches()
            .unwrap()
            .into_iter()
            .map(|watch| (watch.repo, watch.project_id))
            .collect()
    }

    /// A repository whose ownership request always goes unanswered must not
    /// starve the ones after it in name order: the next pass starts just after
    /// it, so every
    /// other repository is asked first and it is asked last. Each pass still
    /// stops at its first unanswered request.
    #[test]
    fn a_pass_resumes_after_the_repository_it_stopped_at() {
        let store = store_with_watches();
        let registry = Registry {
            unanswered: [("owner".to_string(), "a".to_string())].into(),
            ..Default::default()
        };
        let resume = OwnershipResume::default();
        let key = |repo: &str| ("owner".to_string(), repo.to_string());

        run_and_report(&store, &registry, 1_000, &resume);
        assert_eq!(*registry.calls.lock().unwrap(), [key("a")]);
        assert_eq!(
            resume.progress.lock().unwrap().watched_after,
            Some(key("a"))
        );

        run_and_report(&store, &registry, 2_000, &resume);
        assert_eq!(
            *registry.calls.lock().unwrap(),
            [key("a"), key("b"), key("c"), key("a")],
            "the second pass must ask every other repository before the stuck one"
        );
        let projects = projects(&store);
        assert_eq!(projects["b"].as_deref(), Some("project-b"));
        assert_eq!(projects["c"].as_deref(), Some("project-c"));
        assert_eq!(projects["a"], None);

        // Once every request is answered the pass completes and the next one
        // starts from the beginning again.
        let answered = Registry::default();
        run_and_report(&store, &answered, 3_000, &resume);
        assert_eq!(resume.progress.lock().unwrap().watched_after, None);
        assert_eq!(
            *answered.calls.lock().unwrap(),
            [key("b"), key("c"), key("a")]
        );
    }
}
