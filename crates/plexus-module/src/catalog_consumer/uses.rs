//! Report committed plugin permissions through the catalog management peer.

use super::{activation::INSTALL_GENERATION, blobs::Entorhinal};
use crate::{blocking_section, connector_home::ConnectorHome, ModuleState};
use plexus_core::{
    agent_registry::{AgentLookup, AgentRegistry},
    diag,
    storage::catalog_plugins::{PluginAccessState, PluginPairChange},
    PlexusStore,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use subc_protocol::ErrorBody;
use tokio::{
    sync::{mpsc, Notify},
    time::Instant,
};

const SET: &str = "catalog.use_set";
const CLEAR: &str = "catalog.use_clear";
const SYNC: &str = "catalog.use_sync";
const OWNER: &str = crate::DEFAULT_MODULE_ID;
const MAX_USES: usize = 256;
const WARN_INTERVAL: Duration = Duration::from_secs(60);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);

type Pair = (String, String); // package, agent
type Users = BTreeSet<String>;
type Locked = BTreeMap<String, String>;

#[derive(Default)]
pub(crate) struct Wakes {
    pending: Mutex<Pending>,
    ready: Notify,
}

#[derive(Default)]
struct Pending {
    pairs: BTreeSet<Pair>,
    sync: bool,
}

impl Wakes {
    pub(crate) fn changed(&self, changes: &[PluginPairChange]) {
        // An added server has no package entry in Entorhinal to report.
        let mut pairs = changes
            .iter()
            .filter(|change| {
                !plexus_core::storage::catalog_plugins::is_local_plugin(&change.package)
            })
            .map(|change| (change.package.clone(), change.agent_id.clone()))
            .peekable();
        if pairs.peek().is_some() {
            self.pending.lock().unwrap().pairs.extend(pairs);
            self.ready.notify_one();
        }
    }

    pub(crate) fn recovered(&self) {
        self.pending.lock().unwrap().sync = true;
        self.ready.notify_one();
    }
}

trait Peer: Sync {
    fn call(
        &self,
        method: &'static str,
        params: Value,
    ) -> impl Future<Output = Result<Value, ErrorBody>> + Send;
}

struct Routes<'a>(&'a Path);

impl Peer for Routes<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, ErrorBody> {
        // Retry through a new connection so a daemon restart can change the
        // endpoint and key in the connection file.
        Entorhinal::new(Some(self.0))
            .call_with_refusal(method, params)
            .await
    }
}

#[derive(Deserialize)]
struct InstallView {
    generation: Option<u64>,
    locked: Vec<Pin>,
}

#[derive(Deserialize)]
struct Pin {
    name: String,
    incarnation: String,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(rename = "generation")]
    _generation: u64,
    #[serde(rename = "incarnation")]
    _incarnation: String,
    #[serde(rename = "noop")]
    _noop: bool,
}

fn error(code: &str, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        code: code.into(),
        message: message.into(),
        detail: None,
    }
}

fn store_error(error_from_store: cortexkit_store::StoreError) -> ErrorBody {
    error("catalog_use_store", error_from_store.to_string())
}

async fn call(
    home: &ConnectorHome,
    peer: &impl Peer,
    method: &'static str,
    params: Value,
) -> Result<Value, ErrorBody> {
    let admission = home
        .begin_act()
        .map_err(|()| error("not_home", "connector home not held"))?;
    let result = if let Some((_, remaining)) = &admission {
        tokio::time::timeout(*remaining, peer.call(method, params))
            .await
            .map_err(|_| error("catalog_use_timeout", "connector home lease expired"))?
    } else {
        peer.call(method, params).await
    };
    drop(admission);
    result
}

async fn read_locked(
    home: &ConnectorHome,
    peer: &impl Peer,
    last_applied: Option<u64>,
) -> Result<(Option<u64>, Locked), ErrorBody> {
    let view: InstallView = serde_json::from_value(
        call(home, peer, INSTALL_GENERATION, json!({})).await?,
    )
    .map_err(|_| {
        error(
            "catalog_generation_invalid",
            "install generation has no valid locked packages",
        )
    })?;
    if view
        .generation
        .is_some_and(|number| Some(number) < last_applied)
    {
        return Err(error(
            "catalog_generation_stale",
            "Entorhinal returned an older install generation",
        ));
    }
    let mut locked = Locked::new();
    // The catalog-consumer route serves only plugin packages to this module.
    for pin in view.locked {
        if pin.name.is_empty()
            || pin.incarnation.is_empty()
            || locked.insert(pin.name, pin.incarnation).is_some()
        {
            return Err(error(
                "catalog_generation_invalid",
                "empty or repeated locked package",
            ));
        }
    }
    Ok((view.generation, locked))
}

fn user(agent: &str) -> Value {
    json!({"kind": "agent", "id": agent})
}

fn sync_report(locked: &Locked, users: &Users, uses: &[Value]) -> Value {
    let seen: Vec<_> = locked
        .iter()
        .map(|(package, incarnation)| json!({"package": package, "incarnation": incarnation}))
        .collect();
    let users: Vec<_> = users.iter().map(|id| user(id)).collect();
    json!({"owner": OWNER, "users": users, "seen": seen, "uses": uses})
}

#[derive(Clone, PartialEq, Eq)]
enum Scope {
    All,
    Sync(Users),
    Pair(Pair),
}

struct Job {
    scope: Scope,
    due: Instant,
    delay: Duration,
    last_request: Option<CachedRequest>,
}

impl Job {
    fn new(scope: Scope) -> Self {
        Self {
            scope,
            due: Instant::now(),
            delay: FIRST_RETRY,
            last_request: None,
        }
    }

    fn backoff(&mut self) {
        self.due = Instant::now() + self.delay;
        self.delay = (self.delay * 2).min(MAX_RETRY);
    }
}

struct CachedRequest {
    serial: u64,
    method: &'static str,
    params: Value,
    key: String,
}

#[derive(Default)]
struct Reporter {
    install_generation: Option<u64>,
    locked: Option<Locked>,
    jobs: VecDeque<Job>,
    dirty: Users,
    retired: Users,
    initial: bool,
    serial: u64,
    warned: BTreeMap<String, Instant>,
}

impl Reporter {
    async fn refresh_locked(&mut self, source: &Source<'_, impl Peer>) -> Result<(), ErrorBody> {
        let (number, locked) =
            read_locked(source.home, source.peer, self.install_generation).await?;
        self.install_generation = number.or(self.install_generation);
        self.locked = Some(locked);
        Ok(())
    }

    fn schedule_sync(&mut self) {
        // Every queued sync user's still in dirty; rebuild all of their pages
        // against the same fresh lock instead of replaying old snapshots.
        self.jobs.retain(|job| matches!(job.scope, Scope::Pair(_)));
        self.jobs.push_front(Job::new(Scope::All));
    }

    fn receive(&mut self, pending: Pending) {
        self.dirty
            .extend(pending.pairs.iter().map(|(_, agent)| agent.clone()));
        if pending.sync {
            self.schedule_sync();
        }
        for pair in pending.pairs {
            let scope = Scope::Pair(pair);
            if !self.jobs.iter().any(|job| job.scope == scope) {
                self.jobs.push_back(Job::new(scope));
            }
        }
    }

    fn warn(&mut self, refusal: &ErrorBody) {
        let label = crate::replies::diagnostic_label(&refusal.code);
        let now = Instant::now();
        if self
            .warned
            .get(&label)
            .is_none_or(|last| now.duration_since(*last) >= WARN_INTERVAL)
        {
            diag!(warn catalog: "plugin use report deferred ({label})");
            self.warned.insert(label, now);
        }
    }

    async fn attempt(
        &mut self,
        job: &mut Job,
        source: &Source<'_, impl Peer>,
    ) -> Result<(), ErrorBody> {
        if matches!(job.scope, Scope::All) || self.locked.is_none() {
            self.refresh_locked(source).await?;
        }
        let locked = self.locked.as_ref().unwrap();
        let (method, params) = match &job.scope {
            Scope::All => {
                if self.initial {
                    self.dirty.extend(
                        blocking_section(|| source.store.catalog_plugin_grant_agents())
                            .map_err(store_error)?,
                    );
                    self.initial = false;
                }
                let pairs = source.granted_pairs()?;
                self.dirty
                    .extend(pairs.iter().map(|(_, agent)| agent.clone()));
                self.dirty.retain(|agent| !self.retired.contains(agent));
                let uses = uses_by_user(locked, &self.dirty, &pairs);
                Self::push_pages(&mut self.jobs, &uses);
                return Ok(());
            }
            Scope::Sync(users) => {
                let active: Users = users.difference(&self.retired).cloned().collect();
                if active.is_empty() && !users.is_empty() {
                    return Ok(());
                }
                let uses = uses_by_user(locked, &active, &source.granted_pairs()?);
                let count = uses.values().map(Vec::len).sum::<usize>();
                if count > MAX_USES {
                    // Replacement is scoped by user; one agent over the cap
                    // cannot be split without clearing uses on a different page.
                    if active.len() == 1 {
                        return Err(error(
                            "use_sync_too_large",
                            "one Alfonso has more than 256 plugin uses",
                        ));
                    }
                    Self::push_pages(&mut self.jobs, &uses);
                    return Ok(());
                }
                let uses: Vec<_> = uses.into_values().flatten().collect();
                (SYNC, sync_report(locked, &active, &uses))
            }
            Scope::Pair((package, agent)) => {
                if self.retired.contains(agent) {
                    return Ok(());
                }
                if !locked.contains_key(package) {
                    self.refresh_locked(source).await?;
                }
                let Some(incarnation) = self.locked.as_ref().and_then(|locked| locked.get(package))
                else {
                    // Removing a package from the install set detaches its uses.
                    return Ok(());
                };
                let access =
                    blocking_section(|| source.store.catalog_plugin_access_state(agent, package))
                        .map_err(store_error)?;
                let method = if access == PluginAccessState::Granted {
                    SET
                } else {
                    CLEAR
                };
                (
                    method,
                    json!({"owner": OWNER, "package": package, "incarnation": incarnation, "user": user(agent)}),
                )
            }
        };
        let result = self.send(source, job, method, params).await;
        if result.is_ok() {
            if let Scope::Sync(users) = &job.scope {
                self.dirty.retain(|agent| !users.contains(agent));
            }
        }
        result
    }

    async fn send(
        &mut self,
        source: &Source<'_, impl Peer>,
        job: &mut Job,
        method: &'static str,
        mut params: Value,
    ) -> Result<(), ErrorBody> {
        // A retry is the same operation only while its body is unchanged and
        // no other report might have superseded it at Entorhinal.
        let request = match &job.last_request {
            Some(request)
                if request.serial == self.serial
                    && request.method == method
                    && request.params == params =>
            {
                request
            }
            _ => {
                self.serial += 1;
                job.last_request.insert(CachedRequest {
                    serial: self.serial,
                    method,
                    params: params.clone(),
                    key: crate::facade::fresh_request_id(),
                })
            }
        };
        params["request_key"] = json!(request.key);
        let reply = call(source.home, source.peer, method, params).await?;
        serde_json::from_value::<Reply>(reply).map_err(|_| {
            error(
                "catalog_use_reply_invalid",
                "Entorhinal returned a malformed use reply",
            )
        })?;
        Ok(())
    }

    fn push_pages(jobs: &mut VecDeque<Job>, uses: &BTreeMap<&str, Vec<Value>>) {
        let mut pages = Vec::new();
        let mut page = Users::new();
        let mut size = 0;
        for (&agent, entries) in uses {
            if entries.len() > MAX_USES {
                pages.push(Users::from([agent.to_owned()]));
                continue;
            }
            if size + entries.len() > MAX_USES {
                pages.push(std::mem::take(&mut page));
                size = 0;
            }
            page.insert(agent.to_owned());
            size += entries.len();
        }
        if !page.is_empty() || pages.is_empty() {
            pages.push(page);
        }
        for page in pages.into_iter().rev() {
            jobs.push_front(Job::new(Scope::Sync(page)));
        }
    }

    fn failed(&mut self, source: &Source<'_, impl Peer>, mut job: Job, refusal: &ErrorBody) {
        if refusal.code != "not_home" {
            self.warn(refusal);
        }
        if matches!(refusal.code.as_str(), "use_stale" | "package_not_installed") {
            self.locked = None;
            self.schedule_sync();
            if let Scope::Pair((_, agent)) = job.scope {
                self.dirty.insert(agent);
            } else {
                // Retry a stale sync against a new lock even if no other work
                // arrives, without busy-looping on a changing install target.
                self.jobs.front_mut().unwrap().backoff();
            }
            return;
        }
        if refusal.code == "user_not_found" {
            if let Some(users) = refusal
                .detail
                .as_ref()
                .and_then(|detail| detail["users"].as_array())
            {
                for id in users.iter().filter_map(|user| user["id"].as_str()) {
                    if blocking_section(|| source.registry.lookup(id)) == AgentLookup::Retired {
                        self.retired.insert(id.to_owned());
                        self.dirty.remove(id);
                    }
                }
            }
        }
        if matches!(
            refusal.code.as_str(),
            "user_not_found" | "use_user_not_resident"
        ) {
            if let Scope::Sync(users) = &mut job.scope {
                users.retain(|agent| !self.retired.contains(agent));
                match users.len() {
                    0 => return,
                    1 => (),
                    _ => {
                        // A refusal applies to the whole page. Split it so a
                        // user who cannot sync does not hold up the others.
                        let mid = users.iter().nth(users.len() / 2).unwrap().clone();
                        let other = users.split_off(&mid);
                        self.jobs.push_front(Job::new(Scope::Sync(other)));
                        self.jobs.push_front(Job::new(job.scope));
                        return;
                    }
                }
            }
        }
        job.backoff();
        self.jobs.push_back(job);
    }
}

fn uses_by_user<'a>(
    locked: &Locked,
    users: &'a Users,
    pairs: &BTreeSet<Pair>,
) -> BTreeMap<&'a str, Vec<Value>> {
    let mut uses: BTreeMap<_, Vec<_>> = users
        .iter()
        .map(|agent| (agent.as_str(), Vec::new()))
        .collect();
    for (package, agent) in pairs {
        if let (Some(incarnation), Some(uses)) = (locked.get(package), uses.get_mut(agent.as_str()))
        {
            uses.push(json!({"package": package, "incarnation": incarnation, "user": user(agent)}));
        }
    }
    uses
}

struct Source<'a, P> {
    store: &'a PlexusStore,
    home: &'a ConnectorHome,
    registry: &'a dyn AgentRegistry,
    peer: &'a P,
    wakes: &'a Wakes,
}

impl<P: Peer> Source<'_, P> {
    fn granted_pairs(&self) -> Result<BTreeSet<Pair>, ErrorBody> {
        blocking_section(|| self.store.granted_catalog_plugin_pairs()).map_err(store_error)
    }
}

async fn run(source: Source<'_, impl Peer>, mut stop: mpsc::Receiver<()>) {
    let mut reporter = Reporter {
        initial: true,
        ..Default::default()
    };
    let mut decisions = source.home.decisions();
    let mut was_home = false;
    loop {
        if !source.home.held() {
            was_home = false;
            tokio::select! {
                _ = stop.recv() => return,
                changed = decisions.changed() => if changed.is_err() { return; },
            }
            continue;
        }
        if !was_home {
            reporter.schedule_sync();
            was_home = true;
        }
        reporter.receive(std::mem::take(&mut *source.wakes.pending.lock().unwrap()));
        let next = reporter.jobs.iter().map(|job| job.due).min();
        tokio::select! {
            biased;
            _ = stop.recv() => return,
            changed = decisions.changed() => if changed.is_err() { return; },
            _ = source.wakes.ready.notified() => {},
            _ = async {
                match next {
                    Some(due) => tokio::time::sleep_until(due).await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(index) = reporter.jobs.iter().position(|job| job.due <= Instant::now()) else { continue; };
                let mut job = reporter.jobs.remove(index).unwrap();
                if let Err(refusal) = reporter.attempt(&mut job, &source).await {
                    reporter.failed(&source, job, &refusal);
                }
            }
        }
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(path) = state.runtime.catalog_consumer_connection_file.as_deref() else {
            return;
        };
        run(
            Source {
                store: state.store(),
                home: &state.runtime.connector_home,
                registry: state.runtime.agent_registry.as_ref(),
                peer: &Routes(path),
                wakes: &state.runtime.catalog_plugin_wakes.uses,
            },
            stop,
        )
        .await;
    })
}

#[cfg(test)]
pub(crate) mod fixture;
