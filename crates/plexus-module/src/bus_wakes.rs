//! Bus messages only wake authoritative reads. No body or key-value marker grants authority.

use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use cortexkit_bus_client::{BusClient, EventItem, EventReader};
use cortexkit_bus_naming::AccountNames;
use cortexkit_bus_nats::NatsConnection;
use cortexkit_bus_trait::{
    BusResult, Register, RegisterEntry, RegisterUpdate, RegisterWatch, WatchEvent,
};
use serde::Deserialize;

use crate::ModuleState;

const INSTALL_MARKER_KEY: &str = "catalog.install";
const STATUS_MARKER_KEY: &str = "catalog.status";

#[derive(Deserialize, PartialEq, Eq)]
struct InstallMarker {
    generation: u64,
    incarnation: String,
}

#[derive(Deserialize)]
struct StatusMarker {
    generation: u64,
}

/// Entorhinal republishes on reconnect. Remember each key independently so an
/// identical publication does not wake another read.
#[derive(Default)]
pub(crate) struct InstallMarkerWake {
    install: Mutex<Option<InstallMarker>>,
    status: Mutex<Option<u64>>,
}

impl InstallMarkerWake {
    fn observe(&self, entry: &RegisterEntry) -> bool {
        match entry.key.as_str() {
            INSTALL_MARKER_KEY => {
                serde_json::from_slice::<InstallMarker>(&entry.value).is_ok_and(|marker| {
                    !marker.incarnation.is_empty() && record_marker(&self.install, marker)
                })
            }
            // This process-local counter can go down when Entorhinal restarts.
            // Only equality suppresses a wake; the read itself has a separate generation.
            STATUS_MARKER_KEY => serde_json::from_slice::<StatusMarker>(&entry.value)
                .is_ok_and(|marker| record_marker(&self.status, marker.generation)),
            _ => false,
        }
    }
}

fn record_marker<T: PartialEq>(last: &Mutex<Option<T>>, current: T) -> bool {
    let mut last = last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if last.as_ref() == Some(&current) {
        return false;
    }
    *last = Some(current);
    true
}

/// The open watches of the bus keys that change with each install. Without one
/// nothing tells this module about an install, so it has to ask. They are
/// counted because a new watch can open before the one that it replaces is
/// gone.
#[derive(Default)]
pub(crate) struct InstallWatches {
    open: AtomicUsize,
    last_closed: tokio::sync::Notify,
}

pub(crate) struct OpenWatch<'a>(&'a InstallWatches);

impl InstallWatches {
    pub(crate) fn open(&self) -> OpenWatch<'_> {
        self.open.fetch_add(1, Ordering::SeqCst);
        OpenWatch(self)
    }

    pub(crate) fn any(&self) -> bool {
        self.open.load(Ordering::SeqCst) != 0
    }

    pub(crate) async fn last_closed(&self) {
        self.last_closed.notified().await;
    }
}

impl Drop for OpenWatch<'_> {
    fn drop(&mut self) {
        if self.0.open.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.last_closed.notify_one();
        }
    }
}

fn wake_install(state: &ModuleState, entry: &RegisterEntry) {
    let wakes = &state.runtime.catalog_plugin_wakes;
    if wakes.install_marker.observe(entry) {
        wakes.install.notify_one();
    }
}

pub enum ModuleEventItem {
    Ignored,
    Malformed,
    Handled,
}

/// The reader attaches only to an existing durable subscription. The bus
/// service creates and configures that subscription.
#[async_trait]
pub trait ModuleEventReader: Send {
    async fn next(&mut self) -> Result<Option<ModuleEventItem>, String>;
    async fn ack(&mut self) -> Result<(), String>;
}

struct SessionEvents {
    client: Arc<BusClient>,
    state: Arc<ModuleState>,
    reader: Option<EventReader>,
    pending: Option<EventItem>,
}

#[cfg(test)]
pub(crate) fn session_reader(
    client: Arc<BusClient>,
    state: Arc<ModuleState>,
) -> Box<dyn ModuleEventReader> {
    Box::new(SessionEvents {
        client,
        state,
        reader: None,
        pending: None,
    })
}

#[async_trait]
impl ModuleEventReader for SessionEvents {
    async fn next(&mut self) -> Result<Option<ModuleEventItem>, String> {
        if self.reader.is_none() {
            let durable =
                AccountNames::module_consumer_name("plexus").map_err(|error| error.to_string())?;
            self.reader = Some(
                self.client
                    .event_reader(&durable)
                    .await
                    .map_err(|_| "event_reader_bind_failed")?,
            );
        }
        let item = match self.reader.as_mut().expect("attached reader").next().await {
            Ok(item) => item,
            Err(_) => {
                self.reader = None;
                return Err("event_reader_failed".into());
            }
        };
        let result = match &item {
            EventItem::Delivery(delivery)
                if delivery.subject.module == "cingulate"
                    && delivery.subject.event == "card_settled"
                    && delivery.subject.version == 1
                    && delivery.subject.reader.as_deref() == Some("plexus") =>
            {
                schedule_card_settled(&self.state, &delivery.body).await?;
                ModuleEventItem::Handled
            }
            EventItem::Delivery(_) => ModuleEventItem::Ignored,
            EventItem::Malformed(_) => {
                tracing::debug!(target: "bus", "malformed event received");
                ModuleEventItem::Malformed
            }
            _ => return Err("unknown_event_item".into()),
        };
        self.pending = Some(item);
        Ok(Some(result))
    }

    async fn ack(&mut self) -> Result<(), String> {
        match self.pending.take() {
            Some(EventItem::Delivery(delivery)) => delivery.ack().await,
            Some(EventItem::Malformed(delivery)) => delivery.term().await,
            None => return Ok(()),
            _ => return Err("unknown_event_item".into()),
        }
        .map_err(|_| "event_ack_failed".into())
    }
}

#[derive(Deserialize)]
struct CardSettled {
    elicitation_id: String,
    feed: String,
    seq: u64,
}

async fn schedule_card_settled(state: &Arc<ModuleState>, body: &[u8]) -> Result<(), String> {
    let Some(pointer) = serde_json::from_slice::<CardSettled>(body)
        .ok()
        .filter(|pointer| pointer.feed == "answers" && !pointer.elicitation_id.is_empty())
    else {
        tracing::debug!(target: "bus", "malformed card settlement ignored");
        return Ok(());
    };
    let store = state.store().clone();
    let _sequence = pointer.seq;
    let (bots, access, keep, question) = tokio::task::spawn_blocking(move || {
        let card_id = pointer.elicitation_id.as_str();
        let bots: BTreeSet<_> = store
            .github_manifest_bindings()?
            .into_iter()
            .filter(|row| {
                row.present && row.state == "pending" && row.card_id.as_deref() == Some(card_id)
            })
            .map(|row| row.app_handle_id)
            .collect();
        Ok::<_, cortexkit_store::StoreError>((
            bots,
            store.is_access_card(card_id)?,
            store.is_keep_card(card_id)?,
            store.is_question_card(card_id)?.then(|| card_id.to_owned()),
        ))
    })
    .await
    .map_err(|_| "manifest_card_lookup_join_failed")?
    .map_err(|_| "manifest_card_lookup_failed")?;
    if !bots.is_empty() {
        state.runtime.manifest_binding_wake.card_settled(bots);
    } else if access {
        state.runtime.access_card_settled.notify_one();
    } else if keep {
        state.runtime.keep_card_settled.notify_one();
    } else if let Some(card_id) = question {
        state.runtime.late_calls.card_settled(&card_id);
    } else {
        tracing::debug!(target: "bus", "card settlement is for no card that is followed here");
    }
    Ok(())
}

/// Watch Entorhinal's change register for this session: plugin installs,
/// and agent and registry changes.
pub(crate) fn spawn_session_watches(
    state: Arc<ModuleState>,
    client: Arc<BusClient>,
    account: &AccountNames,
) -> Result<WakeTask, String> {
    let account = account.clone();
    let mut changes = client.connection_changes();
    // A clone of the client's receiver may hold a replacement made before this
    // watch opened; only later ones should reopen it.
    changes.borrow_and_update();
    let mut watch = spawn_change_watch(state.clone(), client.connection(), &account)?;
    Ok(WakeTask(tokio::spawn(async move {
        loop {
            if changes.changed().await.is_err() {
                return;
            }
            drop(watch);
            watch = match spawn_change_watch(state.clone(), client.connection(), &account) {
                Ok(watch) => watch,
                Err(_) => return,
            };
        }
    })))
}

/// Read plexus's module events (card settlements) from the durable module
/// consumer for this session.
pub(crate) fn spawn_module_events(state: Arc<ModuleState>, client: Arc<BusClient>) -> WakeTask {
    WakeTask(tokio::spawn(async move {
        let mut reader = SessionEvents {
            client,
            state,
            reader: None,
            pending: None,
        };
        let (_stop, rx) = tokio::sync::mpsc::channel(1);
        run_module_event_reader(&mut reader, rx).await;
    }))
}

/// A missing durable is a retryable reader failure, never module startup failure.
pub async fn run_module_event_reader(
    reader: &mut dyn ModuleEventReader,
    mut stop: tokio::sync::mpsc::Receiver<()>,
) {
    let mut failures = 0u32;
    let mut logged = false;
    loop {
        let result = tokio::select! {
            _ = stop.recv() => return,
            result = read_module_event_once(reader) => result,
        };
        match result {
            Ok(true) => {
                failures = 0;
            }
            _ => {
                if !logged {
                    tracing::info!(target: "bus", "module event reader deferred");
                    logged = true;
                }
                failures = failures.saturating_add(1);
                let delay = retry_delay(failures);
                tokio::select! {
                    _ = stop.recv() => return,
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}

/// Process one durable delivery, acknowledging it only after its wake succeeds.
pub async fn read_module_event_once(reader: &mut dyn ModuleEventReader) -> Result<bool, String> {
    if reader.next().await?.is_none() {
        return Err("module_event_reader_ended".into());
    }
    reader.ack().await?;
    Ok(true)
}

fn retry_delay(failures: u32) -> Duration {
    Duration::from_secs(1u64.checked_shl(failures.min(9)).unwrap_or(300).min(300))
}

pub(crate) struct WakeTask(tokio::task::JoinHandle<()>);
impl Drop for WakeTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) fn spawn_change_watch(
    state: Arc<ModuleState>,
    connection: NatsConnection,
    account: &AccountNames,
) -> Result<WakeTask, String> {
    let bucket = account
        .module_bucket_name("entorhinal", "changes")
        .map_err(|error| error.to_string())?;
    Ok(WakeTask(tokio::spawn(run_change_watch(
        state,
        NatsChanges { connection, bucket },
    ))))
}

#[async_trait]
trait ChangesSource: Send + Sync {
    async fn watch(&self) -> BusResult<Box<dyn RegisterWatch>>;
}

struct NatsChanges {
    connection: NatsConnection,
    bucket: String,
}
#[async_trait]
impl ChangesSource for NatsChanges {
    async fn watch(&self) -> BusResult<Box<dyn RegisterWatch>> {
        let register = self.connection.register(&self.bucket).await?;
        Ok(Box::new(register.watch("").await?))
    }
}

async fn run_change_watch(state: Arc<ModuleState>, source: impl ChangesSource) {
    let mut failures = 0;
    let mut logged = false;
    let mut watched_before = false;
    let mut ownership = OwnershipWake::default();
    let mut agents = AgentWake::default();
    loop {
        let result = async {
            let mut watch = source.watch().await?;
            let _open = state.runtime.catalog_plugin_wakes.install_watches.open();
            failures = 0;
            if watched_before {
                if let Some(mail) = &state.runtime.mail {
                    mail.invalidate();
                }
                // A replacement snapshot may omit marker keys. Fold it into
                // one wake for each sweep.
                if let WatchEvent::Snapshot { entries, .. } = watch.next().await? {
                    for entry in &entries {
                        wake_install(&state, entry);
                    }
                }
                ownership.pending = true;
                agents.pending = true;
            }
            watched_before = true;
            consume_changes(watch.as_mut(), &state, &mut ownership, &mut agents).await
        }
        .await;
        if let Err(error) = result {
            if let Some(mail) = &state.runtime.mail {
                mail.invalidate();
            }
            if !logged {
                tracing::info!(
                    target: "bus",
                    %error,
                    "entorhinal changes unavailable; timers remain active"
                );
                logged = true;
            }
            failures += 1;
            tokio::time::sleep(retry_delay(failures)).await;
        }
    }
}

#[derive(Default)]
struct OwnershipWake {
    pending: bool,
    last: Option<tokio::time::Instant>,
}

impl OwnershipWake {
    fn delay(&self) -> Duration {
        self.last
            .map(|last| {
                (last + Duration::from_secs(10))
                    .saturating_duration_since(tokio::time::Instant::now())
            })
            .unwrap_or(Duration::ZERO)
    }
}

#[derive(Default)]
struct AgentWake {
    pending: bool,
}

/// A new snapshot or a watch catch-up can both wake the retired-agent sweep.
/// Keep the throttle outside the watcher task so reconnects cannot start extra
/// sweeps.
#[derive(Default)]
pub(crate) struct AgentSweepThrottle(Mutex<Option<tokio::time::Instant>>);

impl AgentSweepThrottle {
    fn delay(&self) -> Duration {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .map(|last| {
                (last + Duration::from_secs(60))
                    .saturating_duration_since(tokio::time::Instant::now())
            })
            .unwrap_or(Duration::ZERO)
    }

    fn claim(&self) -> bool {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = tokio::time::Instant::now();
        if last.is_some_and(|last| now.duration_since(last) < Duration::from_secs(60)) {
            return false;
        }
        *last = Some(now);
        true
    }
}

async fn consume_changes<W: RegisterWatch + ?Sized>(
    watch: &mut W,
    state: &Arc<ModuleState>,
    ownership: &mut OwnershipWake,
    agents: &mut AgentWake,
) -> BusResult<()> {
    let throttle = state.runtime.agent_sweep_throttle.clone();
    loop {
        tokio::select! {
            result = watch.next() => {
                let entries = match result? {
                    WatchEvent::Snapshot { entries, .. } => entries,
                    WatchEvent::Update(RegisterUpdate::Put(entry)) => vec![entry],
                    _ => Vec::new(),
                };
                for entry in entries {
                    wake_install(state, &entry);
                    match entry.key.as_str() {
                        "registry" => ownership.pending = true,
                        "mail" => {
                            if let Some(mail) = &state.runtime.mail { mail.invalidate(); }
                        }
                        "agents" => {
                            agents.pending = true;
                            state.runtime.github_bot_package.agents_changed.notify_one();
                            state.runtime.app_import_wake.notify_one();
                        }
                        _ => {}
                    }
                }
            }
            _ = tokio::time::sleep(throttle.delay()), if agents.pending => {
                if !throttle.claim() { continue; }
                agents.pending = false;
                let state = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    plexus_core::agent_retirement::run_and_report(state.store(), state.runtime.agent_registry.as_ref(), &state.runtime.agent_sweep_resume);
                }).await;
            }
            _ = tokio::time::sleep(ownership.delay()), if ownership.pending => {
                ownership.pending = false;
                ownership.last = Some(tokio::time::Instant::now());
                // The watches of the GitHub app are this computer's own.
                state.health.relay.app().match_projects();
                state.runtime.ownership_resume.projects_changed();
                // Repository-ownership reconciliation serves the fleet's GitHub
                // watching, so only the watch.github holder runs it; the hourly
                // scheduler task covers a wake missed while standing by.
                if !state.runtime.watch_github.held() || state.runtime.fleet_watch_ready.as_ref().is_some_and(|ready| !*ready.borrow()) {
                    continue;
                }
                if let Some(registry) = state.runtime.repository_registry.clone() {
                    let state = state.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        plexus_core::repository_ownership::run_and_report(state.store(), registry.as_ref(), plexus_core::storage::now_ms(), &state.runtime.ownership_resume);
                    }).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
