//! Authenticated NATS bus connection and outbox drain for plexus notices.
//! Obtains credentials from ck-bus, the NATS credential module, over subc,
//! the module supervisor. Never logs credential material and drains the store's
//! outbox markers to JetStream.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use cortexkit_bus_client::{
    BusClient, BusClientOptions, Error as BusClientError, HubUnavailableReason,
};
use cortexkit_bus_naming::AccountNames;
use cortexkit_bus_nats::{NatsConnection, NatsConnectionState};
use cortexkit_bus_trait::{BusError, ContentDigest, Headers, PublishReceipt, Stream};
use plexus_core::storage::event_notices::EventNotice;
use plexus_core::storage::event_outbox::{OutboxCursor, OutboxVersion};
use plexus_core::{event_key::PUBLISHED_EVENTS, storage::now_ms, EventHeaders, PlexusStore};
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use tokio::sync::{mpsc, watch};

use tracing_subscriber::layer::SubscriberExt;

use crate::{health::HealthState, ModuleState};

mod notices;

const OUTBOX_BATCH: usize = 50;
const OUTBOX_IDLE: Duration = Duration::from_secs(30);

fn session_reusable(error: &str) -> bool {
    matches!(
        error,
        "nats_publish_refused" | "nats_publish_clamped" | "nats_publish_capacity"
    )
}

const OWN_CRATE_NAMES: &[&str] = &[
    "plexus_core",
    "plexus_mail",
    "plexus_module",
    "plexus_conformance",
    "ck_plexus",
    "ck_plexus_admin",
];

pub(crate) fn safe_log_layer(
    config: cortexkit_log::Config,
) -> Result<(cortexkit_log::LogLayer, cortexkit_log::Handle), cortexkit_log::InitError> {
    // The logger gives every dependency a separate namespace and default WARN
    // cap. Only these compiled Plexus crates keep the module's own namespaces.
    // The NATS client stays at WARN, and its connector module stays silent:
    // routine credential rotations redial through it, and its per-retry ERROR
    // lines would otherwise read as placement faults. The bus client's own
    // one-line WARN still reports each real outage.
    let crates = cortexkit_log::Crates::new()
        .own(OWN_CRATE_NAMES.iter().copied())
        // cortexkit-tls reports the first accepted computer-list certificate at
        // INFO and a failed list read at WARN. As a dependency its INFO line would
        // be capped at WARN, so let it use the module's own level. Its target is
        // `cortexkit_tls::computer_list` (contains `::`), which maps to the bare
        // `plexus` logger. Kept out of `OWN_CRATE_NAMES`, which bus tests pin to
        // this workspace's shipped crate targets.
        .own(["cortexkit_tls"])
        .ceiling("tungstenite", cortexkit_log::LevelFilter::OFF)
        .ceiling("tokio_tungstenite", cortexkit_log::LevelFilter::OFF)
        .ceiling("async_nats", cortexkit_log::LevelFilter::WARN)
        .ceiling("async_nats::connector", cortexkit_log::LevelFilter::OFF);
    #[cfg(test)]
    crate::test_support::hear_events_first_met_on_other_threads();
    let (layer, handle) = cortexkit_log::layer(config)?;
    Ok((layer.with_crates(crates), handle))
}

pub(crate) fn init_logger_from_env() -> Result<cortexkit_log::Handle, cortexkit_log::InitError> {
    let (layer, handle) = safe_log_layer(cortexkit_log::Config::from_env()?)?;
    tracing::subscriber::set_global_default(tracing_subscriber::Registry::default().with(layer))
        .map_err(|_| cortexkit_log::InitError::GlobalSubscriberAlreadySet)?;
    handle.install_panic_hook();
    Ok(handle)
}

/// Abstract publisher for event notices.
#[async_trait]
#[allow(clippy::double_must_use)]
pub trait EventPublisher: Send + Sync {
    fn connection(&self) -> Option<NatsConnection> {
        None
    }
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String>;
}

/// Real NATS JetStream publisher using `cortexkit-bus-nats`.
pub struct NatsEventPublisher {
    pub connection: NatsConnection,
    pub stream_name: String,
}

/// Read the current NATS connection for each notice after a credential re-issue.
/// The raw stream publisher preserves GitHub's empty payload and digest header;
/// readers retrieve the stored event body from Plexus rather than from the bus.
struct ClientEventPublisher(Arc<BusClient>);

#[async_trait]
impl EventPublisher for ClientEventPublisher {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        let account = AccountNames::derive(self.0.acct()).map_err(|_| "ckbus_invalid_account")?;
        NatsEventPublisher {
            connection: self.0.connection(),
            stream_name: account.streams().event.clone(),
        }
        .publish(subject, id, digest, headers)
        .await
    }
}

/// Searches only enqueue. The outbox task supplies a weak reference to its bus
/// session, so a search or a plugin-access notice cannot keep the session
/// alive after the outbox task drops it.
#[derive(Default)]
pub(crate) struct RouteFactBus {
    binding: Mutex<Option<std::sync::Weak<BusClient>>>,
}

impl RouteFactBus {
    fn bind(&self, client: &Arc<BusClient>) {
        *self.binding.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::downgrade(client));
    }

    fn session(&self) -> Result<Arc<BusClient>, &'static str> {
        self.binding
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or("route_fact_session_absent")
    }

    pub(crate) async fn publish_plugin_access(
        &self,
        agent: &str,
        package: &str,
        body: Vec<u8>,
    ) -> Result<(), &'static str> {
        use plexus_core::event_key::PLUGIN_ACCESS_CHANGED;
        let filters =
            plugin_access_headers(agent, package).ok_or("plugin_access_notice_invalid")?;
        self.publish_plugin_notice(PLUGIN_ACCESS_CHANGED, &filters, body)
            .await
    }

    pub(crate) async fn publish_mail_matches(
        &self,
        module: &str,
        body: &serde_json::Value,
    ) -> Result<(), &'static str> {
        let client = self.session()?;
        let account = client.acct();
        AccountNames::derive(account).map_err(|_| "ckbus_invalid_account")?;
        // This is a local invalidation, not an event with a stored body.
        let subject = format!("ck.{account}.live.{module}.mail_matches_changed.v1");
        let bytes = serde_json::to_vec(body).map_err(|_| "mail_hint_invalid")?;
        client
            .connection()
            .client()
            .publish(subject, bytes.into())
            .await
            .map_err(|_| "mail_hint_unavailable")
    }

    pub(crate) async fn publish_plugin_notice(
        &self,
        event: &str,
        filters: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<(), &'static str> {
        if body.len() > PLUGIN_ACCESS_BODY_LIMIT {
            return Err("plugin_access_notice_invalid");
        }
        let client = self.session()?;
        let account = AccountNames::derive(client.acct()).map_err(|_| "ckbus_invalid_account")?;
        let subject = account
            .event_subject("plexus", event, 1)
            .map_err(|_| "plugin_access_subject_invalid")?;
        // The bus client's inline-body helper does not accept filter headers.
        // Send the same digest and message id with the declared labels.
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(
            async_nats::header::NATS_MESSAGE_ID,
            crate::fresh_request_id().as_str(),
        );
        headers.insert(
            "Ck-Content-Digest",
            ContentDigest::of_bytes(&body).to_string().as_str(),
        );
        for &(name, value) in filters {
            headers.insert(name, value);
        }
        async_nats::jetstream::new(client.connection().client())
            .publish_with_headers(subject, headers, body.into())
            .await
            .map_err(|_| "plugin_access_publish_failed")?
            .await
            .map_err(|_| "plugin_access_publish_failed")?;
        Ok(())
    }
}

/// The largest `plugin_access_changed` body, in bytes, that the bus publishes.
pub(crate) const PLUGIN_ACCESS_BODY_LIMIT: usize = 4096;

pub(crate) fn plugin_access_headers<'a>(
    agent: &'a str,
    package: &'a str,
) -> Option<[(&'static str, &'a str); 2]> {
    (!agent.chars().any(char::is_control) && !package.chars().any(char::is_control))
        .then_some([("agent", agent), ("package", package)])
}

pub(crate) fn plugin_skills_headers(agent: &str) -> Option<[(&'static str, &str); 1]> {
    (!agent.chars().any(char::is_control)).then_some([("agent", agent)])
}

impl plexus_core::web_search::routing::RouteFactPublisher for RouteFactBus {
    fn publish_event<'a>(
        &'a self,
        event: &'a str,
        version: u32,
        reader: Option<&'a str>,
        msg_id: &'a str,
        body: &'a [u8],
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.session()?;
            let receipt = client
                .publish_event(event, version, reader, msg_id, body.to_vec())
                .await
                .map_err(|_| "route_fact_publish_failed")?;
            if receipt.duplicate() {
                tracing::debug!(
                    target: "bus",
                    notice_id = %msg_id,
                    "route fact retry acknowledged"
                );
            }
            Ok(())
        })
    }
}

#[async_trait]
impl EventPublisher for NatsEventPublisher {
    fn connection(&self) -> Option<NatsConnection> {
        Some(self.connection.clone())
    }
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        let stream = self.connection.stream(&self.stream_name);
        stream
            .publish(subject, id, digest, headers)
            .await
            .map_err(|error| {
                match error {
                    BusError::Denied { .. } | BusError::Absent { .. } => "nats_publish_refused",
                    BusError::Clamped { .. } => "nats_publish_clamped",
                    BusError::Unavailable {
                        exhausted_limit: Some(_),
                        ..
                    } => "nats_publish_capacity",
                    _ => "nats_publish_failed",
                }
                .into()
            })
    }
}

/// Build filter headers from the event's declaration so a notice cannot gain
/// labels the manifest does not promise.
///
/// An event with no published declaration (a stored row whose declaration was
/// later removed) is an error for that row, not a panic: the outbox holds rows
/// written by older builds, and one such row must not kill the drain task.
pub(crate) fn notice_headers(
    event_name: &str,
    event: &EventHeaders,
    agent: Option<&str>,
) -> Result<BTreeMap<String, String>, String> {
    let declaration = PUBLISHED_EVENTS
        .iter()
        .find(|declaration| declaration.name == event_name)
        .ok_or_else(|| format!("event_undeclared: {event_name} has no published declaration"))?;
    let mut headers = BTreeMap::new();
    headers.insert("kind".to_string(), event_name.to_string());
    // A producer that fills a label this event doesn't declare is a drift between
    // the producers and the declaration. The label is withheld either way, so say
    // so instead of dropping it silently.
    let undeclared: Vec<&str> = [
        ("pr", event.pr.is_some()),
        ("branch", event.branch.is_some()),
        ("conclusion", event.conclusion.is_some()),
    ]
    .into_iter()
    .filter(|(name, set)| *set && !declaration.headers.contains(name))
    .map(|(name, _)| name)
    .collect();
    if !undeclared.is_empty() {
        tracing::warn!(
            target: "bus",
            event = %event_name,
            labels = ?undeclared,
            "notice withheld undeclared labels"
        );
    }
    for name in declaration.headers {
        let value = match *name {
            "repo" => Some(event.repo.to_ascii_lowercase()),
            "project" => event.project.clone(),
            "pr" => event.pr.clone(),
            "branch" => event.branch.clone(),
            "conclusion" => event.conclusion.clone(),
            "agent" => agent.map(str::to_owned),
            other => {
                return Err(format!(
                    "event_header_unmapped: {event_name} declares header {other} with no publisher mapping"
                ))
            }
        };
        if let Some(value) = value {
            if value.chars().any(char::is_control) {
                return Err("header_invalid".into());
            }
            headers.insert((*name).to_string(), value);
        }
    }
    Ok(headers)
}

/// Rows that cannot form a notice, plus a per-version keyset walk. Rebuild
/// remembered poison keys at the end of each complete sweep so deleted rows
/// cannot accumulate in process memory forever.
#[derive(Default)]
pub(crate) struct UnpublishableRows(Mutex<DrainCursorState>);

#[derive(Default)]
struct DrainCursorState {
    known: BTreeSet<(u8, String)>,
    seen: BTreeSet<(u8, String)>,
    after: BTreeMap<u8, OutboxCursor>,
    refused_passes: BTreeMap<(u8, String), u32>,
}

impl UnpublishableRows {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).known.len()
    }
    fn cursor(&self, version: u8) -> Option<OutboxCursor> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .after
            .get(&version)
            .cloned()
    }
    fn pending_more(&self) -> bool {
        !self
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .after
            .is_empty()
    }
    fn advance(&self, version: u8, cursor: OutboxCursor) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .after
            .insert(version, cursor);
    }
    fn contains(&self, version: u8, key: &str) -> bool {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let key = (version, key.to_owned());
        if state.known.contains(&key) {
            state.seen.insert(key);
            true
        } else {
            false
        }
    }
    fn insert(&self, version: u8, key: &str) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let key = (version, key.to_owned());
        state.known.insert(key.clone());
        state.seen.insert(key);
    }
    fn complete_sweep(&self, version: u8) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let seen = std::mem::take(&mut state.seen);
        state
            .known
            .retain(|key| key.0 != version || seen.contains(key));
        state.seen = seen.into_iter().filter(|key| key.0 != version).collect();
        state.after.remove(&version);
    }

    fn isolated_refusals(
        &self,
        version: u8,
        refused: &[String],
        made_progress: bool,
    ) -> Vec<String> {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        state
            .refused_passes
            .retain(|(v, key), _| *v != version || (made_progress && refused.contains(key)));
        if !made_progress {
            return vec![];
        }
        refused
            .iter()
            .filter_map(|key| {
                let count = state
                    .refused_passes
                    .entry((version, key.clone()))
                    .or_default();
                *count += 1;
                (*count >= 3).then(|| key.clone())
            })
            .collect()
    }
}

fn outbox_version(version: u8) -> OutboxVersion {
    if version == 2 {
        OutboxVersion::V2
    } else {
        OutboxVersion::V1
    }
}

async fn mark_unpublishable(
    store: &Arc<PlexusStore>,
    key: &str,
    version: u8,
    reason: &'static str,
) -> Result<(), String> {
    let db = store.clone();
    let key = key.to_owned();
    tokio::task::spawn_blocking(move || {
        db.mark_outbox_unpublishable(&key, outbox_version(version), reason, now_ms())
    })
    .await
    .map_err(|_| "outbox_dead_letter_join_failed")?
    .map_err(|_| "outbox_dead_letter_failed".into())
}

async fn refresh_unpublishable_count(state: &ModuleState) -> Result<(), String> {
    let db = state.store().clone();
    let count = tokio::task::spawn_blocking(move || db.unpublishable_outbox_count())
        .await
        .map_err(|_| "outbox_count_join_failed")?
        .map_err(|_| "outbox_count_failed")?;
    state.health.stamp_outbox_unpublishable(count);
    Ok(())
}

async fn outbox_has_pending(store: &Arc<PlexusStore>) -> Result<bool, String> {
    let db = store.clone();
    tokio::task::spawn_blocking(move || {
        Ok::<_, cortexkit_store::StoreError>(
            db.notices_waiting()? || !db.pending_route_facts(1)?.is_empty(),
        )
    })
    .await
    .map_err(|_| "outbox_read_join_failed")?
    .map_err(|_| "outbox_read_failed".into())
}

/// The keys whose notices the bus acknowledged, for all projects of the event,
/// and that aren't stamped yet.
#[derive(Default)]
struct Acknowledged {
    v1: Vec<String>,
    v2: Vec<String>,
}

/// Stamping both versions at once writes a row that went out in both only once.
/// If the program ends before, the notices go out again under the same ids, and
/// the bus knows those.
async fn stamp_published(
    store: &Arc<PlexusStore>,
    acknowledged: &mut Acknowledged,
) -> Result<(), String> {
    let Acknowledged { v1, v2 } = std::mem::take(acknowledged);
    if v1.is_empty() && v2.is_empty() {
        return Ok(());
    }
    let db = store.clone();
    tokio::task::spawn_blocking(move || db.mark_notices_published(&v1, &v2, now_ms()))
        .await
        .map_err(|_| "outbox_stamp_join_failed")?
        .map_err(|e| e.to_string())
}

/// Drain one batch of pending outbox events and publish them.
/// Mark each event published only after the JetStream ack: the server's
/// confirmation that the message is stored.
#[cfg(test)]
pub async fn drain_pass(
    store: &Arc<PlexusStore>,
    account: &AccountNames,
    publisher: &(impl EventPublisher + ?Sized),
    batch_size: usize,
) -> Result<usize, String> {
    drain_pass_skipping(
        store,
        account,
        publisher,
        batch_size,
        &UnpublishableRows::default(),
    )
    .await
}

/// Run a pass like [`drain_pass`], using the publisher's record of rows that
/// cannot produce notices so later passes can read past those rows.
pub(crate) async fn drain_pass_skipping(
    store: &Arc<PlexusStore>,
    account: &AccountNames,
    publisher: &(impl EventPublisher + ?Sized),
    batch_size: usize,
    unpublishable: &UnpublishableRows,
) -> Result<usize, String> {
    let mut published = 0;
    let mut first_error: Option<String> = None;
    let mut acknowledged = Acknowledged::default();
    let mut note = |error: String| {
        if first_error.as_deref().is_none_or(session_reusable) {
            first_error = Some(error);
        }
    };
    for &version in plexus_core::event_key::PUBLISHED_EVENT_VERSIONS {
        match drain_version_pass(
            store,
            account,
            publisher,
            batch_size,
            version,
            unpublishable,
            &mut acknowledged,
        )
        .await
        {
            Ok(count) => published += count,
            Err(error) => {
                // After a failure the next version can take until its timeout.
                // The stamps don't wait for that.
                if let Err(error) = stamp_published(store, &mut acknowledged).await {
                    note(error);
                }
                note(error);
            }
        }
    }
    if let Err(error) = stamp_published(store, &mut acknowledged).await {
        note(error);
    }
    first_error.map_or(Ok(published), Err)
}

/// Prepare an event notice's subject, digest, and headers. Return an error
/// if the event cannot supply those parts.
fn prepare_notice(
    account: &AccountNames,
    event: &EventNotice,
    version: u8,
) -> Result<(String, ContentDigest, BTreeMap<String, String>), String> {
    let subject = account
        .event_subject("plexus", &event.event_name, version.into())
        .map_err(|e| format!("event_subject: {e}"))?;
    let digest = event
        .digest
        .parse::<ContentDigest>()
        .map_err(|e| format!("digest_unparsable: {e}"))?;
    let headers = notice_headers(&event.event_name, &event.headers, event.agent.as_deref())?;
    Ok((subject, digest, headers))
}

/// Send the waiting notices of one version. The caller stamps `acknowledged`,
/// also when this returns an error.
async fn drain_version_pass(
    store: &Arc<PlexusStore>,
    account: &AccountNames,
    publisher: &(impl EventPublisher + ?Sized),
    batch_size: usize,
    version: u8,
    unpublishable: &UnpublishableRows,
    acknowledged: &mut Acknowledged,
) -> Result<usize, String> {
    let db = store.clone();
    let after = unpublishable.cursor(version);
    let events = tokio::task::spawn_blocking(move || {
        db.waiting_notices_after(batch_size, version, after.as_ref())
    })
    .await
    .map_err(|_| "outbox_read_join_failed")?
    .map_err(|e| e.to_string())?;
    let mut published = 0;
    let mut refused = Vec::new();
    let mut first_error = None;
    'events: for (event, cursor) in &events {
        if unpublishable.contains(version, &event.event_key) {
            unpublishable.advance(version, cursor.clone());
            continue;
        }
        let (subject, digest, headers) = match prepare_notice(account, event, version) {
            Ok(notice) => notice,
            Err(reason) => {
                tracing::error!(
                    target: "bus",
                    event_key = %event.event_key,
                    version,
                    event = %event.event_name,
                    error = %reason,
                    "outbox event cannot be published and is skipped"
                );
                mark_unpublishable(
                    store,
                    &event.event_key,
                    version,
                    if reason == "header_invalid" {
                        "header_invalid"
                    } else {
                        "notice_invalid"
                    },
                )
                .await?;
                unpublishable.insert(version, &event.event_key);
                unpublishable.advance(version, cursor.clone());
                continue;
            }
        };
        let others = &event.headers.other_projects;
        for notice in notices::notices_of(&event.event_key, version, headers, others) {
            let receipt = match publisher
                .publish(&subject, &notice.id, digest, notice.headers)
                .await
            {
                Ok(receipt) => receipt,
                // Without a stamp, all notices of the event go out again later
                // under the same ids.
                Err(error) if error == "nats_publish_refused" => {
                    tracing::warn!(
                        target: "bus",
                        event_key = %event.event_key,
                        version,
                        code = "nats_publish_refused",
                        "outbox publish refused"
                    );
                    refused.push(event.event_key.clone());
                    unpublishable.advance(version, cursor.clone());
                    first_error.get_or_insert(error);
                    continue 'events;
                }
                Err(error) => {
                    first_error = Some(error);
                    break 'events;
                }
            };
            if receipt.duplicate() {
                // The ids of a stored event never change. A duplicate
                // acknowledges that same notice after a publish-before-stamp
                // crash.
                tracing::debug!(
                    target: "bus",
                    %subject,
                    notice_id = %notice.id,
                    event_key = %event.event_key,
                    stream_sequence = receipt.stream_sequence(),
                    "outbox notice retry acknowledged"
                );
            }
        }

        let keys = if version == 2 {
            &mut acknowledged.v2
        } else {
            &mut acknowledged.v1
        };
        keys.push(event.event_key.clone());
        unpublishable.advance(version, cursor.clone());
        published += 1;
    }
    // A whole-account refusal is a bus outage, not evidence of corrupt rows.
    // Require successful peers in three consecutive passes before quarantining.
    for key in unpublishable.isolated_refusals(version, &refused, published > 0) {
        mark_unpublishable(store, &key, version, "publish_refused").await?;
    }
    if events.len() < batch_size {
        unpublishable.complete_sweep(version);
    }
    first_error.map_or(Ok(published), Err)
}

// async-nats exposes graceful drain but no abortive close. Give each session
// its own small runtime so revocation can destroy every transport task and its
// buffered commands, rather than draining them after authority has been lost.
struct SessionRuntime(Option<tokio::runtime::Runtime>);
impl Drop for SessionRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

pub(crate) struct BusSession {
    client: Option<Arc<BusClient>>,
    account: AccountNames,
    publisher: Box<dyn EventPublisher>,
    _transport: Option<SessionRuntime>,
    wakes: Option<crate::bus_wakes::WakeTask>,
    events: Option<crate::bus_wakes::WakeTask>,
    revokes: Option<crate::bus_revokes::RevokeTask>,
}

impl Drop for BusSession {
    fn drop(&mut self) {
        drop(self.wakes.take());
        drop(self.events.take());
        drop(self.revokes.take());
        // Stop the transport before dropping the last client sender: sender
        // closure must not give the library a chance to flush queued commands.
        drop(self._transport.take());
    }
}

#[async_trait]
#[allow(clippy::double_must_use)]
pub(crate) trait SessionFactory: Send + Sync {
    #[cfg(test)]
    fn observe_pass(&self) {}
    fn needs_idle_session(&self) -> bool {
        false
    }
    async fn open(&self) -> Result<BusSession, BusConnectError>;
}

#[derive(Debug)]
pub(crate) enum BusConnectError {
    Client(BusClientError),
    Other(String),
}

impl From<&str> for BusConnectError {
    fn from(code: &str) -> Self {
        Self::Other(code.into())
    }
}

impl BusConnectError {
    fn log_code(&self) -> &str {
        match self {
            Self::Client(_) => "ckbus_connect_failed",
            Self::Other(code) => code,
        }
    }
}

struct ProductionSessions {
    path: Option<PathBuf>,
}
pub(crate) fn session_factory(path: Option<PathBuf>) -> Arc<dyn SessionFactory> {
    Arc::new(ProductionSessions { path })
}

async fn build_session(path: PathBuf) -> Result<BusSession, BusConnectError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .on_thread_start(plexus_core::thread_protection::protect_runtime_thread)
        .enable_all()
        .build()
        .map_err(|_| "bus_runtime_failed")?;
    let transport = SessionRuntime(Some(runtime));
    let client = transport
        .0
        .as_ref()
        .unwrap()
        .spawn(async move {
            let consumer = Arc::new(
                SubcConsumer::connect(&path, ConsumerOptions::default())
                    .await
                    .map_err(|_| "ckbus_route_connect_failed")?,
            );
            let mut options =
                BusClientOptions::new("plexus").map_err(|_| "ckbus_options_failed")?;
            // Plexus retries a failed session open itself, with its own
            // backoff, and reports the bus unreachable after 60 s of failed
            // opens. The library's default startup grace would hold one open
            // for up to 60 s instead, so that health rule would never see a
            // failure while the server is down. One attempt per open keeps
            // both working.
            options.startup_grace = Duration::ZERO;
            BusClient::connect(consumer, options)
                .await
                .map(Arc::new)
                .map_err(BusConnectError::Client)
        })
        .await
        .map_err(|_| "bus_connect_join_failed")??;
    let account = AccountNames::derive(client.acct()).map_err(|_| "ckbus_invalid_account")?;
    Ok(BusSession {
        client: Some(client.clone()),
        account,
        publisher: Box::new(ClientEventPublisher(client)),
        _transport: Some(transport),
        wakes: None,
        events: None,
        revokes: None,
    })
}

#[async_trait]
impl SessionFactory for ProductionSessions {
    fn needs_idle_session(&self) -> bool {
        true
    }
    async fn open(&self) -> Result<BusSession, BusConnectError> {
        let path = self.path.as_ref().ok_or("ckbus_connection_file_absent")?;
        build_session(path.clone()).await
    }
}

// A full batch can have more rows behind it; otherwise a notification or the
// fallback timer starts the next pass.
pub(crate) fn reconnect_backoff(failures: u32) -> Duration {
    Duration::from_millis(plexus_core::backoff::doubling_ms(
        1_000, failures, 9, 300_000,
    ))
}

async fn wait_for_outbox(store: &PlexusStore, delay: Duration, failures: u32) {
    tokio::select! {
        // A wake must not defeat transport failure backoff.
        _ = store.outbox_committed(), if failures == 0 => {},
        _ = tokio::time::sleep(delay) => {},
    }
}

struct BusConnectionWatch {
    client: Arc<BusClient>,
    replacements: watch::Receiver<u64>,
    transport: watch::Receiver<NatsConnectionState>,
}

impl BusConnectionWatch {
    fn new(client: Arc<BusClient>) -> Self {
        let replacements = client.connection_changes();
        let mut transport = client.connection().connection_state();
        transport.mark_changed();
        Self {
            client,
            replacements,
            transport,
        }
    }

    // Drive the observation alongside the drain's wait and work, so it cannot
    // miss an outage just because there are no outbox rows. There is no detached
    // observer to report a disconnect after Plexus drops the session itself.
    async fn during<F: Future>(
        this: &mut Option<Self>,
        health: &HealthState,
        work: F,
    ) -> F::Output {
        let Some(this) = this else {
            return work.await;
        };
        tokio::select! {
            biased;
            never = watch_bus_connection(
                &mut this.replacements,
                &mut this.transport,
                || this.client.connection().connection_state(),
                health,
            ) => match never {},
            result = work => result,
        }
    }
}

async fn watch_bus_connection(
    replacements: &mut watch::Receiver<u64>,
    transport: &mut watch::Receiver<NatsConnectionState>,
    snapshot: impl Fn() -> watch::Receiver<NatsConnectionState>,
    health: &HealthState,
) -> std::convert::Infallible {
    loop {
        tokio::select! {
            biased;
            replaced = replacements.changed() => {
                if replaced.is_err() {
                    health.note_bus_connect_failed();
                    // The drain will try opening a fresh session on its next pass.
                    break;
                }
                health.note_bus_connected();
                *transport = snapshot();
                transport.mark_changed();
            }
            status = async {
                if transport.changed().await.is_err() {
                    // The old transport has gone away; wait for the replacement.
                    return std::future::pending().await;
                }
                *transport.borrow_and_update()
            } => match status {
                NatsConnectionState::Connected => health.note_bus_connected(),
                NatsConnectionState::Disconnected | NatsConnectionState::Closed => {
                    health.note_bus_connect_failed();
                }
                _ => {}
            },
        }
    }
    std::future::pending().await
}

enum OutboxPassError {
    Connect(BusConnectError),
    Work(String),
}

impl From<String> for OutboxPassError {
    fn from(error: String) -> Self {
        Self::Work(error)
    }
}

/// Run the publisher until shutdown. The session runs on every computer: the
/// hub consumer queues GitHub event notices in each computer's outbox. Plugin
/// access notices, search route facts, card settlements and revocations are
/// generated on the computer that publishes them.
pub(crate) fn spawn_outbox_drain(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    factory: Arc<dyn SessionFactory>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Marks the drain dead in health however the task ends, a panic
        // included, so a stopped drain cannot keep reporting ok.
        let _liveness = crate::health::OutboxDrainLiveness::new(Arc::clone(&state.health));
        // A missing subject or a subject-specific permission can be repaired
        // by the time the module next starts. Malformed notices stay held.
        let mut retry_refusals = true;
        let unpublishable = UnpublishableRows::default();
        let mut session: Option<BusSession> = None;
        let mut connection_watch = None;
        let mut delay = Duration::ZERO;
        let mut failures = 0u32;
        let mut connect_failure_logged = false;
        let mut no_setup_logged = false;
        loop {
            tokio::select! {
                biased;
                _ = stop.recv() => break,
                _ = BusConnectionWatch::during(
                    &mut connection_watch,
                    &state.health,
                    wait_for_outbox(state.store(), delay, failures),
                ) => {}
            }
            if let Err(error) = refresh_unpublishable_count(&state).await {
                state.health.record_publish_error(error);
            }
            let work = async {
                if retry_refusals {
                    let db = state.store().clone();
                    tokio::task::spawn_blocking(move || db.retry_recent_refused_notices(now_ms()))
                        .await
                        .map_err(|_| "outbox_retry_refused_join_failed".to_owned())?
                        .map_err(|_| "outbox_retry_refused_failed".to_owned())?;
                    retry_refusals = false;
                }
                let pending = outbox_has_pending(state.store()).await?;
                if !pending && !factory.needs_idle_session() {
                    return Ok(0);
                }
                #[cfg(test)]
                factory.observe_pass();
                if session.is_none() {
                    match factory.open().await {
                        Ok(opened) => {
                            state.health.note_bus_connected();
                            connection_watch = opened.client.clone().map(BusConnectionWatch::new);
                            session = Some(opened);
                        }
                        Err(error) => return Err(OutboxPassError::Connect(error)),
                    }
                }
                let active = session.as_mut().expect("opened session");
                if active
                    .client
                    .as_ref()
                    .is_some_and(|client| client.connection_changes().has_changed().is_err())
                {
                    return Err(OutboxPassError::Connect("ckbus_maintenance_stopped".into()));
                }
                if active.wakes.is_none() {
                    // Share the session with route facts, the change watch, the
                    // module-event reader and revocations. The durable readers
                    // bind this computer's own JetStream, so they see every event
                    // published here.
                    if let Some(client) = &active.client {
                        state.runtime.route_facts.bind(client);
                        // Startup can observe offers before this binding exists.
                        // Release their held notices as soon as the session opens.
                        state.runtime.plugin_tools.wake_offer_watch();
                        if let Some(gate) = state.runtime.engine.grant_revoke_gate() {
                            // Standing allows wait until this session has drained
                            // the revocations the durable retained while no session
                            // was open.
                            active.revokes = Some(crate::bus_revokes::spawn(
                                state.clone(),
                                client.clone(),
                                &active.account,
                                gate.begin(),
                            ));
                        }
                        active.events = Some(crate::bus_wakes::spawn_module_events(
                            state.clone(),
                            client.clone(),
                        ));
                        active.wakes = Some(crate::bus_wakes::spawn_session_watches(
                            state.clone(),
                            client.clone(),
                            &active.account,
                        )?);
                    }
                }
                BusConnectionWatch::during(&mut connection_watch, &state.health, async {
                    let result = drain_pass_skipping(
                        state.store(),
                        &active.account,
                        active.publisher.as_ref(),
                        OUTBOX_BATCH,
                        &unpublishable,
                    )
                    .await;
                    let route_result = state
                        .runtime
                        .web_search
                        .drain_route_facts(state.store(), OUTBOX_BATCH)
                        .await;
                    refresh_unpublishable_count(&state).await?;
                    result
                        .and_then(|count| route_result.map(|routes| count + routes))
                        .map_err(|error| classify_pass_error(active.client.as_deref(), error))
                })
                .await
            };
            let result = tokio::select! {
                biased;
                _ = stop.recv() => break,
                result = work => result,
            };
            match result {
                Ok(published) => {
                    if published > 0 || !outbox_has_pending(state.store()).await.unwrap_or(true) {
                        state.health.clear_publish_error();
                    }
                    failures = 0;
                    delay = if unpublishable.pending_more()
                        || outbox_has_pending(state.store()).await.unwrap_or(false)
                    {
                        Duration::ZERO
                    } else {
                        OUTBOX_IDLE
                    };
                }
                Err(error) => {
                    let error = match error {
                        OutboxPassError::Connect(BusConnectError::Client(
                            BusClientError::HubUnavailable(HubUnavailableReason::NotSetUp),
                        )) => {
                            state.health.note_bus_not_set_up();
                            if !no_setup_logged {
                                tracing::info!(
                                    target: "bus",
                                    "no hub configured; will retry the shared bus session"
                                );
                                no_setup_logged = true;
                            }
                            None
                        }
                        OutboxPassError::Connect(error) => {
                            state.health.note_bus_connect_failed();
                            if !connect_failure_logged {
                                tracing::info!(
                                    target: "bus",
                                    code = error.log_code(),
                                    "shared bus session unavailable; timers remain active"
                                );
                                connect_failure_logged = true;
                            }
                            None
                        }
                        OutboxPassError::Work(error) => Some(error),
                    };
                    // Dropping a session terminates its transport tasks without
                    // flushing queued messages. Timeouts and auth errors also
                    // require a fresh gated session, not an autonomous retry.
                    if error.as_deref().is_none_or(|code| !session_reusable(code)) {
                        connection_watch = None;
                        session = None;
                    }
                    if let Some(error) = error {
                        state.health.record_publish_error(error);
                    }
                    failures = failures.saturating_add(1);
                    delay = reconnect_backoff(failures);
                }
            }
        }
        drop(session);
    })
}

fn classify_pass_error(client: Option<&BusClient>, error: String) -> OutboxPassError {
    if matches!(
        error.as_str(),
        "nats_publish_failed" | "route_fact_publish_failed"
    ) && client.is_some_and(|client| {
        matches!(
            *client.connection().connection_state().borrow(),
            NatsConnectionState::Disconnected | NatsConnectionState::Closed
        ) || client.connection_changes().has_changed().is_err()
    }) {
        OutboxPassError::Connect(BusConnectError::Other(error))
    } else {
        OutboxPassError::Work(error)
    }
}

#[cfg(test)]
mod several_projects_tests;

#[cfg(test)]
#[path = "bus_tests.rs"]
pub mod tests;

#[cfg(test)]
#[path = "bus_live_tests.rs"]
pub(crate) mod live_tests;
