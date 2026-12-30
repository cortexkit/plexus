//! Synchronous initialization, isolated from the daemon connection reader.

use super::*;
use cortexkit_causes::{Cause, Causes};
use plexus_core::storage::OpenError;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;
use subc_protocol::manifest::ProviderRole;
use subc_protocol::session::{ModuleControlRequestFromModule, ModuleControlResponseToModule};
use tokio::sync::oneshot;

pub(super) enum Outcome<T> {
    Ready(T),
    Blocked(Blocked),
}

pub(super) enum Blocked {
    Database(Cause),
    Journal(PathBuf),
}

impl Blocked {
    pub(super) fn from_error(error: &ModuleError) -> Option<Self> {
        let ModuleError::StartupStore { error, .. } = error else {
            return None;
        };
        match error.as_ref() {
            OpenError::Store(error) if error.is_damaged() => {
                Some(Self::Database(error.cause(DEFAULT_MODULE_ID)))
            }
            OpenError::DamagedJournal { path, .. } => Some(Self::Journal(path.clone())),
            _ => None,
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::Database(_) => "Your connections and permissions can't be read, because Service Connections' database is damaged. Run `ck doctor`.".into(),
            Self::Journal(_) => format!("{} Run `ck doctor`.", doctor::DAMAGED_JOURNAL),
        }
    }

    /// The same for the apps, which say it in the person's language.
    fn causes(&self) -> Option<Causes> {
        let cause = match self {
            Self::Database(cause) => cause.clone(),
            Self::Journal(path) => {
                let files = path.file_name().and_then(|name| name.to_str());
                doctor::damaged_journal_reason(files).cause()?
            }
        };
        Causes::new(vec![cause]).ok()
    }
}

pub(super) fn store_error(phase: impl Into<String>, error: impl Into<OpenError>) -> ModuleError {
    ModuleError::StartupStore {
        phase: phase.into(),
        error: Box::new(error.into()),
    }
}

pub(super) struct Initialized {
    pub state: Arc<ModuleState>,
    timings: Option<Timings>,
}

struct Timings {
    started: Instant,
    store: std::time::Duration,
    composition: std::time::Duration,
    discovery: std::time::Duration,
    registration: std::time::Duration,
}

impl Initialized {
    #[cfg(test)]
    pub fn existing(state: Arc<ModuleState>) -> Self {
        Self {
            state,
            timings: None,
        }
    }

    pub fn log_timings(&self, dispatch_entered: Instant) {
        if let Some(t) = &self.timings {
            tracing::info!(
                target: "wire",
                store_open_catalog_ingest_ms = t.store.as_millis(),
                composition_ms = t.composition.as_millis(),
                principal_discovery_ms = t.discovery.as_millis(),
                transport_registration_ms = t.registration.as_millis(),
                hello_to_dispatch_loop_ms = dispatch_entered.duration_since(t.started).as_millis(),
                hello_to_ready_ms = t.started.elapsed().as_millis(),
                "startup phases"
            );
        }
    }
}

pub(super) struct Startup {
    result: oneshot::Receiver<Result<Initialized, ModuleError>>,
    cancelled: Arc<AtomicBool>,
    writer: Arc<std::sync::Mutex<Option<mpsc::Sender<Frame>>>>,
}

impl Future for Startup {
    type Output = Result<Initialized, ModuleError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.result).poll(cx).map(|result| {
            result.unwrap_or_else(|_| {
                Err(ModuleError::Message(
                    "startup worker stopped without a result".into(),
                ))
            })
        })
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        self.result.close();
        if let Ok(result) = self.result.try_recv() {
            // Dropping a composed runtime can drop blocking HTTP clients. Keep
            // that cleanup off the reader, including a stop racing completion.
            tokio::task::spawn_blocking(move || drop(result));
        }
    }
}

pub(super) fn spawn(
    hello_ack: ModuleHelloAckBody,
    connection_file: PathBuf,
    health: Arc<health::HealthState>,
    writer: mpsc::Sender<Frame>,
    control_replies: Arc<PendingControlReplies>,
    compose: impl FnOnce(Arc<PlexusStore>, &Path) -> Result<ModuleRuntime, ModuleError> + Send + 'static,
    boot: (Instant, PathBuf),
) -> Result<Startup, ModuleError> {
    let (started, catalog_dir) = boot;
    let (sender, result) = oneshot::channel();
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = Arc::clone(&cancelled);
    let writer = Arc::new(std::sync::Mutex::new(Some(writer)));
    let worker_writer = Arc::clone(&writer);
    let runtime = tokio::runtime::Handle::current();
    // A Tokio blocking-pool task cannot be cancelled once it starts, and runtime
    // shutdown waits for it. A dedicated thread lets a stop close the daemon
    // connection without waiting for a slow store open or peer connection.
    // Cancellation is checked between phases; only the reader starts pollers.
    std::thread::Builder::new()
        .name("plexus-startup".into())
        .spawn(move || {
            // Startup must not run on a thread other same-user programs can
            // tamper with; a refusal fails startup like any other phase.
            if let Err(error) = plexus_core::thread_protection::protect_current_thread() {
                let _ = sender.send(Err(ModuleError::Message(error.to_string())));
                return;
            }
            let _entered = runtime.enter();
            let initialize = || {
                let check_cancelled = || {
                    if worker_cancelled.load(Ordering::Acquire) {
                        Err(ModuleError::Message("startup cancelled".into()))
                    } else {
                        Ok(())
                    }
                };
                check_cancelled()?;
                let store_started = Instant::now();
                let (store, data_directory) = initialize_store(&hello_ack)?;
                check_cancelled()?;
                if let Some(data_directory) = data_directory.as_deref() {
                    engram_catalog::write_best_effort(data_directory);
                }
                ingest_catalog_from(&store, &catalog_dir)?;
                store.ensure_default_grants()
                    .map_err(|error| store_error("built-in grants", error))?;
                let store_elapsed = store_started.elapsed();
                check_cancelled()?;

                let composition_started = Instant::now();
                let mut runtime = compose(Arc::new(store), &connection_file)?;
                runtime.machine_id = hello_ack.machine_id.clone();
                runtime.engine = runtime
                    .engine
                    .clone()
                    .with_machine_id(runtime.machine_id.clone());
                crate::bot_permissions::configure_tokens(&mut runtime, &health);
                let composition_elapsed = composition_started.elapsed();
                check_cancelled()?;
                let state = ModuleState { health, runtime };

                if !crate::mail::SERVES_ASSIGNED_MAIL {
                    // This release never acknowledges. The owner must see an
                    // installed Gmail provider without mail-source/v1 as too
                    // old, not absent. Limits already on disk still apply.
                    state.runtime.engine
                        .apply_mail_limits(plexus_core::mail_limit::OwnerSnapshot::NoFeature)
                        .map_err(|error| ModuleError::Message(format!("mail restrictions: {error}")))?;
                }

                // Before any call can be served: a restored store may still hold
                // permissions that were removed since.
                crate::fleet_guard::opened(&state)
                    .map_err(|error| store_error("shared permissions", error))?;

                // For the same reason: a server that the person removed since goes
                // again, before it's asked for its tools.
                let removed = state.store().remove_restored_servers().map_err(|error| {
                    store_error("removed servers", error)
                })?;
                for connection_id in &removed {
                    tracing::info!(
                        target: "catalog",
                        %connection_id,
                        "added server of a restored backup removed again"
                    );
                }

                // For the same reason: what a plugin mustn't have goes before its
                // connection is registered below, and not only with the vault's
                // first list, which can be late.
                crate::catalog_consumer::activation::vault::take_off_borrowed_sign_ins(
                    state.store(),
                )
                .map_err(|error| {
                    store_error("plugin sign-ins", error)
                })?;

                let discovery_started = Instant::now();
                let principals = health_probe_principals(&state);
                let discovery_elapsed = discovery_started.elapsed();
                check_cancelled()?;
                // Endpoint configuration is process-local. Register every stored
                // principal before the scheduler can poll: an empty endpoint
                // would waste the first attempt and consume a full poll cadence.
                let registration_started = Instant::now();
                for principal in principals {
                    check_cancelled()?;
                    let registered = state.runtime.reconciler.register_transports(&principal);
                    if registered > 0 {
                        tracing::info!(
                            target: "transport",
                            endpoint_count = registered,
                            %principal,
                            "registered transport endpoints before scheduling"
                        );
                    }
                }
                let registration_elapsed = registration_started.elapsed();
                check_cancelled()?;
                let writer = worker_writer
                    .lock().unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref().cloned()
                    .ok_or_else(|| ModuleError::Message("startup cancelled".into()))?;
                let mut state = state;
                // Approval rechecks use this connection after readiness. Do not
                // hold a writer clone during slow initialization: a stop must
                // be able to close and drain the daemon connection immediately.
                let calls = crate::daemon_calls::DaemonCalls::new(
                    writer.clone(),
                    PROTOCOL_VERSION,
                    Arc::clone(&control_replies),
                );
                if hello_ack
                    .subc_capabilities
                    .iter()
                    .any(|name| name == subc_protocol::restore::RESTORE_RUN_CAPABILITY)
                {
                    state.runtime.restores = Some(calls.clone());
                }
                // Only a daemon that lists the op in HELLO_ACK can take a
                // changed declaration; an older one keeps HELLO's, which
                // declares every route plexus has a catalog row for.
                if hello_ack.subc_ops.iter().any(|op| {
                    op == subc_protocol::session::MODULE_TO_SUBC_OP_CATALOG_UPDATE_ROLE_DECLARATIONS
                }) {
                    state.runtime.search_declarations = Some(Arc::new(
                        crate::search_declarations::SearchDeclarations::new(calls),
                    ));
                } else {
                    tracing::info!(
                        target: "search",
                        "the daemon does not take catalog.update_role_declarations; routing keeps the routes plexus declared at HELLO"
                    );
                }
                state.runtime.engine = state.runtime.engine.clone().with_scope_reader(Arc::new(
                    DaemonScopeReader::new(writer, PROTOCOL_VERSION, control_replies),
                ));
                if crate::mail::SERVES_ASSIGNED_MAIL {
                    if let (Some(directory), Some(computer_id), Some(vault)) = (
                        data_directory, state.runtime.machine_id.clone(), state.runtime.vault_peer.clone(),
                    ) {
                        let identity = crate::mail::Identity { module_id: DEFAULT_MODULE_ID.into(), computer_id };
                        let owner = plexus_core::github_identity::SubcPrefrontalRoutePeer::connect(
                            &connection_file, crate::mail::registry::OWNER,
                            subc_protocol::BindIdentity::new(DEFAULT_MODULE_ID, "module"),
                        ).map_err(|_| ModuleError::Message("could not connect to the mail assignment owner".into()))?
                         .with_call_timeout(std::time::Duration::from_secs(3));
                        state.runtime.mail = Some(Arc::new(crate::mail::Service::new(
                            identity, directory, Arc::new(owner), vault, state.runtime.engine.clone(),
                        )));
                    }
                }
                // Gauges remain absent until the scheduler's first eligible
                // refresh; optional aggregate reads are not readiness work.
                Ok(Initialized {
                    state: Arc::new(state),
                    timings: Some(Timings {
                        started, store: store_elapsed, composition: composition_elapsed,
                        discovery: discovery_elapsed, registration: registration_elapsed,
                    }),
                })
            };
            // If the reader has stopped, send returns the composed state here,
            // where its blocking clients can be safely dropped.
            let _ = sender.send(initialize());
        })
        .map_err(|error| ModuleError::Message(format!("spawn startup worker: {error}")))?;
    Ok(Startup {
        result,
        cancelled,
        writer,
    })
}

struct AwaitingReadiness(Option<Initialized>);

impl Drop for AwaitingReadiness {
    fn drop(&mut self) {
        if let Some(initialized) = self.0.take() {
            // A stop or failed readiness ACK can discard the composed runtime.
            // Its blocking HTTP clients must be destroyed off the async reader.
            tokio::task::spawn_blocking(move || drop(initialized));
        }
    }
}

pub(super) async fn finish(
    initialized: Initialized,
    writer: &mpsc::Sender<Frame>,
    version: u8,
    provides: Vec<ProviderRole>,
    pending: Arc<PendingControlReplies>,
) -> Result<Initialized, ModuleError> {
    let mut initialized = AwaitingReadiness(Some(initialized));
    set_ready(writer, version, provides, pending).await?;
    Ok(initialized.0.take().expect("initialized state"))
}

/// Waiting doesn't repair a damaged file. While Plexus says that it isn't ready, the daemon
/// answers `module_warming` for it, and callers ask again for ever. So the calls have to come
/// here, where [`handle_warming_frame`] refuses them for good.
pub(super) async fn take_calls_to_refuse(
    writer: &mpsc::Sender<Frame>,
    version: u8,
    provides: Vec<ProviderRole>,
    pending: Arc<PendingControlReplies>,
) -> Result<(), ModuleError> {
    set_ready(writer, version, provides, pending).await
}

/// The refusal of every call while a damaged file keeps Plexus from working. No caller knows it
/// as a reason to ask again.
pub(super) const STORE_DAMAGED: &str = "store_damaged";

struct ReadinessReply {
    pending: Arc<PendingControlReplies>,
    correlation: u64,
}

impl Drop for ReadinessReply {
    fn drop(&mut self) {
        // Removing the sender also wakes the blocking receiver on cancellation.
        self.pending.forget(self.correlation);
    }
}

async fn set_ready(
    writer: &mpsc::Sender<Frame>,
    version: u8,
    provides: Vec<ProviderRole>,
    pending: Arc<PendingControlReplies>,
) -> Result<(), ModuleError> {
    const ATTEMPTS: usize = 3;
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
    const BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

    // ModuleHandle::set_ready is tied to the client's serving loop. Plexus owns
    // its reader, so send the same catalog.update on its registered connection.
    // This is the only catalog.update sender: roles are the HELLO snapshot,
    // capabilities are preserved. Only a well-formed Error reply is retried,
    // with at most three attempts; unexpected replies fail without retry.
    let body = serde_json::to_vec(&ModuleControlRequestFromModule::CatalogUpdate {
        provides,
        capabilities: None,
        ready: Some(true),
    })
    .map_err(ModuleError::Json)?;
    for attempt in 1..=ATTEMPTS {
        let (correlation, replies) = pending
            .register()
            .map_err(|error| ModuleError::Message(error.0))?;
        let _reply = ReadinessReply {
            pending: Arc::clone(&pending),
            correlation,
        };
        let frame = Frame::build_with_version(
            version,
            FrameType::Request,
            wire::control_flags(),
            0,
            0,
            correlation,
            body.clone(),
        )
        .map_err(|error| ModuleError::Message(error.to_string()))?;
        let result = tokio::time::timeout(DEADLINE, async {
            send(writer, frame).await?;
            tokio::task::spawn_blocking(move || replies.recv())
                .await
                .map_err(|error| ModuleError::Message(format!("readiness reply worker: {error}")))?
                .map_err(|error| {
                    ModuleError::Message(format!("readiness connection closed: {error}"))
                })
        })
        .await;
        let reply = match result {
            Ok(Ok(reply)) => reply,
            result => {
                // A timeout or cancellation leaves the catalog outcome unknown.
                // Do not overlap it with another update; reconnect instead.
                tracing::warn!(target: "wire", error = ?result, "readiness update unanswered");
                return Err(ModuleError::Message(format!(
                    "readiness update unanswered: {result:?}"
                )));
            }
        };
        if reply.header.ty == FrameType::Response
            && matches!(
                serde_json::from_slice(&reply.body),
                Ok(ModuleControlResponseToModule::CatalogUpdate {})
            )
        {
            return Ok(());
        }
        let message = if reply.header.ty == FrameType::Error {
            serde_json::from_slice::<ErrorBody>(&reply.body)
                .map(|error| format!("{}: {}", error.code, error.message))
                .ok()
        } else {
            None
        };
        tracing::warn!(
            target: "wire",
            attempt_count = attempt,
            max_attempt_count = ATTEMPTS,
            error = %message.as_deref().unwrap_or("invalid catalog.update reply"),
            "readiness update refused"
        );
        if message.is_none() || attempt == ATTEMPTS {
            return Err(ModuleError::Message("readiness update failed".into()));
        }
        tokio::time::sleep(BACKOFF).await;
    }
    unreachable!("bounded readiness attempts return a result")
}

pub(super) fn is_stop_notice(frame: &Frame) -> bool {
    frame.header.channel == 0
        && frame.header.ty == FrameType::Push
        && matches!(
            serde_json::from_slice::<subc_protocol::session::ModuleControlCommand>(&frame.body),
            Ok(subc_protocol::session::ModuleControlCommand::Draining { .. })
        )
}

pub(super) async fn handle_warming_frame(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    health: &health::HealthState,
    blocked: Option<&Blocked>,
) -> Result<bool, ModuleError> {
    if is_stop_notice(&frame)
        || (frame.header.channel == 0 && frame.header.ty == FrameType::Goodbye)
    {
        return Ok(false);
    }
    let (ty, body) = match frame.header.ty {
        FrameType::Ping if frame.header.channel == 0 => (FrameType::Pong, Vec::new()),
        FrameType::Request => {
            if frame.body.len() > MAX_REQUEST_BYTES {
                let response = wire::build_error_frame(
                    frame.header.ver,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    "invalid_request",
                    "request body exceeds the 1 MiB limit",
                )?;
                send(writer, response).await?;
                return Ok(true);
            }
            if frame.header.channel == 0 {
                match serde_json::from_slice::<ModuleControlRequest>(&frame.body) {
                    Ok(ModuleControlRequest::HealthCheck {}) => {
                        let metrics = health.report_with_transports(None).report.metrics;
                        let body = match blocked {
                            Some(blocked) => blocked_report(metrics, blocked),
                            None => warming_report(metrics),
                        };
                        let response = Frame::build_with_version(
                            frame.header.ver,
                            FrameType::Response,
                            wire::control_flags(),
                            0,
                            0,
                            frame.header.corr,
                            serde_json::to_vec(&body).map_err(ModuleError::Json)?,
                        )
                        .map_err(|error| ModuleError::Message(error.to_string()))?;
                        send(writer, response).await?;
                        return Ok(true);
                    }
                    Ok(ModuleControlRequest::RouteBind { .. }) => {}
                    Err(error) => {
                        let response = wire::build_error_frame(
                            frame.header.ver,
                            0,
                            0,
                            frame.header.corr,
                            "invalid_request",
                            &format!("cannot decode control request: {error}"),
                        )?;
                        send(writer, response).await?;
                        return Ok(true);
                    }
                }
            }
            // No bind is accepted and no tool side effect has run.
            let body = ErrorBody {
                code: match blocked {
                    Some(_) => STORE_DAMAGED.into(),
                    None => subc_protocol::error_codes::MODULE_WARMING.into(),
                },
                message: match blocked {
                    Some(blocked) => blocked.summary(),
                    None => "Plexus is initializing; retry shortly".into(),
                },
                detail: Some(match blocked {
                    Some(blocked) => {
                        let mut detail = json!({"expected_back": false, "retryable": false});
                        if let Some(causes) = blocked.causes() {
                            detail["causes"] = json!(causes);
                        }
                        detail
                    }
                    None => json!({"reason": "module_initializing"}),
                }),
            };
            (
                FrameType::Error,
                serde_json::to_vec(&body).map_err(ModuleError::Json)?,
            )
        }
        _ => return Ok(true),
    };
    let response = Frame::build_with_version(
        frame.header.ver,
        ty,
        wire::control_flags(),
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    send(writer, response).await?;
    Ok(true)
}

pub(super) fn warming_report(
    metrics: Option<serde_json::Value>,
) -> subc_protocol::session::HealthAnswer {
    use subc_protocol::session::{HealthReport, HealthStatus};

    let mut metrics = metrics.unwrap_or_else(|| json!({}));
    metrics["ready"] = json!(false);
    let finding = crate::health::Finding::degrades(
        subc_protocol::error_codes::MODULE_WARMING,
        plexus_core::causes::Why::Starting,
    );
    let report = HealthReport {
        status: HealthStatus::Degraded,
        detail: Some(finding.text.clone()),
        summary: None,
        metrics: Some(metrics),
    };
    crate::health::answer(report, &[finding])
}

fn blocked_report(
    metrics: Option<Value>,
    blocked: &Blocked,
) -> subc_protocol::session::HealthAnswer {
    use subc_protocol::session::{HealthAnswer, HealthReport, HealthStatus};

    let mut metrics = metrics.unwrap_or_else(|| json!({}));
    metrics["ready"] = json!(true);
    let report = HealthReport {
        status: HealthStatus::Failing,
        detail: None,
        summary: Some(blocked.summary()),
        metrics: Some(metrics),
    };
    HealthAnswer::new(report).with_causes(blocked.causes())
}
