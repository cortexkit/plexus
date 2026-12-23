//! Background task lifetimes, subscription scheduling and cached connection health.

use super::*;
use plexus_core::governance::GITHUB_WATCH_NOT_HELD;

/// How often the trigger scheduler wakes to look for due subscriptions.
///
/// Cadences are whole seconds and due-selection is a cheap store query, so a
/// one-second tick keeps a poll's start within a second of its cadence without
/// meaningful overhead. The tick is NOT the expensive part — the vendor round
/// trip is — and that only runs when something is actually due. A tick that
/// fires while a pass is still running is deliberately dropped rather than
/// queued (see `spawn_trigger_scheduler`), so a slow vendor cannot build up a
/// backlog of replayed polls.
const SCHEDULER_TICK: std::time::Duration = std::time::Duration::from_secs(1);
/// How often the scheduler task sweeps idle vendor connections out of the
/// transport pools.
///
/// Rides the scheduler tick because that tick already runs inside a blocking
/// section, which an eviction requires: dropping a pooled entry drops a
/// `reqwest::blocking` client and its internal runtime with it. Gated on an
/// interval rather than running every tick because the pools use a 300s idle
/// timeout, so sweeping at 1Hz would take the pool lock 300 times per eviction
/// it could possibly make.
const POOL_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// How often the scheduler refreshes connection health from vendor catalogs.
///
/// A health probe may make one blocking vendor call per connection, so it must
/// not run on the one-second scheduler tick. Sixty seconds bounds recovery
/// latency while keeping that work away from the daemon's health checks, which
/// plexus must answer within five seconds;
/// no caller depends on sub-minute connection recovery.
const HEALTH_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

pub(super) struct BackgroundTasks {
    shutdown: Vec<mpsc::Sender<()>>,
    tasks: Vec<(
        &'static str,
        tokio::task::JoinHandle<()>,
        std::time::Duration,
    )>,
    /// The vendor leg the trigger scheduler is waiting on, if any, consulted
    /// when that task overruns its shutdown grace.
    scheduler_legs: plexus_core::poller::VendorLegWatch,
}

/// The trigger scheduler's task name in shutdown logs.
const SCHEDULER_TASK: &str = "trigger scheduler";

impl BackgroundTasks {
    pub(super) async fn stop(self) {
        drop(self.shutdown);
        for (name, task, grace) in self.tasks {
            let legs = (name == SCHEDULER_TASK).then_some(&self.scheduler_legs);
            stop_task_watching(name, task, grace, legs).await;
        }
    }
}

pub(super) fn spawn_background_tasks(
    state: Arc<ModuleState>,
    connection_file: &Path,
    audit_retention: settings::AuditRetention,
) -> BackgroundTasks {
    // Drive trigger polling on a dedicated task rather than from the dispatch
    // loop below (see `spawn_trigger_scheduler`). The shutdown sender is held
    // here: when the loop exits on ANY path the sender is dropped, the task
    // observes the closed channel and stops. Shutdown waits a bounded time for
    // that (`stop_task`), then aborts the task, so one wedged pass cannot hold
    // the module open after its route has closed. A poll in flight at shutdown
    // is left to finish or abandoned; `commit_keyed_poll_success` is a single fenced
    // transaction, so an abandoned poll leaves the cursor unadvanced and the
    // events unwritten, which is the correct outcome.
    let (watch_lease_shutdown, watch_lease_stop) = mpsc::channel::<()>(1);
    let watch_state = Arc::clone(&state);
    let watch_connection_file = connection_file.to_owned();
    let watch_lease_task = tokio::spawn(async move {
        let Some(ready) = &watch_state.runtime.fleet_watch_ready else {
            return;
        };
        crate::role_lease::client::run_github_watch(
            watch_state.runtime.watch_github.clone(),
            watch_state.runtime.store.clone(),
            &watch_connection_file,
            watch_lease_stop,
            watch_state.runtime.credential_source().clone(),
            ready.subscribe(),
        )
        .await;
    });
    let (claim_shutdown, mut claim_stop) = mpsc::channel::<()>(1);
    let claim_state = Arc::clone(&state);
    let policy_wakes = Arc::clone(&state.health.agent_policy_wakes);
    let policy_maintenance = Arc::clone(&policy_wakes);
    let claim_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_policy_backstop = tokio::time::Instant::now();
        let mut last_refresh_error: Option<String> = None;
        loop {
            tokio::select! {
                _ = claim_stop.recv() => break,
                _ = tick.tick() => {
                    // The refresh logs ownership transitions itself; a failed
                    // read keeps the last state by design. The failure is
                    // logged when its code changes (not every 30 seconds), so
                    // a role route that never answers is visible without
                    // flooding the log.
                    let outcome = blocking_section(|| claim_state.runtime.watch_github.refresh());
                    let code = outcome.as_ref().err().map(|error| error.code.clone());
                    if code != last_refresh_error {
                        log_watch_role_refresh(outcome.as_ref().err());
                        last_refresh_error = code;
                    }
                    // Search runs on every computer, so its spending-card
                    // withdrawals are retried with or without the lease.
                    if let Err(error) = blocking_section(|| claim_state.runtime.web_search.retry_spending_withdrawals(claim_state.store())) {
                        log_withdrawal_retry_failed(&error);
                    }
                    // A Fonso's bot runs on the computer where the Fonso
                    // lives, so every computer keeps its bot policy current,
                    // with or without the lease.
                    if last_policy_backstop.elapsed() >= agent_policy::BACKSTOP_INTERVAL {
                        last_policy_backstop = tokio::time::Instant::now();
                        policy_maintenance.read.notify_one();
                    } else {
                        // The 15-minute policy.active read also checks the
                        // catalog, so skip a separate lookup on that pass.
                        policy_maintenance.catalog.notify_one();
                    }
                }
            }
        }
    });
    // Compile the probe sandbox in the background so the first probe poll does
    // not pay for it inside a scheduler pass. It must not delay the dispatch
    // loop below: compiling can take seconds on a slow machine, and the
    // supervisor's first health check gives the module only five seconds to
    // answer. A probe that runs before warm-up finishes waits on the same
    // one-time initialization.
    tokio::task::spawn_blocking(|| {
        if let Err(error) = plexus_probe::ProbeSandbox::warm_up() {
            tracing::warn!(
                target: "scheduler",
                %error,
                "probe sandbox warm-up failed; initialization will retry on use"
            );
        }
    });
    let (scheduler_shutdown, scheduler_stop) = mpsc::channel::<()>(1);
    let (scheduler_task, scheduler_legs) = spawn_watched_trigger_scheduler(
        SCHEDULER_TICK,
        Arc::clone(&state),
        scheduler_stop,
        audit_retention,
    );

    let (outbox_shutdown, outbox_stop) = mpsc::channel::<()>(1);
    let outbox_task = crate::bus::spawn_outbox_drain(
        Arc::clone(&state),
        outbox_stop,
        crate::bus::session_factory(Some(connection_file.to_path_buf())),
    );

    let (hub_shutdown, hub_stop) = mpsc::channel::<()>(1);
    let hub_task =
        crate::hub_events::spawn(Arc::clone(&state), connection_file.to_path_buf(), hub_stop);

    let (relay_shutdown, relay_stop) = mpsc::channel::<()>(1);
    let relay_task = relay::spawn(Arc::clone(&state), relay_stop);

    let (search_shutdown, search_stop) = mpsc::channel::<()>(1);
    let search_task = web_search_auto::spawn(Arc::clone(&state), search_stop);

    let (built_in_shutdown, built_in_stop) = mpsc::channel::<()>(1);
    let built_in_task = built_in_connections::spawn(Arc::clone(&state), built_in_stop);

    let (plugin_shutdown, plugin_stop) = mpsc::channel::<()>(1);
    let plugin_task = catalog_consumer::activation::spawn(Arc::clone(&state), plugin_stop);

    let (plugin_uses_shutdown, plugin_uses_stop) = mpsc::channel::<()>(1);
    let plugin_uses_task = catalog_consumer::uses::spawn(Arc::clone(&state), plugin_uses_stop);

    let (plugin_offers_shutdown, plugin_offers_stop) = mpsc::channel::<()>(1);
    let plugin_offers_task =
        crate::tool_provider::offer_watch::spawn(Arc::clone(&state), plugin_offers_stop);

    let (manifest_shutdown, manifest_stop) = mpsc::channel::<()>(1);
    let manifest_task = manifest_binding::spawn(Arc::clone(&state), manifest_stop);

    let (access_shutdown, access_stop) = mpsc::channel::<()>(1);
    let access_task = more_access::spawn(Arc::clone(&state), access_stop);

    let (policy_shutdown, policy_stop) = mpsc::channel::<()>(1);
    let policy_task = agent_policy::spawn(Arc::clone(&state), policy_stop, policy_wakes);

    let (bot_package_shutdown, bot_package_stop) = mpsc::channel::<()>(1);
    let bot_package_task = crate::github_bot_package::spawn(Arc::clone(&state), bot_package_stop);

    BackgroundTasks {
        shutdown: vec![
            watch_lease_shutdown,
            claim_shutdown,
            scheduler_shutdown,
            outbox_shutdown,
            hub_shutdown,
            relay_shutdown,
            search_shutdown,
            built_in_shutdown,
            plugin_shutdown,
            plugin_uses_shutdown,
            plugin_offers_shutdown,
            manifest_shutdown,
            access_shutdown,
            policy_shutdown,
            bot_package_shutdown,
        ],
        tasks: vec![
            ("watch.github lease", watch_lease_task, TASK_SHUTDOWN_GRACE),
            ("role refresh", claim_task, TASK_SHUTDOWN_GRACE),
            (SCHEDULER_TASK, scheduler_task, TASK_SHUTDOWN_GRACE),
            ("outbox drain", outbox_task, BUS_SHUTDOWN_GRACE),
            ("GitHub hub events", hub_task, BUS_SHUTDOWN_GRACE),
            ("relay", relay_task, BUS_SHUTDOWN_GRACE),
            ("search key watch", search_task, TASK_SHUTDOWN_GRACE),
            ("built-in connections", built_in_task, TASK_SHUTDOWN_GRACE),
            ("plugin activation", plugin_task, TASK_SHUTDOWN_GRACE),
            ("plugin use reports", plugin_uses_task, TASK_SHUTDOWN_GRACE),
            (
                "plugin offer notices",
                plugin_offers_task,
                BUS_SHUTDOWN_GRACE,
            ),
            ("manifest binding", manifest_task, TASK_SHUTDOWN_GRACE),
            ("access requests", access_task, BUS_SHUTDOWN_GRACE),
            ("agent policy watch", policy_task, TASK_SHUTDOWN_GRACE),
            ("GitHub bot package", bot_package_task, TASK_SHUTDOWN_GRACE),
        ],
        scheduler_legs,
    }
}

/// How long shutdown waits for the role refresh, scheduler and
/// scheduler tasks after signalling them. Their slowest step is one vendor or
/// route call, each with its own timeout of a few seconds.
const TASK_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
/// How long shutdown waits for the outbox drain and the relay.
const BUS_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// Wait up to `grace` for a signalled background task to stop, then abort it.
///
/// Every outcome other than a clean stop is logged by name. Abort takes effect
/// at the task's next await, so a task inside a blocking call finishes that
/// call first, but shutdown itself no longer waits on it.
#[cfg(test)]
pub(super) async fn stop_task(
    name: &str,
    task: tokio::task::JoinHandle<()>,
    grace: std::time::Duration,
) {
    stop_task_watching(name, task, grace, None).await;
}

/// [`stop_task`] for a task that may be blocked on a vendor leg.
///
/// Vendor calls block their thread and cannot be recalled once sent, so a task
/// waiting on one when the grace ends is doing what it was designed to do,
/// not failing to stop. That case is logged at info with what the call is for
/// (a poll's subscription, or work such as a health probe), its connection,
/// action and age; a task overrunning anywhere else is still a warning.
pub(super) async fn stop_task_watching(
    name: &str,
    mut task: tokio::task::JoinHandle<()>,
    grace: std::time::Duration,
    legs: Option<&plexus_core::poller::VendorLegWatch>,
) {
    match tokio::time::timeout(grace, &mut task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(
                target: "wire",
                task = name,
                %error,
                "background task ended abnormally before shutdown"
            );
        }
        Err(_) => {
            match legs.and_then(|legs| legs.current()) {
                Some(leg) => tracing::info!(
                    target: "wire",
                    task = name,
                    purpose = %leg.purpose,
                    connection_id = %leg.connection_id,
                    action = %leg.action,
                    running_ms = leg.started.elapsed().as_millis(),
                    grace_ms = grace.as_millis(),
                    "background task is waiting on a vendor leg at the end of its shutdown grace; aborting the task without waiting for the vendor"
                ),
                None => {
                    tracing::warn!(
                        target: "wire",
                        task = name,
                        grace_ms = grace.as_millis(),
                        "background task did not stop within its shutdown grace; aborting it"
                    )
                }
            }
            task.abort();
        }
    }
}

pub(super) fn watch_gate_transition(gate: &Value) -> (Value, Value, Value) {
    (
        gate["state"].clone(),
        gate["epoch"].clone(),
        gate["holder_name"].clone(),
    )
}

// The next four functions hold log lines for `tokio::select!` branches. The
// generator that lists every log sentence for problem reports cannot see a call
// written inside another macro.

fn log_watch_role_refresh(failure: Option<&ErrorBody>) {
    match failure {
        Some(error) => tracing::warn!(
            target: "wire",
            refusal_code = %error.code,
            error = %error.message,
            "GitHub watch role refresh failed"
        ),
        None => tracing::info!(target: "wire", "GitHub watch role refresh recovered"),
    }
}

fn log_withdrawal_retry_failed(error: &impl std::fmt::Display) {
    tracing::warn!(target: "wire", %error, "could not retry search card withdrawals");
}

fn log_watch_gate(gate: &Value) {
    tracing::info!(
        target: "scheduler",
        state = gate["state"].as_str(),
        %gate,
        "watch.github scheduler gate"
    );
}

fn log_schedule_read_failed(error: &impl std::fmt::Display) {
    tracing::warn!(
        target: "scheduler",
        %error,
        "scheduler active-subscription schedule failed"
    );
}

#[cfg(test)]
pub(super) fn spawn_trigger_scheduler(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
    audit_retention: impl Into<settings::AuditRetention>,
) -> tokio::task::JoinHandle<()> {
    spawn_trigger_scheduler_every(SCHEDULER_TICK, state, stop, audit_retention)
}

/// `spawn_trigger_scheduler` with its tick interval named. The module always
/// runs `SCHEDULER_TICK`; tests pass a short tick so that waiting for the
/// scheduler's next pass takes milliseconds instead of a second.
#[cfg(test)]
pub(super) fn spawn_trigger_scheduler_every(
    tick_interval: std::time::Duration,
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
    audit_retention: impl Into<settings::AuditRetention>,
) -> tokio::task::JoinHandle<()> {
    spawn_watched_trigger_scheduler(tick_interval, state, stop, audit_retention).0
}

/// `spawn_trigger_scheduler_every`, also returning the scheduler's view of
/// the vendor leg it is waiting on, for shutdown to report.
pub(super) fn spawn_watched_trigger_scheduler(
    tick_interval: std::time::Duration,
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    audit_retention: impl Into<settings::AuditRetention>,
) -> (
    tokio::task::JoinHandle<()>,
    plexus_core::poller::VendorLegWatch,
) {
    let audit_retention = audit_retention.into();
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scheduler =
        plexus_core::Scheduler::new(state.runtime.engine.clone(), audit_retention.window_ms())
            .with_stop_flag(Arc::clone(&stopping))
            .with_vault_start(plexus_core::storage::now_ms())
            .with_github_watch_check({
                let watcher = state.runtime.watch_github.clone();
                let ready = state.runtime.fleet_watch_ready.clone();
                move || watcher.held() && ready.as_ref().is_none_or(|ready| *ready.borrow())
            })
            .with_relay_health(state.health.relay.clone())
            .with_ownership_resume(Arc::clone(&state.runtime.ownership_resume))
            .with_wakes(Arc::clone(&state.runtime.scheduler_wakes))
            .with_agent_registry(Arc::clone(&state.runtime.agent_registry))
            .with_agent_sweep_resume(Arc::clone(&state.runtime.agent_sweep_resume));
    let scheduler = if state.runtime.fleet_watch_ready.is_some() {
        scheduler.with_fleet_watches()
    } else {
        scheduler
    };
    let mut scheduler = match &state.runtime.repository_registry {
        Some(registry) => scheduler.with_repository_registry(Arc::clone(registry)),
        None => scheduler,
    };
    let legs = scheduler.vendor_leg_watch();
    let probe_legs = legs.clone();
    let task = tokio::spawn(async move {
        // A separate task can receive shutdown while the pass is inside
        // block_in_place. The JoinSet aborts the listener if the scheduler
        // unwinds or is aborted, rather than leaving a detached task behind.
        let mut stop_listener = tokio::task::JoinSet::new();
        let stop_flag = Arc::clone(&stopping);
        stop_listener.spawn(async move {
            stop.recv().await;
            stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        // Held for the life of the task: dropping it — on a clean break, or on
        // an unwind if a pass panics — marks the scheduler dead in the health
        // report, so a module that has silently stopped polling stops claiming
        // to be ok.
        let _liveness = health::SchedulerLiveness::new(Arc::clone(&state.health));
        let mut tick = tokio::time::interval(tick_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Start due, so the first tick performs each periodic task rather than
        // waiting a full interval. That is the ordinary reading of "every 60
        // seconds" and makes the wiring observable in a test measured in ticks
        // instead of minutes — a call site nothing can reach in a test is one
        // nothing proves is reached at all.
        let mut last_gate_state = None;
        // `None` means "never run", so both are due on the first tick. Not
        // `Instant::now() - interval`: that panics when the monotonic clock
        // reads less than the interval, as it can shortly after boot.
        let mut last_sweep: Option<std::time::Instant> = None;
        let mut last_health_probe: Option<std::time::Instant> = None;
        let mut poll_diagnostics = PollPassDiagnostics::default();
        let mut usage = state.runtime.usage_peer.as_ref().map(|peer| {
            plexus_core::usage::UsageDrain::new(Arc::clone(&state.runtime.store), Arc::clone(peer))
        });
        loop {
            tokio::select! {
                biased;
                _ = stop_listener.join_next() => break,
                _ = tick.tick() => {
                    // Checked on every tick, because the tick is this task's
                    // first action once the host comes back: a suspended machine
                    // polls nothing, and without this check the time it spent
                    // asleep counts against the poller and reports a stall
                    // nobody can act on. Cheap enough for a one-second tick --
                    // two clock reads and an atomic load, writing only on the
                    // rare tick that follows a wake.
                     let gate = state.runtime.watch_github.health_status();
                    let transition = watch_gate_transition(&gate);
                    if last_gate_state.as_ref() != Some(&transition) {
                        log_watch_gate(&gate);
                        last_gate_state = Some(transition);
                    }
                    // Every computer runs the pass and probes its own
                    // connections. The scheduler itself skips the
                    // GitHub-watching tasks without the watch.github lease.
                    state.health.note_host_suspension();
                    state.health.stamp_scheduler_pass();
                    // Poll for the same principals the health probes refresh:
                    // the operator principal plus every principal that owns a
                    // subscription or connection. Due-selection is
                    // principal-scoped, so each is scanned through its own query.
                     let principals = blocking_section(|| health_probe_principals(&state));
                     if stopping.load(std::sync::atomic::Ordering::Relaxed) { break; }
                     let now = plexus_core::storage::now_ms();
                    let sweep_due = last_sweep.is_none_or(|last| last.elapsed() >= POOL_SWEEP_INTERVAL);
                    if sweep_due {
                        last_sweep = Some(std::time::Instant::now());
                    }
                    let health_probe_due = last_health_probe
                        .is_none_or(|last| last.elapsed() >= HEALTH_PROBE_INTERVAL);
                    if health_probe_due {
                        last_health_probe = Some(std::time::Instant::now());
                    }
                    // The poll pass, health probe, and pool sweep run inside one
                    // blocking section. The probe makes blocking vendor calls, and
                    // the sweep is not merely tidy work that happens to sit here:
                    // evicting a pooled entry drops a reqwest::blocking client,
                    // which owns an internal tokio runtime, and dropping that on
                    // an async worker panics. This is the same hazard as every
                    // other transport call site in this module.
                    blocking_section(|| {
                        // The pass outcomes were previously DISCARDED here, and
                        // discarding them is what made a scheduler that refuses
                        // every poll indistinguishable from an idle one on the
                        // health surface.
                        // Timed around run_pass only, not around the sweep: the
                        // sweep is fixed housekeeping, and folding it in would
                        // attribute its cost to vendor latency, which is the one
                        // thing this measurement exists to isolate.
                        let started = std::time::Instant::now();
                        scheduler.set_audit_retention_window_ms(audit_retention.window_ms());
                        let report = scheduler.run_pass_report(&principals, now);
                        state.health.stamp_scheduler_selection_failures(report.selection_failures);
                        let (attempted, completed) = report.poll_counts();
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        poll_diagnostics.log(attempted, completed, &report.outcomes);
                        // Re-read after the pass because it may have suspended the
                        // final active subscription. Reporting the pre-pass count
                        // would briefly turn a deliberate circuit-breaker state into
                        // a scheduler-stall alarm.
                        match scheduler.store().active_subscription_schedule() {
                            Ok(Some((active, max_cadence_s))) => {
                                state
                                    .health
                                    .stamp_scheduler_subscription_count(active, max_cadence_s);
                            }
                            Ok(None) => {
                                // An empty active set has no maximum cadence. Clear
                                // both observations explicitly rather than assigning
                                // an invented cadence to scheduler idleness.
                                state.health.stamp_scheduler_no_active_subscriptions();
                            }
                            Err(error) => {
                                log_schedule_read_failed(&error);
                            }
                        }
                        state
                            .health
                            .stamp_scheduler_outcomes(attempted, completed);
                        state
                            .health
                            .stamp_scheduler_pass_duration(attempted, elapsed_ms);
                        if health_probe_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                              // Each probe's discovery is a vendor call; record it so
                              // shutdown names it rather than reporting a stuck task.
                              plexus_core::poller::watch_vendor_calls(&probe_legs, "health probe", || {
                                  run_health_probes_for(&state, &principals, || stopping.load(std::sync::atomic::Ordering::Relaxed));
                              });
                        }
                        if health_probe_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                              refresh_store_health(&state, &principals);
                        }
                        // Rebuilding the declaration reads every owner's connections.
                        // Do it on the housekeeping tick, not every poll tick.
                        if sweep_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                            if let Some(declarations) = &state.runtime.search_declarations {
                                declarations.reconcile(state.store(), &principals, &state.runtime.web_search);
                            }
                        }
                        if sweep_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                            state.runtime.mcp_transport.sweep_idle();
                        }
                        if sweep_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                            state.runtime.rest_transport.sweep_idle();
                        }
                        // Start-up and the probes read whole tool lists, far more
                        // than the module needs in between.
                        if health_probe_due {
                            subc_os::release_free_memory();
                        }
                    });
                }
                _ = async {
                    match &usage {
                        Some(drain) => drain.ready().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(drain) = &mut usage {
                        blocking_section(|| drain.drain(plexus_core::storage::now_ms));
                    }
                }
            }
        }
    });
    (task, legs)
}

#[derive(Default)]
struct PollPassDiagnostics {
    all_failed_causes: std::collections::BTreeSet<String>,
}

impl PollPassDiagnostics {
    fn log(&mut self, attempted: u64, completed: u64, outcomes: &[plexus_core::PassOutcome]) {
        if completed > 0 {
            self.all_failed_causes.clear();
        }
        if completed == attempted {
            return;
        }

        // The counters do not say why polls were incomplete. Keep the reasons
        // in the log, but compare causes independently of which subscriptions
        // are due on each pass. An idle pass does not prove recovery.
        let mut causes = std::collections::BTreeSet::new();
        let mut examples = Vec::new();
        for outcome in outcomes {
            let cause = match &outcome.cycle {
                PollCycle::Completed { .. } | PollCycle::Deferred { .. } => continue,
                PollCycle::VendorFailed { code } => format!("vendor_failed:{code}"),
                PollCycle::Inconclusive { code } => format!("inconclusive:{code}"),
                PollCycle::Suspended { reason } => format!("suspended:{reason}"),
                PollCycle::NotEligible { reason } => format!("not_eligible:{reason}"),
                PollCycle::StoreFailed { reason } => format!("store_failed:{reason}"),
            };
            if examples.len() < 8 {
                examples.push(format!("{}={cause}", outcome.subscription_id));
            }
            if completed == 0 {
                causes.insert(cause);
            }
        }
        let repeated = completed == 0 && causes == self.all_failed_causes;
        if completed == 0 {
            self.all_failed_causes = causes;
        }
        let total = attempted - completed;
        let details = examples.join(" ");
        let suffix = if total > 8 { " ..." } else { "" };
        if repeated {
            tracing::debug!(
                target: "scheduler",
                incomplete_count = total,
                attempted_count = attempted,
                examples = %format_args!("{details}{suffix}"),
                "scheduler pass: polls did not complete"
            );
        } else {
            tracing::warn!(
                target: "scheduler",
                incomplete_count = total,
                attempted_count = attempted,
                examples = %format_args!("{details}{suffix}"),
                "scheduler pass: polls did not complete"
            );
        }
    }
}

/// Build the last observed health report without doing store or vendor IO.
pub(super) fn health_report(state: &ModuleState) -> ModuleControlResponse {
    let mut report = state
        .health
        .report_with_transports(Some(health::TransportPanicRecoveries {
            mcp: state.runtime.mcp_transport.panic_recoveries(),
            rest: state.runtime.rest_transport.panic_recoveries(),
        }));
    if let ModuleControlResponse::HealthCheck {
        status,
        detail,
        summary,
        metrics,
    } = &mut report
    {
        let watcher = &state.runtime.watch_github;
        let crate::role_lease::RoleHealth {
            status: mut watch_github,
            candidate,
            refused,
        } = watcher.health_snapshot();
        watch_github["localOnly"] = json!(state.store().fleet_watch_local_only_count());
        if candidate && !watcher.held() {
            // Only a computer eligible to watch reports missing GitHub coverage.
            // Standby requires confirmation of a live peer lease: a released
            // role can still name its former holder.
            if watch_github["held_elsewhere"] == true {
                let holder = watch_github["holder_name"]
                    .as_str()
                    .unwrap_or("another computer");
                *summary = Some(format!("Standing by: {holder} watches GitHub."));
            } else if refused {
                // An explicit reply confirms that the module is ready to watch.
                // Degrading here would prevent the daemon from marking the
                // caller so that Entorhinal could allow the next lease request.
                *summary = Some("Waiting for Agents and Projects to allow GitHub watching.".into());
            } else {
                if *status == subc_protocol::session::HealthStatus::Ok {
                    *status = subc_protocol::session::HealthStatus::Degraded;
                }
                match detail {
                    Some(detail) => {
                        detail.push_str("; ");
                        detail.push_str(GITHUB_WATCH_NOT_HELD);
                    }
                    None => *detail = Some(GITHUB_WATCH_NOT_HELD.into()),
                }
                *summary = Some(
                    "Not watching GitHub yet: Agents and Projects hasn't given this computer the GitHub watching role."
                        .into(),
                );
            }
        }
        if let Some(metrics) = metrics {
            metrics["ready"] = json!(true);
            metrics["watchGithub"] = watch_github;
            metrics["githubBotPackage"] = state.runtime.github_bot_package.health();
            let cached = state
                .health
                .store_metrics
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(cached) = cached.as_object() {
                for (key, value) in cached {
                    metrics[key] = value.clone();
                }
                if let Some(note) = cached
                    .get("unreadableRepositories")
                    .and_then(unreadable_repositories_note)
                {
                    // The rest of the service works, and only the person can
                    // choose more repositories for the key, so this names them
                    // without calling the service degraded.
                    match detail {
                        Some(detail) => {
                            detail.push_str("; ");
                            detail.push_str(&note);
                        }
                        None => *detail = Some(note),
                    }
                }
            }
            metrics["lastPublishError"] = json!(state.health.last_publish_error());
            metrics["webSearch"] = web_search_health::render(
                state
                    .health
                    .web_search
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref(),
                &state.runtime.web_search,
                state
                    .runtime
                    .search_declarations
                    .as_ref()
                    .map(|declarations| declarations.status())
                    .as_ref(),
            );
        }
    }
    report
}

/// Name the repositories GitHub doesn't show to the stored key, at most five of
/// them.
fn unreadable_repositories_note(repositories: &Value) -> Option<String> {
    const NAMED: usize = 5;
    let repositories = repositories.as_array().filter(|list| !list.is_empty())?;
    let names = repositories
        .iter()
        .filter_map(Value::as_str)
        .take(NAMED)
        .collect::<Vec<_>>()
        .join(", ");
    let more = match repositories.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    Some(format!(
        "the GitHub key can't read {names}{more}, so nothing there is watched"
    ))
}

pub(super) fn refresh_store_health(state: &ModuleState, principals: &[String]) {
    let mut metrics = json!({});
    match state.store().unreadable_repositories() {
        Ok(repositories) => metrics["unreadableRepositories"] = json!(repositories),
        Err(error) => {
            tracing::warn!(target: "health", %error, "unreadable repository read failed")
        }
    }
    {
        let mut cached = state
            .health
            .outbox_health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let overlap_due = cached.overlap.as_ref().is_none_or(|sample| {
            sample.sampled_at.elapsed() >= crate::health::OUTBOX_OVERLAP_INTERVAL
        });
        if overlap_due {
            match state.store().outbox_overlapping_key_rows() {
                Ok(rows) => {
                    cached.overlap = Some(crate::health::OutboxOverlapSample {
                        sampled_at: std::time::Instant::now(),
                        rows,
                    });
                }
                Err(error) => {
                    tracing::warn!(target: "health", %error, "outbox overlap read failed")
                }
            }
        }
        match state.store().event_outbox_health() {
            Ok(outbox) => cached.gauges = Some(outbox),
            Err(error) => tracing::warn!(target: "health", %error, "outbox health read failed"),
        }
        if let Some(sample) = &cached.overlap {
            metrics["overlappingKeyRows"] = json!(sample.rows);
        }
        if let Some(sample) = &cached.gauges {
            metrics["outboxDepth"] = json!(sample.depth);
            metrics["droppedOnUnsubscribe"] = json!(sample.dropped_on_unsubscribe);
            metrics["droppedOnDelete"] = json!(sample.dropped_on_delete);
            metrics["orphanedMarkers"] = json!(sample.orphaned_markers);
        }
    }
    let stored_cadence = effective_ci_cadence_from_store(
        state.store(),
        principals,
        plexus_core::scheduler::RelayPollingHealth::slow_polling(state.health.relay.as_ref()),
    );
    match stored_cadence
        .map(Ok)
        .unwrap_or_else(|| state.store().ci_quota_cadence_s())
    {
        Ok(cadence) => metrics["effectiveCiCadenceS"] = json!(cadence),
        Err(error) => {
            tracing::warn!(target: "health", %error, "CI quota cadence read failed");
            metrics["effectiveCiCadenceS"] = Value::Null;
        }
    }
    let web_search = match web_search_health::snapshot(
        state.store(),
        principals,
        state.runtime.web_search.now_ms(),
    ) {
        Ok(snapshot) => Some(snapshot),
        Err(error) => {
            tracing::warn!(target: "health", %error, "web search health read failed");
            None
        }
    };
    *state
        .health
        .web_search
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = web_search;
    *state
        .health
        .store_metrics
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = metrics;
}

fn effective_ci_cadence_from_store(
    store: &PlexusStore,
    principals: &[String],
    relay_slow: bool,
) -> Option<i64> {
    let mut stored_cadence: Option<i64> = None;
    let mut cadences = plexus_core::scheduler::PollingCadences::new(store, relay_slow);
    for principal in principals {
        match store.list_subscriptions(principal, None, None) {
            Ok(subs) => {
                for sub in subs {
                    if sub.status == "active" && sub.cursor_kind.as_str() == "ci_runs" {
                        // The CI cadence reported is the shortest among active
                        // CI-run watches, since that watch is due soonest.
                        let cadence = cadences.effective_cadence_s(&sub);
                        stored_cadence = Some(stored_cadence.map_or(cadence, |s| s.min(cadence)));
                    }
                }
            }
            Err(error) => tracing::warn!(
                target: "health",
                %principal,
                %error,
                "CI cadence read failed"
            ),
        }
    }
    stored_cadence
}

pub(super) fn run_health_probes_for(
    state: &ModuleState,
    principals: &[String],
    stop_requested: impl Fn() -> bool,
) {
    let mut total = 0_u64;
    let mut degraded = 0_u64;
    for principal in principals {
        let connections = match state.store().list_connections(principal) {
            Ok(connections) => connections,
            Err(error) => {
                tracing::warn!(
                    target: "health",
                    %principal,
                    %error,
                    "health probe connection listing failed"
                );
                continue;
            }
        };
        for summary in connections {
            // `degraded` is probed alongside `active`, and that is the whole
            // point of the probe rather than an edge case.
            //
            // A refresh failure sets `degraded`, and only a successful refresh
            // clears it. Skipping non-active connections would make that
            // recovery unreachable: nothing else re-runs discovery either,
            // because reads return early from the freshness check (only writes
            // reach it) and `connect` consumes a single-use ticket that no
            // longer exists.
            //
            // Without this, a connection can stay degraded indefinitely, across
            // restarts, while its vendor is reachable the whole time. Every
            // other status is deliberately skipped: `revoked` and `pending`
            // describe authority, not health, and probing them would resurrect
            // a connection an operator deliberately stopped, so a revoked one
            // is neither probed nor logged here. No production path writes any
            // further status, so none is probed for recovery.
            if summary.status != "active" && summary.status != "degraded" {
                continue;
            }
            if stop_requested() {
                return;
            }
            total += 1;
            if summary.status == "degraded" {
                degraded += 1;
            }
            let result = state.runtime.reconciler.health_probe_connection(
                principal,
                &summary.connection_id,
                state.runtime.credential_source().as_ref(),
            );
            state.health.log_connection_probe(
                principal,
                &summary.connection_id,
                result.map(|_| ()),
            );
        }
    }
    // Counted BEFORE probing, from the rows as they stood, so the numbers
    // describe what this pass set out to check. Counting after would report
    // recoveries this pass performed and hide the condition that prompted them.
    state.health.stamp_connections(total, degraded);
}

/// The principals worth scanning: the operator principal plus owners of a
/// subscription or connection.
///
/// The operator principal remains unconditional so a fresh store still gets its
/// boot-time transport registration and health-probe pass. The stored owners
/// come from the two bounded tables that represent work the scheduler can act
/// on; audit history can remain after that work disappears.
pub(super) fn health_probe_principals(state: &ModuleState) -> Vec<String> {
    let mut principals = vec!["direct".to_string()];
    match state.store().poll_and_probe_principals() {
        Ok(rows) => {
            for principal in rows {
                if !principals.iter().any(|value| value == &principal) {
                    principals.push(principal);
                }
            }
        }
        // Falling back to direct narrows polling as well as probing. The
        // selection-failure gauge cannot see omitted principals: they never
        // reach selection. Keep the lost coverage visible in the diagnostic.
        Err(error) => tracing::error!(
            target: "health",
            %error,
            "health probe principal enumeration failed for stored subscription and connection owners; falling back to principal direct only"
        ),
    }
    principals
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_log::ParsedLevel::{Debug, Warn};

    #[test]
    fn all_failed_poll_passes_warn_on_new_reasons_or_after_completion() {
        const TEST: &str =
            "background::tests::all_failed_poll_passes_warn_on_new_reasons_or_after_completion";
        if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_some() {
            crate::test_logging::init_child_at("debug");
            let failed = |id: &str, code: &str| plexus_core::PassOutcome {
                principal: "direct".into(),
                subscription_id: id.into(),
                cycle: PollCycle::Inconclusive { code: code.into() },
            };
            let mut diagnostics = PollPassDiagnostics::default();
            diagnostics.log(1, 0, &[failed("one", "transport_transient")]);
            diagnostics.log(0, 0, &[]);
            diagnostics.log(
                2,
                0,
                &[
                    failed("two", "transport_transient"),
                    failed("three", "transport_transient"),
                ],
            );
            diagnostics.log(1, 0, &[failed("one", "http_request_failed")]);
            diagnostics.log(
                2,
                1,
                &[
                    failed("one", "http_request_failed"),
                    plexus_core::PassOutcome {
                        principal: "direct".into(),
                        subscription_id: "two".into(),
                        cycle: PollCycle::Completed {
                            inserted: 0,
                            duplicates: 0,
                        },
                    },
                ],
            );
            diagnostics.log(1, 0, &[failed("one", "http_request_failed")]);
            return;
        }
        let output = crate::bounded::child_test_output(
            TEST,
            &[("PLEXUS_LOG_STDERR_CHILD", "1")],
            "scheduler outage diagnostic child",
        );
        crate::test_support::assert_exactly_one_test_passed(TEST, &output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let levels: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("polls did not complete"))
            .map(|line| cortexkit_log::parse_line(line).unwrap().level)
            .collect();
        assert_eq!(levels, [Warn, Debug, Warn, Warn, Warn], "{stderr}");
        assert!(stderr.contains("polls did not complete incomplete_count=2 attempted_count=2 examples=\"two=inconclusive:transport_transient three=inconclusive:transport_transient\""), "{stderr}");
    }
}
