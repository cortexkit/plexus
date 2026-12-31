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
/// How long shutdown waits for a probe. Nothing it does has to finish.
const PROBE_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// A spawned task, and its view of the vendor leg it is waiting on.
type SpawnedTask = (
    tokio::task::JoinHandle<()>,
    Option<plexus_core::poller::VendorLegWatch>,
);

struct BackgroundTask {
    name: &'static str,
    /// Dropping it tells the task to stop.
    stop: mpsc::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
    /// How long the task may take to stop before it is aborted.
    grace: std::time::Duration,
    /// The vendor leg that the task is waiting on, if any, consulted when it
    /// overruns its grace.
    legs: Option<plexus_core::poller::VendorLegWatch>,
}

#[derive(Default)]
pub(super) struct BackgroundTasks(Vec<BackgroundTask>);

impl BackgroundTasks {
    fn start(
        &mut self,
        name: &'static str,
        grace: std::time::Duration,
        spawn: impl FnOnce(mpsc::Receiver<()>) -> tokio::task::JoinHandle<()>,
    ) {
        self.start_with_legs(name, grace, |stop| (spawn(stop), None));
    }

    /// [`Self::start`] for a task that may tell which vendor call it waits for.
    fn start_with_legs(
        &mut self,
        name: &'static str,
        grace: std::time::Duration,
        spawn: impl FnOnce(mpsc::Receiver<()>) -> SpawnedTask,
    ) {
        let (stop, stopped) = mpsc::channel(1);
        let (handle, legs) = spawn(stopped);
        self.0.push(BackgroundTask {
            name,
            stop,
            handle,
            grace,
            legs,
        });
    }

    /// Tell every task to stop, then wait for all of them at the same time.
    ///
    /// Each grace counts from the signal, so this takes as long as the longest
    /// one at most, however many tasks hang.
    pub(super) async fn stop(self) {
        let (signals, tasks): (Vec<_>, Vec<_>) = self
            .0
            .into_iter()
            .map(|task| (task.stop, (task.name, task.handle, task.grace, task.legs)))
            .unzip();
        drop(signals);
        futures_util::future::join_all(tasks.into_iter().map(
            |(name, handle, grace, legs)| async move {
                stop_task_watching(name, handle, grace, legs.as_ref()).await;
            },
        ))
        .await;
    }
}

pub(super) fn spawn_background_tasks(
    state: Arc<ModuleState>,
    connection_file: &Path,
    audit_retention: settings::AuditRetention,
) -> BackgroundTasks {
    // Each task gets a stop signal of its own, held by `tasks`: when the dispatch
    // loop exits on ANY path, `BackgroundTasks::stop` drops them all, every task
    // observes its closed channel and stops. Shutdown waits a bounded time for
    // that, then aborts the task, so one wedged pass cannot hold the module open
    // after its route has closed. A poll in flight at shutdown is left to finish
    // or abandoned; `commit_keyed_poll_success` is a single fenced transaction,
    // so an abandoned poll leaves the cursor unadvanced and the events
    // unwritten, which is the correct outcome.
    let mut tasks = BackgroundTasks::default();
    if state.runtime.mail.is_some() {
        tasks.start("assigned mail", TASK_SHUTDOWN_GRACE, |stop| {
            crate::mail::spawn(Arc::clone(&state), stop)
        });
    }
    tasks.start("watch.github lease", TASK_SHUTDOWN_GRACE, |stop| {
        let state = Arc::clone(&state);
        let connection_file = connection_file.to_owned();
        tokio::spawn(async move {
            let Some(ready) = &state.runtime.fleet_watch_ready else {
                return;
            };
            crate::role_lease::client::run_github_watch(
                state.runtime.watch_github.clone(),
                state.runtime.store.clone(),
                &connection_file,
                stop,
                state.runtime.credential_source().clone(),
                ready.subscribe(),
            )
            .await;
        })
    });
    tasks.start("role refresh", TASK_SHUTDOWN_GRACE, |stop| {
        spawn_role_refresh(Arc::clone(&state), stop)
    });
    tasks.start_with_legs("trigger scheduler", TASK_SHUTDOWN_GRACE, |stop| {
        let (task, legs) = spawn_watched_trigger_scheduler(
            SCHEDULER_TICK,
            Arc::clone(&state),
            stop,
            audit_retention,
        );
        (task, Some(legs))
    });
    tasks.start("spending reports", TASK_SHUTDOWN_GRACE, |stop| {
        spawn_spending_reports(&state, stop)
    });
    tasks.start_with_legs("health probes", PROBE_SHUTDOWN_GRACE, |stop| {
        let (task, legs) = health_probes::spawn(Arc::clone(&state), stop);
        (task, Some(legs))
    });
    tasks.start("outbox drain", BUS_SHUTDOWN_GRACE, |stop| {
        crate::bus::spawn_outbox_drain(
            Arc::clone(&state),
            stop,
            crate::bus::session_factory(Some(connection_file.to_path_buf())),
        )
    });
    tasks.start("GitHub hub events", BUS_SHUTDOWN_GRACE, |stop| {
        crate::hub_events::spawn(Arc::clone(&state), connection_file.to_path_buf(), stop)
    });
    tasks.start("relay", BUS_SHUTDOWN_GRACE, |stop| {
        relay::spawn(Arc::clone(&state), stop)
    });
    tasks.start("GitHub app repositories", BUS_SHUTDOWN_GRACE, |stop| {
        crate::github_app::spawn(Arc::clone(&state), stop)
    });
    tasks.start("search key watch", TASK_SHUTDOWN_GRACE, |stop| {
        web_search_auto::spawn(Arc::clone(&state), stop)
    });
    tasks.start("search declarations", TASK_SHUTDOWN_GRACE, |stop| {
        crate::search_declarations::spawn(Arc::clone(&state), stop)
    });
    tasks.start("restore to-do", TASK_SHUTDOWN_GRACE, |stop| {
        crate::restore_todo::spawn(Arc::clone(&state), stop)
    });
    tasks.start("built-in connections", TASK_SHUTDOWN_GRACE, |stop| {
        built_in_connections::spawn(Arc::clone(&state), stop)
    });
    tasks.start("plugin activation", TASK_SHUTDOWN_GRACE, |stop| {
        catalog_consumer::activation::spawn(Arc::clone(&state), stop)
    });
    tasks.start("plugin use reports", TASK_SHUTDOWN_GRACE, |stop| {
        catalog_consumer::uses::spawn(Arc::clone(&state), stop)
    });
    tasks.start("plugin offer notices", BUS_SHUTDOWN_GRACE, |stop| {
        crate::tool_provider::offer_watch::spawn(Arc::clone(&state), stop)
    });
    tasks.start("manifest binding", TASK_SHUTDOWN_GRACE, |stop| {
        manifest_binding::spawn(Arc::clone(&state), stop)
    });
    tasks.start("access requests", BUS_SHUTDOWN_GRACE, |stop| {
        more_access::spawn(Arc::clone(&state), stop)
    });
    tasks.start("permission history reports", TASK_SHUTDOWN_GRACE, |stop| {
        history_reports::spawn(Arc::clone(&state), stop)
    });
    tasks.start("permissions to keep", TASK_SHUTDOWN_GRACE, |stop| {
        keep_permissions::spawn(Arc::clone(&state), stop)
    });
    tasks.start("open questions", TASK_SHUTDOWN_GRACE, |stop| {
        late_calls::spawn(Arc::clone(&state), stop)
    });
    tasks.start("bot permissions watch", TASK_SHUTDOWN_GRACE, |stop| {
        let wakes = Arc::clone(&state.health.bot_permissions_wakes);
        bot_permissions::spawn(Arc::clone(&state), stop, wakes)
    });
    tasks.start("GitHub bot package", TASK_SHUTDOWN_GRACE, |stop| {
        crate::github_bot_package::spawn(Arc::clone(&state), stop)
    });
    tasks.start("shared permissions", TASK_SHUTDOWN_GRACE, |stop| {
        crate::fleet_guard::carrier::spawn(Arc::clone(&state), connection_file.to_path_buf(), stop)
    });
    tasks
}

fn spawn_role_refresh(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    let bots_maintenance = Arc::clone(&state.health.bot_permissions_wakes);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_bots_backstop = tokio::time::Instant::now();
        let mut last_refresh_error: Option<String> = None;
        loop {
            tokio::select! {
                _ = stop.recv() => break,
                _ = tick.tick() => {
                    // The refresh logs ownership transitions itself; a failed
                    // read keeps the last state by design. The failure is
                    // logged when its code changes (not every 30 seconds), so
                    // a role route that never answers is visible without
                    // flooding the log.
                    let outcome = blocking_section(|| state.runtime.watch_github.refresh());
                    let code = outcome.as_ref().err().map(|error| error.code.clone());
                    if code != last_refresh_error {
                        log_watch_role_refresh(outcome.as_ref().err());
                        last_refresh_error = code;
                    }
                    // Search runs on every computer, so its spending-card
                    // withdrawals are retried with or without the lease.
                    if let Err(error) = blocking_section(|| state.runtime.web_search.retry_spending_withdrawals(state.store())) {
                        log_withdrawal_retry_failed(&error);
                    }
                    // A Fonso's bot runs on the computer where the Fonso
                    // lives, so every computer keeps its bots current,
                    // with or without the lease.
                    if last_bots_backstop.elapsed() >= bot_permissions::BACKSTOP_INTERVAL {
                        last_bots_backstop = tokio::time::Instant::now();
                        bots_maintenance.read.notify_one();
                    } else {
                        // The 15-minute read of the vault also checks the
                        // catalog, so skip a separate lookup on that pass.
                        bots_maintenance.catalog.notify_one();
                    }
                }
            }
        }
    })
}

/// Send the durable usage reports to the Spending Tracker.
///
/// A task of its own, because a poll pass can take longer than the scheduler's
/// tick for as long as services are slow. The next pass is then due as soon as
/// one ends, and the oldest waiting reports are dropped when the outbox is full.
fn spawn_spending_reports(
    state: &ModuleState,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    let drain = state
        .runtime
        .usage_drain
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    tokio::spawn(async move {
        let Some(mut drain) = drain else {
            return;
        };
        loop {
            tokio::select! {
                biased;
                _ = stop.recv() => break,
                () = drain.ready() => {
                    blocking_section(|| drain.drain(plexus_core::storage::now_ms));
                }
            }
        }
    })
}

/// How long a task may take after the stop signal when its slowest step is one
/// vendor or route call, each with its own timeout of a few seconds. No task may
/// take longer, so this also bounds [`BackgroundTasks::stop`].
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
        let mut last_store_health: Option<std::time::Instant> = None;
        let mut poll_diagnostics = PollPassDiagnostics::default();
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
                    // Every computer runs the pass. The scheduler itself skips
                    // the GitHub-watching tasks without the watch.github lease.
                    state.health.note_host_suspension();
                    state.health.stamp_scheduler_pass();
                    // Poll for the same principals whose connections are probed:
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
                    let store_health_due = last_store_health
                        .is_none_or(|last| last.elapsed() >= health_probes::HEALTH_PROBE_INTERVAL);
                    if store_health_due {
                        last_store_health = Some(std::time::Instant::now());
                    }
                    // The poll pass and pool sweep run inside one blocking
                    // section. A poll makes blocking vendor calls, and the sweep
                    // is not merely tidy work that happens to sit here:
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
                        state.runtime.probe_waits.polls_done();
                        if store_health_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                              health_probes::count_connections(&state, &principals);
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
                        if sweep_due && !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                            state.runtime.web_search.drop_expired_results();
                        }
                    });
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
pub(super) fn health_report(state: &ModuleState) -> subc_protocol::session::HealthAnswer {
    use health::Priority;

    let health::Snapshot {
        mut report,
        mut findings,
        bot_findings,
    } = state
        .health
        .report_with_transports(Some(health::TransportPanicRecoveries {
            mcp: state.runtime.mcp_transport.panic_recoveries(),
            rest: state.runtime.rest_transport.panic_recoveries(),
        }));
    {
        let subc_protocol::session::HealthReport {
            status,
            detail,
            summary,
            metrics,
        } = &mut report;
        let watcher = &state.runtime.watch_github;
        let crate::role_lease::RoleHealth {
            status: mut watch_github,
            candidate,
            refused,
            watcher: watching_computer,
        } = watcher.health_snapshot();
        watch_github["localOnly"] = json!(state.store().fleet_watch_local_only_count());
        if candidate && !watcher.held() {
            // Only a computer eligible to watch reports missing GitHub coverage.
            // Standby requires confirmation of a live peer lease: a released
            // role can still name its former holder.
            let finding = role_finding(&watch_github, refused, watching_computer);
            if finding.priority == Priority::Degrades {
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
            }
            *summary = Some(finding.text.clone());
            findings.push(finding);
        }
        if let Some(metrics) = metrics {
            metrics["ready"] = json!(true);
            watch_github["app"] = state
                .health
                .github_app
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .metrics
                .clone();
            if watcher.held() && summary.is_none() {
                if let Some(finding) = crate::watching_health::app_summary(&watch_github["app"]) {
                    *summary = Some(finding.text.clone());
                    findings.push(finding);
                }
            }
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
            }
            let mut notes = crate::watching_health::notes(metrics);
            notes.extend(bot_findings);
            notes.extend(crate::fleet_guard::health_findings(metrics));
            for note in notes {
                if note.priority == Priority::Degrades {
                    if *status == subc_protocol::session::HealthStatus::Ok {
                        *status = subc_protocol::session::HealthStatus::Degraded;
                    }
                    *summary = Some(note.text.clone());
                }
                match detail {
                    Some(detail) => {
                        detail.push_str("; ");
                        detail.push_str(&note.text);
                    }
                    None => *detail = Some(note.text.clone()),
                }
                findings.push(note);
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
    explain_degraded(&mut report, &findings);
    health::answer(report, &findings)
}

/// A degraded report always says why in words for a person. "Standing by" explains nothing then.
fn explain_degraded(
    report: &mut subc_protocol::session::HealthReport,
    findings: &[health::Finding],
) {
    if report.status != subc_protocol::session::HealthStatus::Degraded {
        return;
    }
    let mut problems = findings
        .iter()
        .filter(|finding| finding.priority == health::Priority::Degrades)
        .peekable();
    let Some(first) = problems.peek().map(|finding| finding.why.about()) else {
        return;
    };
    let explained =
        problems.any(|finding| report.summary.as_deref() == Some(finding.text.as_str()));
    if !explained {
        report.summary = Some(first.into());
    }
}

pub(super) fn role_finding(
    watch_github: &Value,
    refused: bool,
    watcher: Option<plexus_core::causes::Thing>,
) -> health::Finding {
    use health::{Finding, Priority};
    use plexus_core::causes::Why;

    if watch_github["held_elsewhere"] == true {
        let holder = watch_github["holder_name"]
            .as_str()
            .unwrap_or("another computer");
        Finding::new(
            format!("Standing by: {holder} watches GitHub."),
            Priority::Information,
            Why::WatchedElsewhere { watcher },
        )
    } else if refused {
        // Degrading would prevent the daemon from marking a ready caller so
        // Agents and Projects could allow its next request.
        Finding::note(
            "Waiting for Agents and Projects to allow GitHub watching.",
            Why::WatchingNotAllowed,
        )
    } else {
        Finding::degrades("Not watching GitHub yet: Agents and Projects hasn't given this computer the GitHub watching role.", Why::NotWatching)
    }
}

pub(super) fn refresh_store_health(state: &ModuleState, principals: &[String]) {
    let mut metrics = json!({});
    crate::watching_health::read(state.store(), &mut metrics);
    crate::fleet_guard::read_health(state, &mut metrics);
    match crate::watching_health::read_app(state.store()) {
        Ok(app) => {
            *state
                .health
                .github_app
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = app;
        }
        Err(error) => {
            tracing::warn!(target: "health", %error, "GitHub app health read failed");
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
    use std::time::Duration;

    /// Notes when a task ended, also when it was aborted.
    struct Ending {
        name: &'static str,
        signalled: tokio::time::Instant,
        ended: Arc<std::sync::Mutex<Vec<(&'static str, u64)>>>,
    }

    impl Drop for Ending {
        fn drop(&mut self) {
            let after = self.signalled.elapsed().as_secs();
            self.ended.lock().unwrap().push((self.name, after));
        }
    }

    /// A task that hangs must not give the ones behind it more time.
    #[tokio::test(start_paused = true)]
    async fn a_stop_waits_for_all_tasks_at_the_same_time() {
        let ended = Arc::default();
        let signalled = tokio::time::Instant::now();
        let mut tasks = BackgroundTasks::default();
        for (name, grace, hangs) in [
            ("first stuck", TASK_SHUTDOWN_GRACE, true),
            ("second stuck", TASK_SHUTDOWN_GRACE, true),
            ("stuck bus", BUS_SHUTDOWN_GRACE, true),
            ("stuck probe", PROBE_SHUTDOWN_GRACE, true),
            ("obedient", TASK_SHUTDOWN_GRACE, false),
        ] {
            let ending = Ending {
                name,
                signalled,
                ended: Arc::clone(&ended),
            };
            tasks.start(name, grace, move |mut stop| {
                tokio::spawn(async move {
                    let _ending = ending;
                    let _stopped =
                        tokio::time::timeout(crate::bounded::HANG_GUARD, stop.recv()).await;
                    if hangs {
                        std::future::pending::<()>().await;
                    }
                })
            });
        }
        tasks.stop().await;
        let took = signalled.elapsed();
        // An aborted task ends when the runtime comes to it next.
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(took < Duration::from_secs(6), "{took:?}");
        let mut ended = ended.lock().unwrap().clone();
        ended.sort_unstable();
        assert_eq!(
            ended,
            [
                ("first stuck", 5),
                ("obedient", 0),
                ("second stuck", 5),
                ("stuck bus", 3),
                ("stuck probe", 1),
            ]
        );
    }

    /// Holds a poll at the service until the test lets it go.
    struct HeldPoll {
        polled: mpsc::UnboundedSender<()>,
        released: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl plexus_core::Transport for HeldPoll {
        fn dispatch(
            &self,
            _: plexus_core::TransportRequest,
            _: &plexus_core::ResolvedCredential,
        ) -> plexus_core::TransportResponse {
            let _ = self.polled.send(());
            let _ = self
                .released
                .lock()
                .unwrap()
                .recv_timeout(crate::bounded::HANG_GUARD);
            plexus_core::TransportResponse::success(json!({"tag_name": "v1"}))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_poll_does_not_hold_back_the_spending_reports() {
        let scratch = Scratch::database("spending-reports-slow-poll");
        let store = Arc::new(
            plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
                scratch.to_string_lossy(),
            ))
            .unwrap(),
        );
        crate::rest_pool_tests::seed_poll_store(&store);
        rusqlite::Connection::open(scratch.path())
            .unwrap()
            .execute(
                "INSERT INTO usage_outbox (producer_ref, params_json)
                 VALUES ('waiting', '{\"producer_ref\":\"waiting\"}')",
                [],
            )
            .unwrap();

        // Only the polled service has a credential, so no other background task
        // gets one for a real service.
        let credentials = StubCredentialSource::default();
        credentials.set_success(
            crate::rest_pool_tests::POLL_CREDENTIAL_HANDLE,
            b"poll-key".to_vec(),
            None,
            1,
        );
        let (polled, mut polls) = mpsc::unbounded_channel();
        let (release, released) = std::sync::mpsc::channel();
        let (recorded, mut reports) = mpsc::unbounded_channel();
        let mut runtime = runtime_for_test(Arc::clone(&store));
        runtime.engine = plexus_core::GovernanceEngine::new(
            Arc::clone(&store),
            Arc::new(credentials) as Arc<dyn plexus_core::CredentialSource>,
            Arc::new(HeldPoll {
                polled,
                released: std::sync::Mutex::new(released),
            }) as Arc<dyn plexus_core::Transport>,
        );
        *runtime.usage_drain.get_mut().unwrap() = Some(
            plexus_core::usage::UsageDrain::recording_for_test(Arc::clone(&store), move |report| {
                let _ = recorded.send(report);
            }),
        );
        let tasks = spawn_background_tasks(
            Arc::new(ModuleState {
                health: Arc::new(health::HealthState::new()),
                runtime,
            }),
            Path::new("unused-background-fixture-connection"),
            settings::AuditRetention::new(30 * AUDIT_MILLIS_PER_DAY),
        );

        recv_within(polls.recv(), crate::bounded::HANG_GUARD, "the held poll").await;
        let report = recv_within(
            reports.recv(),
            crate::bounded::HANG_GUARD,
            "a report while the poll is held",
        )
        .await;
        assert_eq!(report["producer_ref"], "waiting");
        release.send(()).unwrap();
        tasks.stop().await;
    }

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
