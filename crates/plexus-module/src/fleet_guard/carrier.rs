//! What Plexus sends to Connected Devices, again and again until it's taken.
//!
//! Connected Devices can start after Plexus, stop, or be missing altogether. Nothing here
//! waits for it: the shared permissions stay as they were last, and each try that fails makes
//! the pause before the next one longer. A call from Connected Devices ends such a pause.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::OwnKind;
use plexus_core::storage::fleet_guard::FleetCall;
use serde_json::{json, Value};
use subc_client_rs::{CallError, CallOptions, SubcConsumer, SubscribeOptions};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::sync::mpsc;

use super::{follow_key_book, follow_setting, name_question, names_resync, step};
use crate::{blocking_section, ModuleState};

pub(crate) const KEYBOOK_WATCH: &str = "callosum.fleet_keybook_watch";
pub(crate) const RESULT_REPORT: &str = "callosum.fleet_result_report";
pub(crate) const REVOKE_SIGN: &str = "callosum.fleet_revoke_sign";
pub(crate) const DENY_SIGN: &str = "callosum.fleet_deny_sign";
pub(super) const COMPUTERS_READ: &str = "callosum.computers_read";
pub(crate) const RESYNC: &str = "callosum.fleet_resync";

// Connected Devices declares that it asks "Verify it's you" before it joins another account.
pub(super) const ACCOUNT_MOVE_ASKED: &str = "account-move-asked/v1";

pub(super) fn asks_before_account_move(state: &ModuleState) -> bool {
    state
        .runtime
        .engine
        .consent_card_client()
        .is_some_and(|modules| {
            blocking_section(|| modules.connected_devices_provides(ACCOUNT_MOVE_ASKED))
        })
}

const CALL_BOUND: Duration = Duration::from_secs(10);
const FIRST_PAUSE_MS: u64 = 1_000;
const LONGEST_PAUSE_MS: u64 = 10 * 60 * 1_000;
/// Look at the clock again after this long at the latest, because it can be set.
const LONGEST_TIMER: Duration = Duration::from_secs(60 * 60);
/// How often to ask for the person's setting while a permission waits because of it.
const SETTING_ASKED_EVERY: Duration = Duration::from_secs(60);

/// Why something wasn't taken.
#[derive(Debug)]
pub(crate) enum Failure {
    /// Connected Devices answered with this code. The next thing can still be fine.
    Refused {
        code: String,
        /// Why, when it says so in `detail.reason`.
        reason: Option<String>,
    },
    /// No answer, so nothing else will get one now either.
    Unanswered,
}

/// The way to Connected Devices, so that tests can stand in for it.
pub(crate) trait Carrier: Sync {
    fn call(
        &self,
        method: &'static str,
        params: Value,
    ) -> impl Future<Output = Result<Value, Failure>> + Send;

    /// Gives each key book, byte for byte as it came, to `receive` until the watch ends.
    /// `receive` says whether it could read it. `true` when it could read at least one.
    fn watch_key_book(
        &self,
        receive: &(dyn Fn(&[u8]) -> bool + Send + Sync),
    ) -> impl Future<Output = bool> + Send;
}

/// Opens a new connection for each use, so that a restarted daemon is found again.
struct Daemon {
    connection_file: PathBuf,
}

fn request(method: &str, params: &Value) -> Vec<u8> {
    json!({"method": method, "params": params})
        .to_string()
        .into_bytes()
}

fn target() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: "callosum".into(),
    }
}

fn identity() -> BindIdentity {
    BindIdentity::new(crate::DEFAULT_MODULE_ID, "module")
}

fn options() -> CallOptions {
    CallOptions {
        timeout: CALL_BOUND,
        route_retry_deadline: CALL_BOUND,
        ..Default::default()
    }
}

/// One question, asked once.
pub(super) async fn ask(
    connection_file: &Path,
    method: &'static str,
    params: Value,
) -> Result<Value, Failure> {
    let connection_file = connection_file.to_owned();
    Daemon { connection_file }.call(method, params).await
}

async fn connect(connection_file: &Path) -> Option<SubcConsumer> {
    let connected = SubcConsumer::connect(connection_file, Default::default());
    tokio::time::timeout(CALL_BOUND, connected).await.ok()?.ok()
}

impl Carrier for Daemon {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Failure> {
        let consumer = connect(&self.connection_file)
            .await
            .ok_or(Failure::Unanswered)?;
        let reply = consumer
            .call(target(), identity(), request(method, &params), options())
            .await
            .map_err(|error| match error {
                CallError::Module(body) => Failure::Refused {
                    reason: body
                        .detail
                        .as_ref()
                        .and_then(|detail| detail["reason"].as_str())
                        .map(str::to_owned),
                    code: body.code,
                },
                _ => Failure::Unanswered,
            })?;
        serde_json::from_slice(&reply).map_err(|_| Failure::Refused {
            code: "reply_malformed".into(),
            reason: None,
        })
    }

    async fn watch_key_book(&self, receive: &(dyn Fn(&[u8]) -> bool + Send + Sync)) -> bool {
        let Some(consumer) = connect(&self.connection_file).await else {
            return false;
        };
        let Ok(route) = consumer.open_route(target(), identity(), options()).await else {
            return false;
        };
        let mut received = false;
        let subscribed = consumer.subscribe_route(
            &route,
            request(KEYBOOK_WATCH, &json!({})),
            SubscribeOptions {
                route_open_timeout: CALL_BOUND,
                ..Default::default()
            },
        );
        if let Ok(mut stream) = subscribed.await {
            while let Some(book) = stream.events().recv().await {
                received |= receive(&book);
            }
        }
        let closed = consumer.close_handle(&route, Default::default());
        let _ = tokio::time::timeout(CALL_BOUND, closed).await;
        received
    }
}

/// A pause that doubles with every failure.
struct Pause(u32);

impl Pause {
    fn reset(&mut self) {
        self.0 = 0;
    }

    fn next(&mut self) -> Duration {
        let pause = plexus_core::backoff::doubling_ms(FIRST_PAUSE_MS, self.0, 10, LONGEST_PAUSE_MS);
        self.0 = self.0.saturating_add(1);
        Duration::from_millis(pause)
    }

    async fn wait(&mut self, state: &ModuleState) {
        tokio::select! {
            () = tokio::time::sleep(self.next()) => {}
            () = state.runtime.fleet_guard.carrier_seen.notified() => {
                self.reset();
                // It may call many times in a row.
                tokio::time::sleep(Duration::from_millis(FIRST_PAUSE_MS)).await;
            }
        }
    }
}

/// Follow the key book. It also names the group, so the first one can end a pause.
async fn follow_keys(state: &ModuleState, carrier: &impl Carrier) {
    let mut pause = Pause(0);
    loop {
        let opened = AtomicBool::new(false);
        let received = carrier
            .watch_key_book(&|book| {
                opened.store(true, Ordering::Relaxed);
                blocking_section(|| follow_key_book(state, book)).unwrap_or_else(|error| {
                    tracing::warn!(
                        target: "governance",
                        %error,
                        "shared permissions could not follow a new key book"
                    );
                    // The next step takes the group over.
                    state.store().wake_fleet_recheck();
                    true
                })
            })
            .await;
        let shared = &state.runtime.fleet_guard;
        // A watch that never opened told nothing that could be lost. Without this check, each
        // try would have all records asked for again while they are being delivered.
        if opened.into_inner() {
            shared.lose_keys();
        } else if shared.all_records_wanted() {
            // The next key book would send the question, but it may not come for long.
            shared.to_send.notify_one();
        }
        if received {
            pause.reset();
        }
        pause.wait(state).await;
    }
}

/// Ask Connected Devices to deliver every record again.
async fn ask_for_all_records(state: &ModuleState, carrier: &impl Carrier) -> Result<(), Failure> {
    let shared = &state.runtime.fleet_guard;
    let named = names_resync(state);
    let question = blocking_section(|| {
        let _step = shared.steps.lock().unwrap();
        if shared.on_hold() || shared.book().is_some_and(|book| book.hold().is_some()) {
            return Ok(None);
        }
        let ended = shared.questions.lock().unwrap().ended;
        let params = if named {
            let Some(request) = name_question(state)? else {
                return Ok(None);
            };
            json!({"request": request})
        } else {
            json!({})
        };
        Ok(Some((ended, params)))
    });
    let Some((ended, params)) = question.map_err(log_resync_error)? else {
        return Ok(());
    };
    carrier.call(RESYNC, params).await?;
    shared.question_taken(ended, named);
    Ok(())
}

fn log_resync_error(error: cortexkit_store::StoreError) -> Failure {
    tracing::warn!(
        target: "governance",
        %error,
        "all shared permissions could not be asked for again"
    );
    Failure::Unanswered
}

async fn acknowledge_hold(state: &ModuleState, carrier: &impl Carrier) -> Result<(), Failure> {
    let shared = &state.runtime.fleet_guard;
    let pending = blocking_section(|| {
        let _step = shared.steps.lock().unwrap();
        let hold = {
            let recovery = shared.recovery.lock().unwrap();
            recovery
                .book_has_hold
                .as_ref()
                .filter(|hold| recovery.acknowledged.as_ref() != Some(*hold))
                .cloned()
        };
        let Some(hold) = hold else { return Ok(None) };
        // A newer book can be waiting for its own step. Only acknowledge the hold
        // that is in both the current book and the committed document.
        if shared.book().is_none_or(|book| book.hold() != Some(&hold)) {
            return Ok(None);
        }
        let ended = shared.questions.lock().unwrap().ended;
        Ok(name_question(state)?.map(|request| (ended, hold, request)))
    });
    let Some((ended, hold, request)) = pending.map_err(log_resync_error)? else {
        return Ok(());
    };
    carrier
        .call(RESYNC, json!({"request": request, "hold": hold}))
        .await?;
    let _step = shared.steps.lock().unwrap();
    if shared.questions.lock().unwrap().ended == ended {
        shared.recovery.lock().unwrap().acknowledged = Some(hold);
    }
    Ok(())
}

/// Whether nothing is left to send.
pub(super) async fn send_all(state: &ModuleState, carrier: &impl Carrier) -> bool {
    let shared = &state.runtime.fleet_guard;
    let mut done = true;
    if let Err(failure) = acknowledge_hold(state, carrier).await {
        if let Failure::Refused { code, .. } = failure {
            log_refusal(RESYNC, &code);
        }
        return false;
    }
    // Without a group there are no records to deliver.
    if !shared.on_hold() && shared.all_records_wanted() && shared.in_fleet.load(Ordering::Acquire) {
        match ask_for_all_records(state, carrier).await {
            Ok(()) => {}
            Err(Failure::Unanswered) => return false,
            Err(Failure::Refused { code, .. }) => {
                log_refusal(RESYNC, &code);
                done = false;
            }
        }
    }
    let records = match blocking_section(|| state.store().fleet_records_to_sign()) {
        Ok(records) => records,
        Err(error) => {
            tracing::warn!(
                target: "governance",
                %error,
                "what this computer decided about shared permissions could not be read"
            );
            return false;
        }
    };
    for (_, own) in records {
        let Ok(record) = serde_json::from_slice::<Value>(&own.record) else {
            continue;
        };
        let (method, params) = match own.kind {
            OwnKind::Removal => (REVOKE_SIGN, json!({"record": record})),
            OwnKind::Deny if shared.never_signed.lock().unwrap().contains(&own.id) => continue,
            OwnKind::Deny => {
                let payload = own.payload.as_deref().unwrap_or_default();
                let payload = URL_SAFE_NO_PAD.encode(payload);
                (
                    DENY_SIGN,
                    json!({"record": record, "payload_b64url": payload}),
                )
            }
            // A later version of the library can make other records, and Plexus never asks it to.
            _ => continue,
        };
        match carrier.call(method, params).await {
            Ok(reply) if reply["queued"] == true && reply["record_id"] == own.id.as_str() => {
                let call = FleetCall::Signed { record_id: &own.id };
                done &= saved(blocking_section(|| step(state, call)));
                // Recovery may have lost the signing queue. A queue receipt isn't the signed
                // container, so offer it again on the sender's backoff while it is still held.
                done &= !shared.on_hold();
            }
            Ok(_) => {
                log_refusal(method, "reply_malformed");
                done = false;
            }
            Err(Failure::Unanswered) => return false,
            Err(Failure::Refused { code, reason })
                if method == DENY_SIGN && is_final(&code, reason.as_deref()) =>
            {
                tracing::warn!(
                    target: "governance",
                    deny_id = %own.id,
                    refusal_code = %crate::replies::diagnostic_label(&reason.unwrap_or_default()),
                    "a \"Don't allow\" can't be signed; it counts on this computer only"
                );
                shared.never_signed.lock().unwrap().insert(own.id);
            }
            Err(Failure::Refused { code, .. }) => {
                log_refusal(method, &code);
                done = false;
            }
        }
    }
    for answer in shared.unheard() {
        let mut params = json!(answer);
        params["seq"] = json!(shared.next_report());
        match carrier.call(RESULT_REPORT, params).await {
            Ok(reply) if reply["queued"] == true => {
                let call = FleetCall::Answered { answer: &answer };
                if saved(blocking_section(|| step(state, call))) {
                    shared.heard(&answer);
                } else {
                    done = false;
                }
            }
            Ok(_) => {
                log_refusal(RESULT_REPORT, "reply_malformed");
                done = false;
            }
            Err(Failure::Unanswered) => return false,
            Err(Failure::Refused { code, .. }) => {
                log_refusal(RESULT_REPORT, &code);
                done = false;
            }
        }
    }
    done
}

/// Whether the vault will never sign this "Don't allow". Every other refusal can end, also that
/// of a Connected Devices that doesn't know the call yet.
fn is_final(code: &str, reason: Option<&str>) -> bool {
    code == "fed_bad_request" && matches!(reason, Some("deny_not_requested" | "deny_not_addressed"))
}

fn log_refusal(method: &str, code: &str) {
    tracing::info!(
        target: "governance",
        %method,
        refusal_code = %crate::replies::diagnostic_label(code),
        "Connected Devices refused a call about shared permissions; it is tried again"
    );
}

fn saved<T, E>(step: Result<Result<T, E>, cortexkit_store::StoreError>) -> bool {
    match step {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(
                target: "governance",
                %error,
                "could not save what Connected Devices took over"
            );
            false
        }
    }
}

async fn send(state: &ModuleState, carrier: &impl Carrier) {
    let mut pause = Pause(0);
    loop {
        let shared = &state.runtime.fleet_guard;
        let changed = shared.recovery_changed.notified();
        tokio::pin!(changed);
        // Consume a change that is already visible to this pass; later changes cut the delay.
        if futures_util::poll!(&mut changed).is_ready() {
            pause.reset();
            changed.set(shared.recovery_changed.notified());
        }
        if send_all(state, carrier).await {
            pause.reset();
            shared.to_send.notified().await;
        } else if shared.on_hold() {
            tokio::select! {
                () = tokio::time::sleep(pause.next()) => {}
                () = &mut changed => pause.reset(),
            }
        } else {
            tokio::select! {
                () = pause.wait(state) => {}
                () = &mut changed => pause.reset(),
            }
        }
    }
}

/// Look at the records again when a plugin or a Fonso changed, and when a time has come. That's
/// also how a question for all records is asked again when its answer doesn't come.
async fn recheck(state: &ModuleState) {
    let shared = &state.runtime.fleet_guard;
    loop {
        let next = shared.next_step_ms();
        let due = match next {
            Some(at) => {
                let left = u64::try_from(at - shared.now_ms()).unwrap_or_default();
                Duration::from_millis(left).min(LONGEST_TIMER)
            }
            None => LONGEST_TIMER,
        };
        tokio::select! {
            () = state.store().fleet_recheck_due() => {}
            () = tokio::time::sleep(due) => {
                if next.is_none_or(|at| at > shared.now_ms()) {
                    continue;
                }
            }
            () = shared.timer.notified() => continue,
        }
        if let Err(error) = blocking_section(|| step(state, FleetCall::Recheck)) {
            tracing::warn!(
                target: "governance",
                %error,
                "shared permissions could not be looked at again"
            );
            // The reason to look is still there.
            state.store().wake_fleet_recheck();
            tokio::time::sleep(Duration::from_millis(FIRST_PAUSE_MS)).await;
        }
    }
}

/// Notice when the person changes how much their everyday permissions need.
async fn watch_setting(state: &ModuleState) {
    loop {
        tokio::time::sleep(SETTING_ASKED_EVERY).await;
        if let Err(error) = blocking_section(|| follow_setting(state)) {
            tracing::warn!(
                target: "governance",
                %error,
                "shared permissions could not follow the setting for everyday permissions"
            );
        }
    }
}

pub(crate) async fn run(state: &ModuleState, carrier: &impl Carrier, mut stop: mpsc::Receiver<()>) {
    tokio::select! {
        _ = stop.recv() => {}
        ((), (), (), ()) = async {
            tokio::join!(
                follow_keys(state, carrier),
                send(state, carrier),
                recheck(state),
                watch_setting(state),
            )
        } => {}
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    connection_file: PathBuf,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { run(&state, &Daemon { connection_file }, stop).await })
}
