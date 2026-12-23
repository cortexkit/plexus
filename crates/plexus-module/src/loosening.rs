//! Changes that a person confirms only when they loosen something.
//!
//! Every program of this user reaches Plexus as `direct`, including a script
//! that an agent starts in a shell. Such a caller may tighten what the person
//! set without asking. What it loosens needs the person's confirmation, and
//! only the stored state can tell the two apart.

use super::*;
use plexus_core::storage::LooseningWrite;
use plexus_core::PolicyRecord;

/// The operation names the daemon's checks carry for the two facade calls.
/// Neither is a management operation, so neither can be listed in the
/// manifest's `confirm_operations`: the daemon always asks the person.
const APPROVE: &str = "requests.approve";
const CONFIGURE: &str = "connections.configure";

/// Run `write`, asking the person first when it would loosen the stored state.
///
/// `write` gets the state the person confirmed, or `None` before anyone was
/// asked, and answers `Err(state)` without changing anything when it needs
/// their confirmation. It decides inside its own transaction, so nothing that
/// changes while the person answers is overwritten.
pub(super) async fn ask_if_loosening<S>(
    state: &ModuleState,
    route: &operator_confirmation::ConfirmRoute<'_>,
    operation: &str,
    summary: impl FnOnce(&S) -> String,
    write: impl Fn(Option<&S>) -> Result<Value, Box<S>>,
) -> Result<Value, ModuleError> {
    let stored = match blocking_section(|| write(None)) {
        Ok(reply) => return Ok(reply),
        Err(stored) => stored,
    };
    let summary = blocking_section(|| summary(&stored));
    if let Some(refusal) = route.check(state, operation, &summary).await? {
        return Ok(refusal);
    }
    Ok(blocking_section(|| write(Some(&stored))).unwrap_or_else(|_| changed_while_asking()))
}

/// The answer to a loosening write in the form [`ask_if_loosening`] expects.
pub(super) fn answer<T, S>(
    result: Result<LooseningWrite<T, S>, cortexkit_store::StoreError>,
    written: impl FnOnce(T) -> Value,
    failed: impl FnOnce(&cortexkit_store::StoreError) -> Value,
) -> Result<Value, Box<S>> {
    match result {
        Ok(LooseningWrite::Written(value)) => Ok(written(value)),
        Ok(LooseningWrite::NeedsCheck(stored)) => Err(Box::new(stored)),
        Ok(LooseningWrite::Changed) => Ok(changed_while_asking()),
        Err(error) => Ok(failed(&error)),
    }
}

pub(super) fn changed_while_asking() -> Value {
    tool_error(
        "stale_plan",
        "nothing was changed: what you confirmed changed in the meantime; read it again and retry",
    )
}

/// `head`, `text` and `tail` as one summary, with `text` shortened to what the
/// daemon's length limit leaves for it.
fn fit(head: &str, text: &str, tail: &str) -> String {
    let fixed = head.chars().count() + tail.chars().count();
    let room = operator_confirmation::MAX_SUMMARY_CHARS.saturating_sub(fixed);
    let text = operator_confirmation::label(text, room, "this action");
    format!("{head}{text}{tail}")
}

/// What a call to `action` does, as the approval cards and the settings page
/// say it, for example "send email with Gmail (work)".
fn call_phrase(store: &PlexusStore, owner: &str, connection_id: &str, action: &str) -> String {
    let read = || -> Result<Option<String>, cortexkit_store::StoreError> {
        let Some(connection) = store.connection(owner, connection_id)? else {
            return Ok(None);
        };
        let manifest = store.cached_manifest(&connection.app_key).ok();
        let vendor = manifest.as_ref().map(|manifest| manifest.name.as_str());
        let name = store.connection_name_with_account(&connection, vendor)?;
        let row = store.catalog_action(owner, connection_id, action)?;
        let title = row.as_ref().map_or(action, app_ops::action_title);
        let words = manifest
            .as_deref()
            .and_then(|manifest| app_ops::action_words_to(manifest, action));
        Ok(Some(app_ops::action_phrase(&name, action, title, words)))
    };
    // The ids still name the call when the connection is gone or unreadable.
    read()
        .ok()
        .flatten()
        .unwrap_or_else(|| format!("use {connection_id} for {action}"))
}

/// How the settings page says what a stored restriction does.
fn restriction_words(effect: &str) -> &'static str {
    if effect == "ask_first" {
        "asks first before letting a Fonso"
    } else {
        "blocks calls to"
    }
}

pub(super) fn remove_restriction_summary(store: &PlexusStore, policy: &PolicyRecord) -> String {
    let phrase = call_phrase(
        store,
        &policy.principal,
        &policy.connection_id,
        &policy.action_selector,
    );
    let words = restriction_words(&policy.effect);
    fit(&format!("Remove the setting that {words} "), &phrase, "")
}

/// The summary for a restriction that will end before the stored one does.
pub(super) fn ending_restriction_summary(
    store: &PlexusStore,
    stored: &PolicyRecord,
    effect: &str,
    ends_at: Option<i64>,
) -> String {
    let phrase = call_phrase(
        store,
        &stored.principal,
        &stored.connection_id,
        &stored.action_selector,
    );
    let end = ends_at
        .and_then(|at| store.local_minute(at).ok().flatten())
        .unwrap_or_else(|| "a set date".into());
    let words = restriction_words(effect);
    fit(
        &format!("Only until {end}, keep a setting that {words} "),
        &phrase,
        "",
    )
}

pub(super) fn allowance_summary(
    store: &PlexusStore,
    provider: &str,
    stored: u32,
    proposed: Option<u32>,
) -> String {
    let name = plexus_core::web_search::providers::provider_named(provider).map_or_else(
        || provider.to_owned(),
        |provider| {
            let manifest = store.cached_manifest(provider.app_key).ok();
            plexus_core::storage::connection_display_name(
                provider.app_key,
                manifest.as_ref().map(|manifest| manifest.name.as_str()),
            )
        },
    );
    match proposed {
        Some(count) => fit(
            "Let ",
            &name,
            &format!(
                " answer {} searches a month instead of {}",
                grouped(count),
                grouped(stored)
            ),
        ),
        None => fit("Remove the monthly search limit of ", &name, ""),
    }
}

/// `1234567` as `1,234,567`.
fn grouped(number: u32) -> String {
    let digits = number.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index != 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// A facade call that must wait for the person. Facade tools answer
/// synchronously, so an admitted one is handed back to the dispatcher, which
/// can await the daemon's check.
pub(super) enum LooseningCall {
    Approve(serde_json::Map<String, Value>),
    Configure(serde_json::Map<String, Value>),
}

impl LooseningCall {
    /// The reply of a caller that never runs this call.
    pub(super) fn unasked() -> Value {
        tool_error(
            "operator_confirmation_unavailable",
            "this call needs the person's confirmation and nobody was asked",
        )
    }

    pub(super) async fn run(
        self,
        state: &Arc<ModuleState>,
        route: &operator_confirmation::ConfirmRoute<'_>,
    ) -> Result<Value, ModuleError> {
        match self {
            Self::Approve(arguments) => approve(state, &arguments, route).await,
            Self::Configure(arguments) => configure(state, &arguments, route).await,
        }
    }
}

pub(super) fn approval_needs_person() -> Value {
    tool_error(
        "approval_needs_person",
        "only the person can approve a held call, for example on its approval card",
    )
}

/// Approve a held call for the local operator. The device check always runs:
/// a held call waits for the person, and this answers it in their place.
async fn approve(
    state: &Arc<ModuleState>,
    arguments: &serde_json::Map<String, Value>,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    const OWNER: &str = "direct";
    let Some(request_id) = arguments.get("request_id").and_then(Value::as_str) else {
        return Ok(tool_error("invalid_request", "approve requires request_id"));
    };
    let engine = &state.runtime.engine;
    let request = match blocking_section(|| engine.approvable_request(OWNER, request_id, OWNER)) {
        Ok(request) => request,
        Err(denial) => return Ok(denial_response(&denial)),
    };
    let caller = match request.agent_id() {
        Some(agent) => operator_confirmation::agent_name(state, agent).await,
        None if request.requester == OWNER => "a program on this computer".to_owned(),
        None => request.requester.trim_start_matches("reserved:").to_owned(),
    };
    let caller = operator_confirmation::label(&caller, 60, "this caller");
    let phrase = blocking_section(|| {
        call_phrase(
            state.store(),
            &request.principal,
            &request.connection_id,
            &request.action,
        )
    });
    let summary = fit(&format!("Let {caller} "), &phrase, "");
    if let Some(refusal) = route.check_device(state, APPROVE, &summary).await? {
        return Ok(refusal);
    }
    // Approving reads the request again: it can be answered, withdrawn or
    // expire while the person verifies. It also dispatches the call, which may
    // reach a blocking vendor transport and, for a request raised under a
    // daemon scope, waits on the daemon's scope.describe reply.
    Ok(blocking_section(|| {
        match engine.approve_request(OWNER, request_id, OWNER) {
            Ok(outcome) => dispatch_response(outcome),
            Err(denial) => denial_response(&denial),
        }
    }))
}

async fn configure(
    state: &Arc<ModuleState>,
    arguments: &serde_json::Map<String, Value>,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    const OWNER: &str = "direct";
    let (connection_id, filters) = match configure_arguments(arguments) {
        Ok(arguments) => arguments,
        Err(refusal) => return Ok(refusal),
    };
    let store = state.store();
    ask_if_loosening(
        state,
        route,
        CONFIGURE,
        |stored| configure_summary(store, OWNER, connection_id, stored, filters),
        |confirmed| {
            answer(
                store.configure_connection_filters_checked(
                    OWNER,
                    connection_id,
                    OWNER,
                    filters,
                    confirmed,
                ),
                |outcome| configure_outcome_response(Ok(outcome)),
                configure_failure,
            )
        },
    )
    .await
}

fn configure_summary(
    store: &PlexusStore,
    owner: &str,
    connection_id: &str,
    stored: &Value,
    requested: &Value,
) -> String {
    let name = store
        .connection(owner, connection_id)
        .ok()
        .flatten()
        .and_then(|connection| {
            let manifest = store.cached_manifest(&connection.app_key).ok();
            let vendor = manifest.as_ref().map(|manifest| manifest.name.as_str());
            store.connection_name_with_account(&connection, vendor).ok()
        })
        .unwrap_or_else(|| connection_id.to_owned());
    let enables = |filters: &Value| {
        filters["write_enabling"]
            .as_array()
            .is_some_and(|keys| !keys.is_empty())
    };
    let tail = if enables(requested) && !enables(stored) {
        ", so that actions that change things can run"
    } else {
        ""
    };
    fit("Loosen the resource filters of ", &name, tail)
}
