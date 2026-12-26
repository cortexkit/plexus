//! Changes that a person confirms only when they loosen something or take a
//! permission away.
//!
//! Every program of this user reaches Plexus as `direct`, including a script
//! that an agent starts in a shell. Such a caller may tighten what the person
//! set without asking. What it loosens, and what it takes away from somebody,
//! needs the person's confirmation, and only the stored state can tell whether
//! a change does either.

use super::*;
use plexus_core::storage::{ConnectionEnding, LiftedRestriction, LooseningWrite};
use plexus_core::text::prefix_within_chars;
use plexus_core::PolicyRecord;

/// The operation names the daemon's checks carry for the facade calls. None is
/// a management operation, so none can be listed in the manifest's
/// `confirm_operations`: the daemon always asks the person.
const APPROVE: &str = "requests.approve";
const CONFIGURE: &str = "connections.configure";
const REVOKE: &str = "connections.revoke";
const SET_PROJECT: &str = "events.set_project";

/// The principal of every program of this user, which owns the operator's data.
const OWNER: &str = "direct";

/// Run `write`, asking the person first when it would loosen the stored state or
/// end a permission.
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

/// The answer to such a write in the form [`ask_if_loosening`] expects.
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
pub(crate) fn fit(head: &str, text: &str, tail: &str) -> String {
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

/// What approving a held call does: who may do what, and as much of what the
/// call sends as the daemon's length limit leaves room for.
pub(super) fn approve_summary(caller: &str, phrase: &str, arguments: &str) -> String {
    const SHORTENED: &str = " (shortened)";
    let phrase = operator_confirmation::label(phrase, 90, "run this action");
    if arguments.is_empty() {
        return format!("Let {caller} {phrase}");
    }
    let head = format!("Let {caller} {phrase}. It sends: ");
    let room = operator_confirmation::MAX_SUMMARY_CHARS - head.chars().count();
    if !prefix_within_chars(arguments, room).1 {
        return head + arguments;
    }
    let (kept, _) = prefix_within_chars(arguments, room - SHORTENED.len());
    format!("{head}{}{SHORTENED}", kept.trim_end())
}

/// What a held call sends, on one line, as its approval card shows it.
fn arguments_line(store: &PlexusStore, request: &plexus_core::ActionRequestRecord) -> String {
    let targets = store
        .connection(&request.principal, &request.connection_id)
        .ok()
        .flatten()
        .and_then(|connection| {
            store
                .target_declarations(&connection.app_key, &request.action)
                .ok()
                .flatten()
        })
        .unwrap_or_default();
    plexus_core::consent_card::preview::one_line(&request.args_snapshot, &targets)
        .unwrap_or_else(|_| "arguments that can't be shown".into())
}

/// How the settings page says what a stored restriction does.
fn restriction_words(effect: &str) -> &'static str {
    if effect == "ask_first" {
        "asks first before letting a Fonso"
    } else {
        "blocks calls to"
    }
}

pub(super) fn remove_policy_summary(store: &PlexusStore, policy: &PolicyRecord) -> String {
    let phrase = call_phrase(
        store,
        &policy.principal,
        &policy.connection_id,
        &policy.action_selector,
    );
    if policy.effect == "allow" {
        return fit(
            "Remove the setting that lets Fonsos ",
            &phrase,
            " without asking",
        );
    }
    let words = restriction_words(&policy.effect);
    fit(&format!("Remove the setting that {words} "), &phrase, "")
}

/// Deleting or revoking a connection, with the number of permissions that end.
/// `verb` begins the sentence.
pub(super) fn connection_ending_summary(
    store: &PlexusStore,
    verb: &str,
    connection_id: &str,
    ending: &ConnectionEnding,
) -> String {
    let tail = match ending.permissions.len() {
        0 => String::new(),
        1 => ", and with it 1 permission".into(),
        count => format!(", and with it {count} permissions"),
    };
    let name = connection_name(store, connection_id);
    fit(&format!("{verb} the connection to "), &name, &tail)
}

/// Taking a label off a connection. `modules` may use the connection only
/// through that label.
pub(super) fn remove_label_summary(
    store: &PlexusStore,
    connection_id: &str,
    label: &str,
    modules: &[&str],
) -> String {
    let label = operator_confirmation::label(label, 40, "with this name");
    let name = connection_name(store, connection_id);
    let name = operator_confirmation::label(&name, 50, "this connection");
    fit(
        &format!("Remove the label {label} from {name}, and with it what "),
        &modules.join(", "),
        " may do there",
    )
}

pub(super) fn unbind_summary(agent: &str, repository: &str) -> String {
    let agent = operator_confirmation::label(agent, 60, "this Fonso");
    fit(
        &format!("Stop the GitHub bot of {agent} from working in "),
        repository,
        "",
    )
}

/// The summary for a restriction of `action` that holds back less than the
/// stored ones in `lifted`: it only asks first where they block, it ends
/// sooner, or both.
pub(super) fn weaker_restriction_summary(
    store: &PlexusStore,
    action: &str,
    effect: &str,
    ends_at: Option<i64>,
    lifted: &[LiftedRestriction],
) -> String {
    // They all belong to the connection the new restriction is for.
    let phrase = lifted.first().map_or_else(
        || action.to_owned(),
        |lifted| {
            let stored = &lifted.stored;
            call_phrase(store, &stored.principal, &stored.connection_id, action)
        },
    );
    let end = ends_at.map(|at| {
        let shown = store.local_minute(at).ok().flatten();
        shown.unwrap_or_else(|| "a set date".into())
    });
    let end = end.as_deref();
    let unblocks = lifted.iter().any(|lifted| !lifted.after_end);
    let ends_sooner = lifted.iter().any(|lifted| lifted.after_end);
    const ASKS: &str = "; ask first unless you always allowed it";
    match (unblocks, ends_sooner, end) {
        (true, true, Some(end)) => fit(
            "Stop blocking calls to ",
            &phrase,
            &format!("; ask first only until {end}"),
        ),
        (true, _, Some(end)) => fit(
            &format!("Until {end}, stop blocking calls to "),
            &phrase,
            ASKS,
        ),
        (true, _, None) => fit("Stop blocking calls to ", &phrase, ASKS),
        (false, _, end) => {
            let (end, words) = (end.unwrap_or("a set date"), restriction_words(effect));
            fit(
                &format!("Only until {end}, keep a setting that {words} "),
                &phrase,
                "",
            )
        }
    }
}

pub(super) fn allowance_summary(
    store: &PlexusStore,
    provider: &str,
    stored: u32,
    proposed: Option<u32>,
) -> String {
    let name = search_provider_name(store, provider);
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

/// Raising the searches a minute, of all callers and of each one, while no
/// monthly limit is set.
pub(super) fn search_limit_summary(
    store: &PlexusStore,
    provider: &str,
    stored: &plexus_core::storage::web_search_store::WebSearchLimits,
    (all, each): (u64, u64),
) -> String {
    fit(
        "Let ",
        &search_provider_name(store, provider),
        &format!(
            " answer {} searches a minute, {} for one caller, instead of {} and {}. No monthly limit is set",
            grouped(all),
            grouped(each),
            grouped(stored.per_backend_per_minute),
            grouped(stored.per_caller_per_minute)
        ),
    )
}

fn search_provider_name(store: &PlexusStore, provider: &str) -> String {
    plexus_core::web_search::providers::provider_named(provider).map_or_else(
        || provider.to_owned(),
        |provider| {
            let manifest = store.cached_manifest(provider.app_key).ok();
            plexus_core::storage::connection_display_name(
                provider.app_key,
                manifest.as_ref().map(|manifest| manifest.name.as_str()),
            )
        },
    )
}

/// `1234567` as `1,234,567`.
fn grouped(number: impl std::fmt::Display) -> String {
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
    Revoke(serde_json::Map<String, Value>),
    SetProject(serde_json::Map<String, Value>),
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
            Self::Revoke(arguments) => revoke(state, &arguments, route).await,
            Self::SetProject(arguments) => set_project(state, &arguments, route).await,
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
    let summary = blocking_section(|| {
        let phrase = call_phrase(
            state.store(),
            &request.principal,
            &request.connection_id,
            &request.action,
        );
        approve_summary(&caller, &phrase, &arguments_line(state.store(), &request))
    });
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
    let (connection_id, filters) = match configure_arguments(arguments) {
        Ok(arguments) => arguments,
        Err(refusal) => return Ok(refusal),
    };
    let store = state.store();
    ask_if_loosening(
        state,
        route,
        CONFIGURE,
        |stored| configure_summary(store, connection_id, stored, filters),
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

/// Revoke a connection, with every permission on it, after the person agrees.
async fn revoke(
    state: &Arc<ModuleState>,
    arguments: &serde_json::Map<String, Value>,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let connection_id = match revoke_arguments(arguments) {
        Ok(connection_id) => connection_id,
        Err(refusal) => return Ok(refusal),
    };
    let store = state.store();
    ask_if_loosening(
        state,
        route,
        REVOKE,
        |ending| connection_ending_summary(store, "Revoke", connection_id, ending),
        |confirmed| {
            answer(
                store.revoke_connection_checked(OWNER, connection_id, OWNER, confirmed),
                |outcome| revoke_outcome_response(state, connection_id, &outcome),
                revoke_failure,
            )
        },
    )
    .await
}

/// The name of one of the operator's connections, or its id when it has none
/// that can be read.
fn connection_name(store: &PlexusStore, connection_id: &str) -> String {
    store
        .connection(OWNER, connection_id)
        .ok()
        .flatten()
        .and_then(|connection| {
            let manifest = store.cached_manifest(&connection.app_key).ok();
            let vendor = manifest.as_ref().map(|manifest| manifest.name.as_str());
            store.connection_name_with_account(&connection, vendor).ok()
        })
        .unwrap_or_else(|| connection_id.to_owned())
}

/// The summary for an `allow` that covers every tool of a server's own list. Such
/// a tool that asks first still does, unless a setting names it, and the summary
/// says so. `None` for any other `allow`.
pub(super) fn allow_all_summary(store: &PlexusStore, params: &Value) -> Option<String> {
    let connection_id = params["connection_id"].as_str()?;
    if params["action_selector"] != "*" {
        return None;
    }
    let connection = store.connection(OWNER, connection_id).ok().flatten()?;
    let manifest = store.cached_manifest(&connection.app_key).ok()?;
    manifest.tools.as_ref()?;
    let name = connection_name(store, connection_id);
    Some(app_ops::allow_all_listed_tools_summary(&name))
}

fn configure_summary(
    store: &PlexusStore,
    connection_id: &str,
    stored: &Value,
    requested: &Value,
) -> String {
    let name = connection_name(store, connection_id);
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

/// Put one of the operator's watches under a project. The flows of that
/// project's Fonsos may then read its events without a grant, so naming
/// another project than the stored one needs the person.
async fn set_project(
    state: &Arc<ModuleState>,
    arguments: &serde_json::Map<String, Value>,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let (subscription_id, project_id) = match set_project_arguments(arguments) {
        Ok(arguments) => arguments,
        Err(refusal) => return Ok(refusal),
    };
    let store = state.store();
    let watch = match blocking_section(|| store.subscription(OWNER, subscription_id)) {
        Ok(watch) => watch,
        Err(error) => return Ok(set_project_failure(&error)),
    };
    // Only the write below decides whether to ask. This only spares a call
    // that won't ask the wait for the project's name.
    let wanted = project_id.map(str::trim).filter(|id| !id.is_empty());
    let stored = watch.as_ref().and_then(|watch| watch.project_id.as_deref());
    let name = match wanted.filter(|wanted| watch.is_some() && stored != Some(wanted)) {
        Some(id) => project_name(state, id).await,
        None => None,
    };
    ask_if_loosening(
        state,
        route,
        SET_PROJECT,
        |_| {
            let project = name.as_deref().or(wanted).unwrap_or_default();
            let project = operator_confirmation::label(project, 60, "with this id");
            let events = watch.as_ref().map_or_else(
                || format!("the watch {subscription_id}"),
                |watch| watch_name(store, watch),
            );
            fit(
                &format!("Let the Fonsos of the project {project} read the events of "),
                &events,
                "",
            )
        },
        |confirmed| {
            answer(
                store.set_subscription_project_checked(
                    OWNER,
                    subscription_id,
                    project_id,
                    confirmed,
                ),
                |found| set_project_reply(subscription_id, project_id, found),
                set_project_failure,
            )
        },
    )
    .await
}

/// The repository a watch polls, or what it polls on which connection.
fn watch_name(store: &PlexusStore, watch: &plexus_core::TriggerSubscription) -> String {
    let argument = |name: &str| watch.fixed_args.get(name).and_then(Value::as_str);
    match argument("owner").zip(argument("repo")) {
        Some((owner, repo)) => format!("{owner}/{repo}"),
        None => format!(
            "the {} watch on {}",
            watch.action,
            connection_name(store, &watch.connection_id)
        ),
    }
}

/// A project's name as Agents and Projects shows it with the Fonsos placed in
/// it, or `None` when it can't be read soon enough.
async fn project_name(state: &ModuleState, project_id: &str) -> Option<String> {
    use crate::catalog_consumer::{EntorhinalFleet, Fleet};

    #[cfg(test)]
    if let Some(fleet) = state.runtime.plugin_access_fleet.as_ref() {
        return named_in_fleet(&fleet.identity().await.ok()?, project_id);
    }
    let fleet = EntorhinalFleet(state.runtime.catalog_consumer_connection_file.as_deref());
    let listed = tokio::time::timeout(std::time::Duration::from_secs(2), fleet.identity());
    named_in_fleet(&listed.await.ok()?.ok()?, project_id)
}

fn named_in_fleet(fleet: &Value, project_id: &str) -> Option<String> {
    fleet["agents"]
        .as_array()?
        .iter()
        .map(|agent| &agent["project"])
        .find(|project| project["id"] == project_id)?["name"]
        .as_str()
        .filter(|name| !name.trim().is_empty())
        .map(str::to_owned)
}
