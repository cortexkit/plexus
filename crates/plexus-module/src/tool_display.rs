//! Search tool views and best-effort transcript records.
//!
//! Views carry the pinned input schema so a display server can still authorize
//! a record after the tool leaves the current catalog. Detached writes capture
//! the query while the search runs and the outcome after it replies.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, Instant},
};

use cortexkit_role_tool_display::{
    schema::{validate_code, validate_plain_text, validate_record, validate_start},
    validate_write, DisplayKind, DisplayLimits, DisplayWrite, FieldKind, RecordSchema,
    DESCRIBE_GROUP, DISPLAY_TOO_LARGE, DISPLAY_WRITE, DISPLAY_WRITER_UNVERIFIED,
    DISPLAY_WRITE_CONFLICT, MAX_COMPLETION_BYTES, MAX_DETAIL_BYTES, MAX_RECORD_BYTES,
    TOOL_DISPLAY_CAPABILITY,
};
use cortexkit_role_tool_provider::{
    catalog::ToolVersion,
    errors,
    ops::ROLE_DESCRIBE,
    views::{
        Summary, SummaryCase, SummaryWhat, ViewEntry, ViewManifest, ViewTool, ViewsReply,
        ViewsRequest,
    },
};
use plexus_core::{
    github_identity::ModuleCallError, secret_input::redact_secret_shaped_words,
    SubcPrefrontalRoutePeer,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use subc_control::CatalogEntry;
use subc_protocol::manifest::ProviderRole;
use subc_protocol::{ErrorBody, Frame, Principal};

use crate::{
    manifest::{self, CODE_SEARCH_TOOL, WEB_SEARCH_TOOL},
    ModuleState, RouteBindings, DEFAULT_MODULE_ID,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_TTL: Duration = Duration::from_secs(60);
const QUERY_FIELD: &str = "query";
type DiscoveryResult = Result<Option<String>, ModuleCallError>;

/// Which correlation members a call without a usable `call_key` carried.
#[derive(Clone, Copy)]
struct PresentMembers {
    call_key: bool,
    schema_pin: bool,
    origin: bool,
}

fn log_skip(principal: Option<&Principal>, reason: &'static str) {
    log_skip_with_members(principal, reason, None);
}

fn log_skip_with_members(
    principal: Option<&Principal>,
    reason: &'static str,
    present: Option<PresentMembers>,
) {
    log_once(principal, reason, |principal| {
        tracing::info!(
            target: "wire",
            %principal,
            reason,
            has_call_key = present.map(|present| present.call_key),
            has_schema_pin = present.map(|present| present.schema_pin),
            has_origin = present.map(|present| present.origin),
            "search display write skipped"
        );
    });
}

fn log_once(principal: Option<&Principal>, outcome: &str, log: impl FnOnce(&str)) {
    // Attribute the event to the attested route principal, not the record's
    // runner, which can come from origin.
    static LOGGED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
    let principal = principal.map_or_else(|| "unbound".to_owned(), crate::principal::principal_key);
    let first = LOGGED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert((principal.clone(), outcome.to_owned()));
    if first {
        log(&principal);
    }
}

#[derive(Clone)]
struct DiscoveryEntry {
    outcome: DiscoveryResult,
    completed: Instant,
    cacheable: bool,
}

#[derive(Default)]
struct DiscoveryState {
    entry: Option<DiscoveryEntry>,
    reading: bool,
    generation: u64,
}

/// Shared display-server discovery for all search writers in one module runtime.
/// The mutex protects only this state; catalog I/O and condvar sleep happen
/// without it, so concurrent writers share one read without serializing writes.
#[derive(Default)]
pub(crate) struct DisplayDiscovery {
    state: Mutex<DiscoveryState>,
    completed: Condvar,
}

impl DisplayDiscovery {
    fn lock(&self) -> std::sync::MutexGuard<'_, DiscoveryState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn module(&self, peer: &dyn DisplayPeer) -> DiscoveryResult {
        let mut state = self.lock();
        loop {
            if state.reading {
                let waiting_for = state.generation;
                while state.reading {
                    state = self
                        .completed
                        .wait(state)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
                if state.generation != waiting_for {
                    return state
                        .entry
                        .as_ref()
                        .expect("a completed read records its outcome")
                        .outcome
                        .clone();
                }
                continue;
            }
            if let Some(entry) = state
                .entry
                .as_ref()
                .filter(|entry| entry.cacheable && entry.completed.elapsed() < DISCOVERY_TTL)
            {
                return entry.outcome.clone();
            }
            state.reading = true;
            break;
        }
        drop(state);

        let outcome = peer
            .catalog_modules(WRITE_TIMEOUT)
            .map(|modules| display_module(&modules));
        let mut state = self.lock();
        state.reading = false;
        state.generation = state.generation.wrapping_add(1);
        state.entry = Some(DiscoveryEntry {
            cacheable: outcome.is_ok(),
            outcome: outcome.clone(),
            completed: Instant::now(),
        });
        drop(state);
        self.completed.notify_all();
        outcome
    }

    fn invalidate(&self) {
        self.lock().entry = None;
    }
}

/// The unversioned pins the catalog served until the search tools declared a
/// version.
pub(crate) const WEB_SEARCH_PIN: &str =
    "tp1:web_search:bb1cb93661317195944ef73b2ab7ac7a7821c50340ad1907e95ab9655e6729e1:2";
pub(crate) const CODE_SEARCH_PIN: &str =
    "tp1:github_code_search:3679ba1a9176b57ac0b1d211c5c63a63f49cc87eec690a690d8777328c244a7f:2";

/// The version of the search tools when the current `template_revision` of their
/// views was first served. It is not simply today's version: a display server
/// ignores a view that differs from the one it kept only by a newer version,
/// even with a higher revision. Raise it together with the revision when the
/// record schema grows or a text in the argument schema changes, and together
/// with the first number of the tools' own version.
const SEARCH_VIEW_VERSION: ToolVersion = ToolVersion::new(1, 0, 0);

/// The unscoped catalog and tool-provider calls a display writer needs.
pub(crate) trait DisplayPeer: Send + Sync {
    fn catalog_modules(&self, timeout: Duration) -> Result<Value, ModuleCallError>;
    fn call_tool(
        &self,
        module_id: &str,
        operation: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ModuleCallError>;
}

impl DisplayPeer for SubcPrefrontalRoutePeer {
    fn catalog_modules(&self, timeout: Duration) -> Result<Value, ModuleCallError> {
        Self::catalog_modules(self, timeout)
    }

    fn call_tool(
        &self,
        module_id: &str,
        operation: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ModuleCallError> {
        self.call_tool_module(module_id, operation, params, timeout)
    }
}

pub(super) fn has_search_view(tool: &str) -> bool {
    matches!(tool, WEB_SEARCH_TOOL | CODE_SEARCH_TOOL)
}

fn search_definitions() -> Vec<subc_protocol::manifest::Tool> {
    manifest::build(DEFAULT_MODULE_ID)
        .provides
        .into_iter()
        .find_map(|role| match role {
            ProviderRole::ToolProvider { tools, .. } => Some(tools),
            _ => None,
        })
        .expect("plexus declares its tool provider")
        .into_iter()
        .filter(|tool| has_search_view(&tool.name))
        .collect()
}

fn search_views() -> &'static BTreeMap<String, ViewManifest> {
    static VIEWS: OnceLock<BTreeMap<String, ViewManifest>> = OnceLock::new();
    VIEWS.get_or_init(|| {
        search_definitions()
            .into_iter()
            .flat_map(|definition| {
                let (count, verb, now) = if definition.name == WEB_SEARCH_TOOL {
                    ("results", "Searched the web", "Searching the web")
                } else {
                    ("matches", "Searched code", "Searching code")
                };
                let mut fields = BTreeMap::from([
                    (count.to_owned(), FieldKind::Integer),
                    (QUERY_FIELD.to_owned(), FieldKind::Label),
                    ("refusal".to_owned(), FieldKind::Code),
                    ("retryable".to_owned(), FieldKind::Boolean),
                ]);
                if definition.name == WEB_SEARCH_TOOL {
                    fields.insert("provider".to_owned(), FieldKind::Code);
                }
                let schema = RecordSchema::new(format!("plexus.{}", definition.name), 2, fields);
                let mut case = SummaryCase::new(verb, now);
                case.kind = Some("read".into());
                case.what = Some(SummaryWhat::new(QUERY_FIELD, None));
                let summary = Summary::new(vec![case]);
                summary
                    .validate_for(&schema)
                    .expect("search summary fits record schema");
                // Both forms of the pin stand for this definition: chats from
                // before the tools had a version, and records of their calls,
                // name the unversioned one.
                [
                    ViewTool::new(&definition.name, definition.schema.clone(), 2),
                    ViewTool::new_versioned(
                        &definition.name,
                        definition.schema,
                        SEARCH_VIEW_VERSION,
                    ),
                ]
                .map(|tool| {
                    let pin = tool.schema_pin().expect("search schemas produce pins");
                    let view = ViewManifest::new(schema.clone(), Vec::new(), json!({}))
                        .with_template_revision(2)
                        .with_summary(summary.clone())
                        .with_tool(tool);
                    (pin, view)
                })
            })
            .collect()
    })
}

/// Serve `tool.views` on the provider route, including an explicit unknown for
/// every requested pin this provider has not served.
pub(crate) fn views_reply(arguments: &Map<String, Value>) -> Result<Value, ErrorBody> {
    let request: ViewsRequest = serde_json::from_value(Value::Object(arguments.clone()))
        .map_err(|error| errors::invalid_request("arguments", error.to_string()))?;
    request.validate()?;
    let known = search_views();
    let reply = ViewsReply::new(
        request
            .pins
            .iter()
            .map(|pin| {
                let entry = known
                    .get(pin)
                    .cloned()
                    .map(ViewEntry::Manifest)
                    .unwrap_or(ViewEntry::Unknown);
                (pin.clone(), entry)
            })
            .collect(),
    );
    reply.validate_writer_for(&request)?;
    serde_json::to_value(reply).map_err(|error| errors::invalid_request("views", error.to_string()))
}

/// Build the reply-derived fields of the record.
pub(crate) fn record_body(
    tool: &str,
    produced: &Value,
    served: &Value,
    duration: Duration,
) -> Map<String, Value> {
    let count_field = if tool == WEB_SEARCH_TOOL {
        "results"
    } else {
        "matches"
    };
    let result = produced.get("result");
    let produced_error = produced.get("error");
    let served_error = served.get("error");
    let error_code = served
        .get("errorCode")
        .and_then(Value::as_str)
        .or_else(|| served_error.and_then(|error| error["code"].as_str()))
        .or_else(|| produced_error.and_then(|error| error["code"].as_str()));
    let held =
        served.get("held").is_some_and(Value::is_object) || error_code == Some("access_pending");
    let failed = !held
        && (served.get("isError").and_then(Value::as_bool) == Some(true)
            || produced_error.is_some()
            || served_error.is_some());
    let partial = !held
        && !failed
        && result.is_some_and(|result| result["truncated"].as_bool() == Some(true));
    let outcome = if held {
        "held"
    } else if failed {
        "error"
    } else if partial {
        "partial"
    } else {
        "success"
    };

    let mut body = Map::new();
    body.insert(
        "durationMs".to_owned(),
        Value::from(duration.as_millis().min(i64::MAX as u128) as i64),
    );
    body.insert("outcome".to_owned(), Value::from(outcome));
    if let Some(count) = result
        .and_then(|result| result.get(count_field))
        .and_then(Value::as_array)
        .map(Vec::len)
    {
        body.insert(count_field.to_owned(), Value::from(count as i64));
    }
    if tool == WEB_SEARCH_TOOL {
        let rejected_provider = (error_code == Some("web_search_request_rejected"))
            .then(|| produced_error.and_then(|error| error.get("backend")))
            .flatten();
        if let Some(provider) = result
            .and_then(|result| result.get("backend"))
            .or(rejected_provider)
            .and_then(Value::as_str)
            .filter(|provider| validate_code(provider))
        {
            body.insert("provider".to_owned(), Value::from(provider));
        }
    }
    if failed {
        if let Some(code) = error_code.filter(|code| validate_code(code)) {
            body.insert("refusal".to_owned(), Value::from(code));
            let explicit = produced_error
                .and_then(|error| error.get("retryable"))
                .or_else(|| served_error.and_then(|error| error.get("retryable")))
                .and_then(Value::as_bool);
            let retryable = explicit.unwrap_or_else(|| {
                produced_error.is_some_and(|error| error.get("retry_after_ms").is_some())
                    || matches!(
                        code,
                        "backend_unavailable"
                            | "federated_liveness_unavailable"
                            | "internal_error"
                            | "module_warming"
                            | "request_deadline_exceeded"
                            | "resource_exhausted"
                            | "store_failure"
                    )
            });
            body.insert("retryable".to_owned(), Value::from(retryable));
        }
    }
    body
}

fn call_members(object: &Map<String, Value>) -> &Map<String, Value> {
    object
        .get("origin")
        .and_then(Value::as_object)
        .unwrap_or(object)
}

fn query_label(query: &str) -> Option<String> {
    const MAX_LABEL_SCALARS: usize = 200;

    // Redact before shortening so the cut cannot leave a partial credential.
    let (mut text, _) = redact_secret_shaped_words(query);
    let original_len = text.len();
    text.retain(|c| c.is_whitespace() || validate_plain_text(c.encode_utf8(&mut [0; 4]), 1));
    if text.len() != original_len {
        // Removing a character can expose a credential shape the first pass missed.
        text = redact_secret_shaped_words(&text).0;
    }
    let mut chars = text
        .split_whitespace()
        .flat_map(|word| std::iter::once(' ').chain(word.chars()))
        .skip(1);
    let mut label: String = chars.by_ref().take(MAX_LABEL_SCALARS).collect();
    if chars.next().is_some() {
        label.pop();
        label.push('…');
    }
    (!label.is_empty()).then_some(label)
}

fn write_for_call(
    object: &Map<String, Value>,
    attested_principal: &Principal,
    tool: &str,
    produced: &Value,
    served: &Value,
    duration: Duration,
) -> Option<DisplayWrite> {
    write_for_body(object, attested_principal, DisplayKind::Record, || {
        record_body(tool, produced, served, duration)
    })
}

fn write_for_body(
    object: &Map<String, Value>,
    attested_principal: &Principal,
    kind: DisplayKind,
    make_body: impl FnOnce() -> Map<String, Value>,
) -> Option<DisplayWrite> {
    let members = call_members(object);
    let Some(call_key) = members.get("call_key").filter(|value| !value.is_null()) else {
        log_skip_with_members(
            Some(attested_principal),
            "call_key_missing",
            Some(PresentMembers {
                call_key: object.contains_key("call_key"),
                schema_pin: object.contains_key("schema_pin"),
                origin: object.contains_key("origin"),
            }),
        );
        return None;
    };
    let log = |reason| log_skip(Some(attested_principal), reason);
    let Some(schema_pin) = members.get("schema_pin").filter(|value| !value.is_null()) else {
        log("schema_pin_missing");
        return None;
    };
    let Some(call_key) = call_key.as_str() else {
        log("call_key_not_a_string");
        return None;
    };
    let Some(schema_pin) = schema_pin.as_str() else {
        log("schema_pin_not_a_string");
        return None;
    };
    let runner = if object.get("origin").is_some_and(Value::is_object) {
        match members
            .get("carrier")
            .cloned()
            .and_then(|carrier| serde_json::from_value::<Principal>(carrier).ok())
        {
            Some(carrier) => carrier,
            None => {
                log("relay_origin_without_valid_carrier");
                return None;
            }
        }
    } else {
        attested_principal.clone()
    };
    let Some(view) = search_views().get(schema_pin) else {
        log("schema_pin_matches_no_served_view");
        return None;
    };
    let mut body = make_body();
    if let Some(label) = object
        .get("arguments")
        .and_then(|arguments| arguments.get(QUERY_FIELD))
        .and_then(Value::as_str)
        .and_then(query_label)
    {
        body.insert(QUERY_FIELD.to_owned(), Value::from(label));
    }
    if kind == DisplayKind::Start {
        if body.is_empty() || validate_start(&body, &view.record_schema).is_err() {
            return None;
        }
        return Some(DisplayWrite::new(runner, call_key, kind, schema_pin, body));
    }
    if validate_record(&body, &view.record_schema).is_err() {
        log("record_does_not_fit_view_schema");
        return None;
    }
    let write = DisplayWrite::new(runner, call_key, kind, schema_pin, body);
    let limits = DisplayLimits::new(
        MAX_RECORD_BYTES,
        MAX_DETAIL_BYTES,
        MAX_COMPLETION_BYTES,
        1_000,
    );
    if validate_write(&write, &limits).is_err() {
        log("record_does_not_fit_display_write_limits");
        return None;
    }
    Some(write)
}

/// A pending start is no longer eligible once the search handler returns or unwinds.
pub(super) struct SearchStart(Arc<AtomicBool>);

/// Project the stored query only into the display record, not the call's
/// actual arguments or anything returned to an unrecognized resume caller.
pub(super) fn with_reviewed_query(object: &Map<String, Value>, query: &str) -> Map<String, Value> {
    let mut display = object.clone();
    display.insert("arguments".to_owned(), json!({"query": query}));
    display
}

impl Drop for SearchStart {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) fn spawn_start(
    object: &Map<String, Value>,
    principal: &Principal,
    state: &ModuleState,
) -> Option<SearchStart> {
    let peer = state.runtime.display_peer.clone()?;
    let write = write_for_body(object, principal, DisplayKind::Start, Map::new)?;
    let discovery = Arc::clone(&state.runtime.display_discovery);
    let principal = principal.clone();
    let ended = Arc::new(AtomicBool::new(false));
    let running = SearchStart(Arc::clone(&ended));
    tokio::task::spawn_blocking(move || {
        write_start(peer.as_ref(), &discovery, &principal, write, &ended);
    });
    Some(running)
}

/// Start the record write without waiting for discovery, route opening or the
/// display server's answer. No error from this path reaches the search caller.
pub(crate) fn spawn_record(
    frame: &Frame,
    object: &Map<String, Value>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    produced: &Value,
    served: &Value,
    duration: Duration,
) {
    let principal = match route_bindings.binding(frame.header.channel, frame.header.epoch) {
        Ok(Some(binding)) => binding.principal,
        Ok(None) => {
            log_skip(None, "route_not_bound");
            return;
        }
        Err(_) => {
            log_skip(None, "route_binding_unreadable");
            return;
        }
    };
    let Some(tool) = object.get("name").and_then(Value::as_str) else {
        log_skip(Some(&principal), "tool_name_missing");
        return;
    };
    let Some(write) = write_for_call(object, &principal, tool, produced, served, duration) else {
        return;
    };
    let Some(peer) = state.runtime.display_peer.clone() else {
        log_skip(Some(&principal), "display_peer_not_configured");
        return;
    };
    let discovery = Arc::clone(&state.runtime.display_discovery);
    tokio::spawn(async move {
        let task_principal = principal.clone();
        let result = tokio::task::spawn_blocking(move || {
            write_record(peer.as_ref(), discovery.as_ref(), &task_principal, write)
        })
        .await;
        if result.is_err() {
            log_skip(Some(&principal), "display_writer_task_failed");
        }
    });
}

fn display_module(modules: &Value) -> Option<String> {
    let mut candidates = modules.as_array()?.iter().filter(|entry| {
        CatalogEntry::deserialize(*entry).is_ok_and(|entry| entry.is_present())
            && entry
                .pointer("/capabilities/provides")
                .and_then(Value::as_array)
                .is_some_and(|provides| {
                    provides
                        .iter()
                        .any(|value| value.as_str() == Some(TOOL_DISPLAY_CAPABILITY))
                })
    });
    let first = candidates.next()?.get("module_id")?.as_str()?.to_owned();
    if candidates.next().is_some() {
        return None;
    }
    Some(first)
}

fn log_write_reply(principal: &Principal, reply: &Value) {
    let result = reply.get("result");
    if result.and_then(Value::as_str) == Some("stored") {
        return;
    }
    // Both labels are the display server's text, so neither is a code of ours.
    let refusal = reply
        .pointer("/error/code")
        .or_else(|| reply.get("code"))
        .and_then(Value::as_str)
        .map(reply_label);
    let result = refusal.is_none().then(|| match result {
        Some(Value::String(value)) => reply_label(value),
        Some(Value::Number(value)) => value.to_string(),
        Some(Value::Bool(value)) => value.to_string(),
        Some(Value::Null) => "null".into(),
        Some(Value::Object(_)) => "<object>".into(),
        Some(Value::Array(_)) => "<array>".into(),
        None => "<missing>".into(),
    });
    let outcome = format!("{refusal:?} {result:?}");
    log_once(Some(principal), &outcome, |principal| {
        tracing::info!(
            target: "wire",
            %principal,
            refusal_code = refusal,
            result,
            "search display write unexpected reply"
        );
    });
}

fn reply_label(value: &str) -> String {
    // Success dispositions and error codes are short identifiers, not free
    // text. Do not copy arbitrary response strings into the module log.
    if validate_code(value) && !redact_secret_shaped_words(value).1 {
        value.to_owned()
    } else {
        "<redacted>".into()
    }
}

fn write_record(
    peer: &dyn DisplayPeer,
    discovery: &DisplayDiscovery,
    principal: &Principal,
    write: DisplayWrite,
) {
    if let Some(module) = discover_module(peer, discovery, principal) {
        send_write(peer, discovery, principal, &module, write, None);
    }
}

fn write_start(
    peer: &dyn DisplayPeer,
    discovery: &DisplayDiscovery,
    principal: &Principal,
    write: DisplayWrite,
    ended: &AtomicBool,
) {
    if ended.load(Ordering::Acquire) {
        return;
    }
    let Some(module) = discover_module(peer, discovery, principal) else {
        return;
    };
    if ended.load(Ordering::Acquire) {
        return;
    }
    let Ok(mut describe) = peer.call_tool(&module, ROLE_DESCRIBE, json!({}), WRITE_TIMEOUT) else {
        return;
    };
    let Some(group) = describe
        .as_object_mut()
        .and_then(|body| body.remove(DESCRIBE_GROUP))
    else {
        return;
    };
    let Ok(limits) = serde_json::from_value::<DisplayLimits>(group) else {
        return;
    };
    if limits.validate().is_ok() && validate_write(&write, &limits).is_ok() {
        send_write(peer, discovery, principal, &module, write, Some(ended));
    }
}

fn discover_module(
    peer: &dyn DisplayPeer,
    discovery: &DisplayDiscovery,
    principal: &Principal,
) -> Option<String> {
    let log = |reason| log_skip(Some(principal), reason);
    match discovery.module(peer) {
        Ok(Some(module)) => Some(module),
        Ok(None) => {
            log("no_single_tool_display_module");
            None
        }
        Err(_) => {
            log("module_catalog_unavailable");
            None
        }
    }
}

fn send_write(
    peer: &dyn DisplayPeer,
    discovery: &DisplayDiscovery,
    principal: &Principal,
    module: &str,
    write: DisplayWrite,
    ended: Option<&AtomicBool>,
) {
    let log = |reason| log_skip(Some(principal), reason);
    let params = match serde_json::to_value(write) {
        Ok(params) => params,
        Err(_) => {
            log("display_write_parameters_not_encodable");
            return;
        }
    };
    // Discovery or role.describe may outlast the search. Once a write has
    // begun, its arrival can race the end record, which readers prefer.
    if ended.is_some_and(|ended| ended.load(Ordering::Acquire)) {
        return;
    }
    let result = peer.call_tool(module, DISPLAY_WRITE, params, WRITE_TIMEOUT);
    if matches!(
        &result,
        Err(ModuleCallError::Refused { code, .. })
            if matches!(
                code.as_str(),
                subc_protocol::error_codes::UNKNOWN_MODULE
                    | subc_protocol::error_codes::TARGET_UNAVAILABLE
                    | subc_protocol::error_codes::MODULE_WARMING
                    | subc_protocol::error_codes::MODULE_RELOADING
                    | subc_protocol::error_codes::MODULE_REMOVED
            )
    ) {
        discovery.invalidate();
    }
    match result {
        Ok(reply) => log_write_reply(principal, &reply),
        Err(ModuleCallError::Refused { code, .. }) => log(match code.as_str() {
            DISPLAY_WRITE_CONFLICT => "different_body_already_stored",
            subc_protocol::error_codes::UNKNOWN_MODULE => "display_module_unknown",
            subc_protocol::error_codes::TARGET_UNAVAILABLE => "display_route_unavailable",
            subc_protocol::error_codes::MODULE_WARMING => "display_module_warming",
            subc_protocol::error_codes::MODULE_RELOADING => "display_module_reloading",
            subc_protocol::error_codes::MODULE_REMOVED => "display_module_removed",
            DISPLAY_WRITER_UNVERIFIED => "display_writer_unverified",
            DISPLAY_TOO_LARGE => "display_server_refused_record_size",
            "invalid_params" => "display_server_refused_write_parameters",
            _ => "display_server_refused_write",
        }),
        Err(ModuleCallError::NoAnswer) => {
            log("display_server_did_not_answer");
        }
    }
}

#[cfg(test)]
#[path = "tool_display_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;
    use tokio::sync::mpsc;

    #[derive(Debug)]
    pub(crate) enum Event {
        Catalog,
        Write {
            module_id: String,
            operation: String,
            params: Value,
        },
        Finished,
    }

    enum Behavior {
        Reply(Value),
        Refused(String),
        Block(std::sync::mpsc::Receiver<()>),
    }

    enum CatalogBehavior {
        Reply,
        Block(std::sync::mpsc::Receiver<()>),
    }

    pub(crate) struct Stub {
        modules: Value,
        events: mpsc::UnboundedSender<Event>,
        behavior: Mutex<Behavior>,
        catalog_behavior: Mutex<CatalogBehavior>,
        limits: Mutex<DisplayLimits>,
    }

    pub(crate) fn display_catalog(module_ids: &[&str]) -> Value {
        Value::Array(
            module_ids
                .iter()
                .map(|module_id| {
                    json!({
                        "module_id": module_id,
                        "roles": [],
                        "control_ops": [],
                        "state": "running",
                        "capabilities": {"provides": [TOOL_DISPLAY_CAPABILITY]}
                    })
                })
                .collect(),
        )
    }

    pub(crate) fn stub(modules: Value) -> (Arc<Stub>, mpsc::UnboundedReceiver<Event>) {
        let (events, receiver) = mpsc::unbounded_channel();
        (
            Arc::new(Stub {
                modules,
                events,
                behavior: Mutex::new(Behavior::Reply(json!({"result":"stored"}))),
                catalog_behavior: Mutex::new(CatalogBehavior::Reply),
                limits: Mutex::new(DisplayLimits::new(
                    MAX_RECORD_BYTES,
                    MAX_DETAIL_BYTES,
                    MAX_COMPLETION_BYTES,
                    1_000,
                )),
            }),
            receiver,
        )
    }

    impl Stub {
        pub(crate) fn serve_starts(&self, max_record_bytes: u64) {
            let mut limits = self.limits.lock().unwrap();
            limits.start = true;
            limits.max_record_bytes = max_record_bytes;
        }

        pub(crate) fn block_catalogs(&self) -> std::sync::mpsc::Sender<()> {
            let (release, wait) = std::sync::mpsc::channel();
            *self.catalog_behavior.lock().unwrap() = CatalogBehavior::Block(wait);
            release
        }

        pub(crate) fn block_writes(&self) -> std::sync::mpsc::Sender<()> {
            let (release, wait) = std::sync::mpsc::channel();
            *self.behavior.lock().unwrap() = Behavior::Block(wait);
            release
        }

        #[allow(dead_code)]
        pub(crate) fn refuse_writes(&self, code: &str) {
            *self.behavior.lock().unwrap() = Behavior::Refused(code.to_owned());
        }

        pub(crate) fn reply_to_writes(&self, reply: Value) {
            *self.behavior.lock().unwrap() = Behavior::Reply(reply);
        }
    }

    impl DisplayPeer for Stub {
        fn catalog_modules(&self, _timeout: Duration) -> Result<Value, ModuleCallError> {
            let _ = self.events.send(Event::Catalog);
            if let CatalogBehavior::Block(release) = &*self.catalog_behavior.lock().unwrap() {
                let _ = release.recv_timeout(crate::bounded::HANG_GUARD);
            }
            Ok(self.modules.clone())
        }

        fn call_tool(
            &self,
            module_id: &str,
            operation: &str,
            params: Value,
            _timeout: Duration,
        ) -> Result<Value, ModuleCallError> {
            if operation == cortexkit_role_tool_provider::ops::ROLE_DESCRIBE {
                return Ok(json!({"tool_display": &*self.limits.lock().unwrap()}));
            }
            let _ = self.events.send(Event::Write {
                module_id: module_id.to_owned(),
                operation: operation.to_owned(),
                params,
            });
            let behavior = self.behavior.lock().unwrap();
            let result = match &*behavior {
                Behavior::Reply(reply) => Ok(reply.clone()),
                Behavior::Refused(code) => Err(ModuleCallError::Refused {
                    code: code.clone(),
                    message: "display refused the record".to_owned(),
                    detail: None,
                }),
                Behavior::Block(release) => {
                    let _ = release.recv_timeout(crate::bounded::HANG_GUARD);
                    Ok(json!({"result":"stored"}))
                }
            };
            let _ = self.events.send(Event::Finished);
            result
        }
    }

    fn sample_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/plexus-tool-views-v2.1")
    }

    fn regenerate_sample(filename: &str, bytes: &[u8]) -> bool {
        if std::env::var("PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES_V2_1").as_deref() != Ok("1") {
            return false;
        }
        let directory = sample_dir();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(filename), bytes).unwrap();
        true
    }

    pub(crate) fn check_live_bytes(filename: &str, bytes: &[u8]) {
        if !regenerate_sample(filename, bytes) {
            assert_eq!(
                bytes,
                std::fs::read(sample_dir().join(filename)).unwrap(),
                "{filename}"
            );
        }
    }

    fn compare_record(filename: &str, actual: &Value) {
        let bytes =
            std::fs::read(sample_dir().join(filename)).expect("read committed display sample");
        let mut expected: Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(duration) = actual.pointer("/body/durationMs").and_then(Value::as_i64) {
            assert!(duration >= 0);
            expected["body"]["durationMs"] = Value::from(duration);
        }
        assert_eq!(actual, &expected, "{filename}");
    }

    pub(crate) fn check_sample(filename: &str, actual: &Value) {
        assert_eq!(actual["kind"], "record");
        check_live_record(filename, actual);
    }

    pub(crate) fn check_live_record(filename: &str, actual: &Value) {
        let write: DisplayWrite = serde_json::from_value(actual.clone()).unwrap();
        let mut limits = DisplayLimits::new(
            MAX_RECORD_BYTES,
            MAX_DETAIL_BYTES,
            MAX_COMPLETION_BYTES,
            1_000,
        );
        limits.start = true;
        validate_write(&write, &limits).unwrap();
        let schema = &search_views()[&write.schema_pin].record_schema;
        if write.kind == DisplayKind::Start {
            validate_start(&write.body, schema).unwrap();
        } else {
            assert_eq!(write.kind, DisplayKind::Record);
            validate_record(&write.body, schema).unwrap();
        }
        for field in ["repo", "path", "language", "include_domains"] {
            assert!(!write.body.contains_key(field));
        }
        if !regenerate_sample(filename, &serde_json::to_vec(actual).unwrap()) {
            compare_record(filename, actual);
        }
    }
}
