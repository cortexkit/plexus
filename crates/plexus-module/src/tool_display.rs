//! Search tool views and best-effort transcript records.
//!
//! Views carry the pinned input schema so a display server can still authorize
//! a record after the tool leaves the current catalog. Writes run only after the
//! search has produced its reply, on a detached task with their own deadlines.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, Instant},
};

use cortexkit_role_tool_display::{
    schema::{validate_code, validate_plain_text, validate_record},
    validate_write, DisplayKind, DisplayLimits, DisplayWrite, FieldKind, RecordSchema,
    DISPLAY_TOO_LARGE, DISPLAY_WRITE, DISPLAY_WRITER_UNVERIFIED, DISPLAY_WRITE_CONFLICT,
    MAX_COMPLETION_BYTES, MAX_DETAIL_BYTES, MAX_RECORD_BYTES, TOOL_DISPLAY_CAPABILITY,
};
use cortexkit_role_tool_provider::{
    errors,
    views::{ViewEntry, ViewManifest, ViewTool, ViewsReply, ViewsRequest},
};
use plexus_core::{
    github_identity::{catalog_entry_present, ModuleCallError},
    secret_input::redact_secret_shaped_words,
    SubcPrefrontalRoutePeer,
};
use serde_json::{json, Map, Value};
use subc_protocol::manifest::ProviderRole;
use subc_protocol::{ErrorBody, Frame, Principal};

use crate::{
    manifest::{self, CODE_SEARCH_TOOL, WEB_SEARCH_TOOL},
    ModuleState, RouteBindings, DEFAULT_MODULE_ID,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_TTL: Duration = Duration::from_secs(60);
type DiscoveryResult = Result<Option<String>, ModuleCallError>;

fn log_skip(principal: Option<&Principal>, reason: &'static str) {
    log_skip_with_details(principal, reason, format_args!(""));
}

fn log_skip_with_details(
    principal: Option<&Principal>,
    reason: &'static str,
    details: std::fmt::Arguments<'_>,
) {
    log_once(principal, reason, |principal| {
        plexus_core::diag!(info wire: "search display write skipped: principal={principal} reason={reason}{details}");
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
#[cfg(test)]
pub(crate) const WEB_SEARCH_PIN: &str =
    "tp1:web_search:9c6179e29664abe50038a65ecaf48cdd29f97f2b55c5f3f3a8a19ea5c86fcd51:2";
#[cfg(test)]
pub(crate) const CODE_SEARCH_PIN: &str =
    "tp1:code_search:3679ba1a9176b57ac0b1d211c5c63a63f49cc87eec690a690d8777328c244a7f:2";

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
            .map(|definition| {
                let count = if definition.name == WEB_SEARCH_TOOL {
                    "results"
                } else {
                    "matches"
                };
                let mut fields = BTreeMap::from([
                    (count.to_owned(), FieldKind::Integer),
                    ("query".to_owned(), FieldKind::Label),
                    ("refusal".to_owned(), FieldKind::Code),
                    ("retryable".to_owned(), FieldKind::Boolean),
                ]);
                if definition.name == WEB_SEARCH_TOOL {
                    fields.insert("provider".to_owned(), FieldKind::Code);
                }
                let schema = RecordSchema::new(format!("plexus.{}", definition.name), 2, fields);
                let view = ViewManifest::new(schema, Vec::new(), json!({}))
                    .with_template_revision(1)
                    .with_tool(ViewTool::new(&definition.name, definition.schema, 2));
                let pin = view
                    .tool
                    .as_ref()
                    .expect("search views carry their tool")
                    .schema_pin()
                    .expect("search schemas produce pins");
                (pin, view)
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
    let members = call_members(object);
    let Some(call_key) = members.get("call_key").filter(|value| !value.is_null()) else {
        log_skip_with_details(
            Some(attested_principal),
            "call_key is missing",
            format_args!(
                " call_key_present={} schema_pin_present={} origin_present={}",
                object.contains_key("call_key"),
                object.contains_key("schema_pin"),
                object.contains_key("origin"),
            ),
        );
        return None;
    };
    let log = |reason| log_skip(Some(attested_principal), reason);
    let Some(schema_pin) = members.get("schema_pin").filter(|value| !value.is_null()) else {
        log("schema_pin is missing");
        return None;
    };
    let Some(call_key) = call_key.as_str() else {
        log("call_key is not a string");
        return None;
    };
    let Some(schema_pin) = schema_pin.as_str() else {
        log("schema_pin is not a string");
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
                log("relay origin has no valid carrier");
                return None;
            }
        }
    } else {
        attested_principal.clone()
    };
    let Some(view) = search_views().get(schema_pin) else {
        log("no served search view matches the schema pin");
        return None;
    };
    let mut body = record_body(tool, produced, served, duration);
    if let Some(label) = object
        .get("arguments")
        .and_then(|arguments| arguments.get("query"))
        .and_then(Value::as_str)
        .and_then(query_label)
    {
        body.insert("query".to_owned(), Value::from(label));
    }
    if validate_record(&body, &view.record_schema).is_err() {
        log("record does not fit its view schema");
        return None;
    }
    let write = DisplayWrite::new(runner, call_key, DisplayKind::Record, schema_pin, body);
    let limits = DisplayLimits::new(
        MAX_RECORD_BYTES,
        MAX_DETAIL_BYTES,
        MAX_COMPLETION_BYTES,
        1_000,
    );
    if validate_write(&write, &limits).is_err() {
        log("record does not fit display.write parameters or limits");
        return None;
    }
    Some(write)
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
            log_skip(None, "the call's route is not bound");
            return;
        }
        Err(_) => {
            log_skip(None, "the call's route binding could not be read");
            return;
        }
    };
    let Some(tool) = object.get("name").and_then(Value::as_str) else {
        log_skip(Some(&principal), "the search call has no tool name");
        return;
    };
    let Some(write) = write_for_call(object, &principal, tool, produced, served, duration) else {
        return;
    };
    let Some(peer) = state.runtime.display_peer.clone() else {
        log_skip(Some(&principal), "no display peer was configured");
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
            log_skip(Some(&principal), "the display writer task failed");
        }
    });
}

fn display_module(modules: &Value) -> Option<String> {
    let mut candidates = modules.as_array()?.iter().filter(|entry| {
        catalog_entry_present(entry)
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
    let outcome = if let Some(code) = reply
        .pointer("/error/code")
        .or_else(|| reply.get("code"))
        .and_then(Value::as_str)
    {
        format!("error_code={}", reply_label(code))
    } else {
        let label = match result {
            Some(Value::String(value)) => reply_label(value),
            Some(Value::Number(value)) => value.to_string(),
            Some(Value::Bool(value)) => value.to_string(),
            Some(Value::Null) => "null".into(),
            Some(Value::Object(_)) => "<object>".into(),
            Some(Value::Array(_)) => "<array>".into(),
            None => "<missing>".into(),
        };
        format!("result={label}")
    };
    log_once(Some(principal), &outcome, |principal| {
        plexus_core::diag!(info wire: "search display write unexpected reply: principal={principal} {outcome}");
    });
}

fn reply_label(value: &str) -> String {
    // Success dispositions and error codes are short identifiers, not free
    // text. Do not copy arbitrary response strings into the module log.
    if validate_code(value) && !redact_secret_shaped_words(value).1 {
        format!("{value:?}")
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
    let log = |reason| log_skip(Some(principal), reason);
    let module = match discovery.module(peer) {
        Ok(module) => module,
        Err(_) => {
            log("module catalog unavailable");
            return;
        }
    };
    let Some(module) = module else {
        log("no single tool-display module");
        return;
    };
    let params = match serde_json::to_value(write) {
        Ok(params) => params,
        Err(_) => {
            log("display.write parameters could not be encoded");
            return;
        }
    };
    let result = peer.call_tool(&module, DISPLAY_WRITE, params, WRITE_TIMEOUT);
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
            DISPLAY_WRITE_CONFLICT => "a different body is already stored",
            subc_protocol::error_codes::UNKNOWN_MODULE => "display module is unknown",
            subc_protocol::error_codes::TARGET_UNAVAILABLE => "display route is unavailable",
            subc_protocol::error_codes::MODULE_WARMING => "display module is warming",
            subc_protocol::error_codes::MODULE_RELOADING => "display module is reloading",
            subc_protocol::error_codes::MODULE_REMOVED => "display module was removed",
            DISPLAY_WRITER_UNVERIFIED => "display writer was not verified",
            DISPLAY_TOO_LARGE => "display server refused the record size",
            "invalid_params" => "display server refused the write parameters",
            _ => "display server refused the write",
        }),
        Err(ModuleCallError::NoAnswer) => {
            log("display server did not answer");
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
    }

    pub(crate) fn display_catalog(module_ids: &[&str]) -> Value {
        Value::Array(
            module_ids
                .iter()
                .map(|module_id| {
                    json!({
                        "module_id": module_id,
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
            }),
            receiver,
        )
    }

    impl Stub {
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
                let _ = release.recv_timeout(Duration::from_secs(10));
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
                    let _ = release.recv_timeout(Duration::from_secs(10));
                    Ok(json!({"result":"stored"}))
                }
            };
            let _ = self.events.send(Event::Finished);
            result
        }
    }

    pub(crate) fn check_sample(filename: &str, actual: &Value) {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/plexus-tool-views-v1");
        if std::env::var("PLEXUS_REGENERATE_TOOL_VIEW_SAMPLES").as_deref() == Ok("1") {
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join(filename),
                serde_json::to_vec(actual).unwrap(),
            )
            .unwrap();
            return;
        }

        let mut expected: Value = serde_json::from_slice(
            &std::fs::read(directory.join(filename)).expect("read committed display sample"),
        )
        .unwrap();
        if let Some(duration) = actual.pointer("/body/durationMs").and_then(Value::as_i64) {
            assert!(duration >= 0);
            expected["body"]["durationMs"] = Value::from(duration);
        }
        assert_eq!(actual, &expected, "{filename}");

        if filename == "views.reply.json" {
            let reply: ViewsReply = serde_json::from_value(actual.clone()).unwrap();
            let request = ViewsRequest::new(reply.views.keys().cloned().collect());
            reply.validate_writer_for(&request).unwrap();
        } else {
            let write: DisplayWrite = serde_json::from_value(actual.clone()).unwrap();
            assert_eq!(write.kind, DisplayKind::Record);
            let limits = DisplayLimits::new(
                MAX_RECORD_BYTES,
                MAX_DETAIL_BYTES,
                MAX_COMPLETION_BYTES,
                1_000,
            );
            validate_write(&write, &limits).unwrap();
            validate_record(
                &write.body,
                &search_views()[&write.schema_pin].record_schema,
            )
            .unwrap();
            for field in ["repo", "path", "language", "include_domains"] {
                assert!(!write.body.contains_key(field));
            }
        }
    }
}
