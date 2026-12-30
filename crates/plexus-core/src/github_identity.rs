//! Shared client for calls to prefrontal over subc. Production bot identity is
//! selected from Plexus's stored agent-to-GitHub-App bindings, not from remote
//! identity replies.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use subc_client_rs::CatalogEntry;

use crate::consent_card::Declared;

/// How long one reading of what a module declares may take.
const DECLARATIONS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Errors raised while carrying a prefrontal request over the subc route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefrontalRouteError {
    NotSent,
    Refused,
    OutcomeUnknown,
    Transport,
}

/// Why a call brought no usable reply, for a caller that has to tell a silent
/// module from one that answered with a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerFailure {
    /// The module was not reached, or did not answer in time.
    NoAnswer,
    /// It answered with an error, whose code is kept where the route has it,
    /// or with something that isn't JSON.
    Refused(Option<String>),
}

/// Narrow route seam used by the prefrontal adapter. Production code supplies
/// the subc peer; tests can exercise the operation shape without a daemon.
pub trait PrefrontalRoutePeer: Send + Sync {
    fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError>;

    /// [`Self::call`] that says whether the module answered at all.
    fn call_answered(&self, operation: &str, params: Value) -> Result<Value, AnswerFailure> {
        self.call(operation, params).map_err(|error| match error {
            PrefrontalRouteError::Refused => AnswerFailure::Refused(None),
            _ => AnswerFailure::NoAnswer,
        })
    }
}

/// Production route peer backed by the shared subc Rust client. Its long-lived
/// runtime owns the consumer's background I/O; calls hop through a helper
/// thread so this synchronous seam is safe from async module handlers.
pub struct SubcPrefrontalRoutePeer {
    consumer: Arc<subc_client_rs::SubcConsumer>,
    connection_file: PathBuf,
    target: subc_protocol::RouteTarget,
    identity: subc_protocol::BindIdentity,
    runtime: Option<Arc<tokio::runtime::Runtime>>,
    /// The deadline for one whole call; the subc client's default when unset.
    call_timeout: Option<std::time::Duration>,
    call_options: Option<subc_client_rs::CallOptions>,
}

/// How a [`SubcPrefrontalRoutePeer::call_module`] call failed.
#[derive(Debug, Clone, PartialEq)]
pub enum ModuleCallError {
    /// No answer: the route did not open in time, the send failed, or the
    /// reply never came or could not be read.
    NoAnswer,
    /// The daemon refused to open the route, or the module answered with an
    /// error frame.
    Refused {
        code: String,
        message: String,
        detail: Option<Value>,
    },
}

/// How one call over [`SubcPrefrontalRoutePeer`] failed.
#[derive(Debug)]
enum RouteCallFailure {
    NotSent,
    OutcomeUnknown,
    Transport,
    OpenRefused(subc_protocol::ErrorBody),
    Module(subc_protocol::ErrorBody),
}

impl Drop for SubcPrefrontalRoutePeer {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            if let Some(owned) = Arc::into_inner(runtime) {
                // Runtime shutdown can block, which is illegal if this source is
                // released by an async handler.
                owned.shutdown_background();
            }
        }
    }
}

impl SubcPrefrontalRoutePeer {
    /// Connect to a named module's management surface.
    pub fn connect(
        connection_file: &std::path::Path,
        module_id: impl Into<String>,
        identity: subc_protocol::BindIdentity,
    ) -> Result<Self, PrefrontalRouteError> {
        Self::connect_target(
            connection_file,
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: module_id.into(),
            },
            identity,
        )
    }

    /// Connect to an explicit route target, including an internal service.
    fn connect_target(
        connection_file: &std::path::Path,
        target: subc_protocol::RouteTarget,
        identity: subc_protocol::BindIdentity,
    ) -> Result<Self, PrefrontalRouteError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .on_thread_start(crate::thread_protection::protect_runtime_thread)
            .enable_all()
            .build()
            .map(Arc::new)
            .map_err(|_| PrefrontalRouteError::Transport)?;
        let consumer_connection_file = connection_file.to_path_buf();
        let connected = run_on(&runtime, async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                subc_client_rs::SubcConsumer::connect(
                    &consumer_connection_file,
                    subc_client_rs::ConsumerOptions::default(),
                ),
            )
            .await
            .map_err(|_| PrefrontalRouteError::NotSent)?
            .map_err(|_| PrefrontalRouteError::NotSent)
        });
        let consumer = match connected {
            Ok(consumer) => consumer,
            Err(error) => {
                if let Some(owned) = Arc::into_inner(runtime) {
                    owned.shutdown_background();
                }
                return Err(error);
            }
        };
        Ok(Self {
            runtime: Some(runtime),
            consumer: Arc::new(consumer),
            connection_file: connection_file.to_path_buf(),
            target,
            identity,
            call_timeout: None,
            call_options: None,
        })
    }

    /// Bound every call on this peer by `timeout` instead of the subc
    /// client's default.
    pub fn with_call_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.call_timeout = Some(timeout);
        self
    }

    /// Override the subc client's call options, including explicit module
    /// credentials. The daemon still checks which module is calling against
    /// the launch code it handed that module at start, so these options can't
    /// claim another module's identity.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_call_options(mut self, options: subc_client_rs::CallOptions) -> Self {
        self.call_options = Some(options);
        self
    }

    /// Preserve service refusal codes and details rather than flattening them to transport errors.
    pub fn call_service(
        &self,
        operation: &str,
        params: Value,
    ) -> Result<Value, subc_protocol::ErrorBody> {
        self.call_value(operation, params).map_err(service_error)
    }

    /// Call as the bound module without scope, under a caller's shorter deadline.
    pub fn call_service_with_timeout(
        &self,
        operation: &str,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value, subc_protocol::ErrorBody> {
        let timeout = self
            .call_timeout
            .map_or(timeout, |bound| bound.min(timeout));
        self.call_value_scoped(operation, params, None, Some(timeout))
            .map_err(service_error)
    }

    fn call_value(&self, operation: &str, params: Value) -> Result<Value, RouteCallFailure> {
        self.call_value_scoped(operation, params, None, self.call_timeout)
    }

    fn call_value_scoped(
        &self,
        operation: &str,
        params: Value,
        scope: Option<subc_protocol::scope::ScopeSelector>,
        timeout: Option<std::time::Duration>,
    ) -> Result<Value, RouteCallFailure> {
        let body = self.call_raw_at(self.target.clone(), operation, params, scope, timeout)?;
        serde_json::from_slice(&body).map_err(|_| RouteCallFailure::Transport)
    }

    /// Open a consumer connection with no fixed peer, for callers using
    /// [`Self::call_module`].
    pub fn connect_unbound(
        connection_file: &std::path::Path,
        identity: subc_protocol::BindIdentity,
    ) -> Result<Self, PrefrontalRouteError> {
        Self::connect_target(
            connection_file,
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: String::new(),
            },
            identity,
        )
    }

    /// Let the budget watcher discover and warm routes on this peer's existing
    /// connection so verdicts use the same bind identity without opening a second socket.
    pub(crate) fn budget_connection(
        &self,
    ) -> (
        &Arc<subc_client_rs::SubcConsumer>,
        &Path,
        &subc_protocol::BindIdentity,
        Option<&tokio::runtime::Handle>,
    ) {
        (
            &self.consumer,
            &self.connection_file,
            &self.identity,
            self.runtime.as_ref().map(|runtime| runtime.handle()),
        )
    }

    /// Call `operation` on `module_id`'s management surface over this
    /// connection, under `scope`'s stamp when one is given, within `timeout`.
    pub fn call_module(
        &self,
        module_id: &str,
        operation: &str,
        params: Value,
        scope: Option<&crate::scope::CallScope>,
        timeout: std::time::Duration,
    ) -> Result<Value, ModuleCallError> {
        let body = self.call_module_raw(module_id, operation, params, scope, timeout)?;
        serde_json::from_slice(&body).map_err(|_| ModuleCallError::NoAnswer)
    }

    /// Return the original reply body for callers with a shared wire decoder.
    pub(crate) fn call_module_raw(
        &self,
        module_id: &str,
        operation: &str,
        params: Value,
        scope: Option<&crate::scope::CallScope>,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, ModuleCallError> {
        let selector = match scope {
            Some(scope) => Some(subc_protocol::scope::ScopeSelector::new(
                crate::scope::parse_scope_owner(&scope.owner).ok_or(ModuleCallError::NoAnswer)?,
                scope.scope_ref.clone(),
                Some(scope.scope_epoch),
            )),
            None => None,
        };
        self.call_raw_at(
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: module_id.to_owned(),
            },
            operation,
            params,
            selector,
            Some(timeout),
        )
        .map_err(|failure| match failure {
            RouteCallFailure::OpenRefused(body) | RouteCallFailure::Module(body) => {
                ModuleCallError::Refused {
                    code: body.code,
                    message: body.message,
                    detail: body.detail,
                }
            }
            _ => ModuleCallError::NoAnswer,
        })
    }

    /// Call a module's tool-provider surface without a scope. Unlike
    /// [`Self::call_module`], the body uses the tool route's name/arguments
    /// envelope rather than the management route's method/params envelope.
    pub fn call_tool_module(
        &self,
        module_id: &str,
        operation: &str,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value, ModuleCallError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "name": operation,
            "arguments": params,
        }))
        .map_err(|_| ModuleCallError::NoAnswer)?;
        let consumer = Arc::clone(&self.consumer);
        let identity = self.identity.clone();
        let module_id = module_id.to_owned();
        let mut options = self.call_options.clone().unwrap_or_default();
        options.timeout = timeout;
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(ModuleCallError::NoAnswer);
        };
        let body = blocking_route_call(|| {
            run_on(runtime, async move {
                let answer = consumer
                    .call(
                        subc_protocol::RouteTarget::ToolProvider { module_id },
                        identity,
                        body,
                        options,
                    )
                    .await;
                Ok(answer.map_err(|error| {
                    if let Some(body) = error.route_open_refusal() {
                        return RouteCallFailure::OpenRefused(body.clone());
                    }
                    match error {
                        subc_client_rs::CallError::NotSent(_) => RouteCallFailure::NotSent,
                        subc_client_rs::CallError::Module(body) => RouteCallFailure::Module(body),
                        _ => RouteCallFailure::OutcomeUnknown,
                    }
                }))
            })
            .map_err(|_| RouteCallFailure::OutcomeUnknown)?
        })
        .map_err(|failure| match failure {
            RouteCallFailure::OpenRefused(body) | RouteCallFailure::Module(body) => {
                ModuleCallError::Refused {
                    code: body.code,
                    message: body.message,
                    detail: body.detail,
                }
            }
            _ => ModuleCallError::NoAnswer,
        })?;
        serde_json::from_slice(&body).map_err(|_| ModuleCallError::NoAnswer)
    }

    /// The daemon's module catalog for discovery, read within `timeout`.
    /// Absent entries are dropped and starting or restarting entries keep
    /// marks from their last running entry. Route authorization is independent.
    pub fn catalog_modules(&self, timeout: std::time::Duration) -> Result<Value, ModuleCallError> {
        self.catalog_for_discovery(timeout)
            .map(|catalog| catalog.modules)
    }

    /// Signal `changed` each time the daemon's list of modules may have changed, for example when a
    /// module stopped, came back or became ready. Several changes can bring one signal. A lost
    /// connection counts as a change, because nobody knows what was missed. Runs as long as this
    /// peer's runtime.
    pub fn signal_module_changes(&self, changed: Arc<tokio::sync::Notify>) {
        const RETRY: std::time::Duration = std::time::Duration::from_secs(2);
        let Some(runtime) = self.runtime.as_ref() else {
            return;
        };
        let consumer = Arc::clone(&self.consumer);
        runtime.spawn(async move {
            let mut is_first = true;
            loop {
                if let Ok(mut feed) = consumer.catalog_watch().await {
                    while let Ok(Some(_)) = feed.next().await {
                        // A new watch begins with the present state.
                        if !std::mem::take(&mut is_first) {
                            changed.notify_one();
                        }
                    }
                }
                tokio::time::sleep(RETRY).await;
            }
        });
    }

    /// What one module declares while it's present and verified, read without
    /// the rest of the daemon's catalog, which is half a megabyte. None when the
    /// daemon didn't answer or has no such entry.
    fn declared_by_module(
        &self,
        module_id: &str,
        timeout: std::time::Duration,
    ) -> Option<Vec<String>> {
        let consumer = Arc::clone(&self.consumer);
        let connection_file = self.connection_file.clone();
        let asked = module_id.to_owned();
        let runtime = self.runtime.as_ref()?;
        let entries = blocking_route_call(|| {
            run_on(runtime, async move {
                let reply = tokio::time::timeout(timeout, consumer.catalog_snapshot(Some(&asked)))
                    .await
                    .map_err(|_| PrefrontalRouteError::OutcomeUnknown)?
                    .map_err(|_| PrefrontalRouteError::NotSent)?;
                let mut entries = catalog_values(&reply.modules)?;
                crate::subc_catalog::project_one_for_discovery(
                    &connection_file,
                    &asked,
                    &mut entries,
                );
                Ok(Value::Array(entries))
            })
        });
        declared(&entries.ok()?, module_id)
    }

    pub(crate) fn catalog_for_discovery(
        &self,
        timeout: std::time::Duration,
    ) -> Result<DiscoveryCatalog, ModuleCallError> {
        let consumer = Arc::clone(&self.consumer);
        let connection_file = self.connection_file.clone();
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(ModuleCallError::NoAnswer);
        };
        blocking_route_call(|| {
            run_on(runtime, async move {
                read_catalog_for_discovery(&consumer, &connection_file, timeout).await
            })
        })
        .map_err(|_| ModuleCallError::NoAnswer)
    }

    fn call_raw_at(
        &self,
        target: subc_protocol::RouteTarget,
        operation: &str,
        params: Value,
        scope: Option<subc_protocol::scope::ScopeSelector>,
        timeout: Option<std::time::Duration>,
    ) -> Result<Vec<u8>, RouteCallFailure> {
        // Prefrontal's management surface follows the same route envelope as
        // claustrum: management operation under `method`, arguments under
        // `params`.
        let body = serde_json::to_vec(&serde_json::json!({
            "method": operation,
            "params": params,
        }))
        .map_err(|_| RouteCallFailure::Transport)?;
        let consumer = Arc::clone(&self.consumer);
        let identity = self.identity.clone();
        let mut options = self.call_options.clone().unwrap_or_default();
        if let Some(timeout) = timeout {
            options.timeout = timeout;
        }
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(RouteCallFailure::Transport);
        };

        // A route call waits on a helper thread and can release transport-owned
        // runtime state. Move that blocking wait off a Tokio worker whenever the
        // source is invoked by a module handler.
        blocking_route_call(|| {
            run_on(runtime, async move {
                let answer = match scope {
                    Some(scope) => {
                        let deadline = tokio::time::Instant::now() + options.timeout;
                        let route = consumer
                            .open_route_scoped(target, identity, scope, options.clone())
                            .await;
                        match route {
                            Ok(route) => {
                                options.timeout =
                                    deadline.saturating_duration_since(tokio::time::Instant::now());
                                consumer.request(&route, body, options).await
                            }
                            Err(error) => Err(error),
                        }
                    }
                    None => consumer.call(target, identity, body, options).await,
                };
                Ok(answer.map_err(|error| {
                    if let Some(body) = error.route_open_refusal() {
                        return RouteCallFailure::OpenRefused(body.clone());
                    }
                    match error {
                        subc_client_rs::CallError::NotSent(_) => RouteCallFailure::NotSent,
                        subc_client_rs::CallError::Module(body) => RouteCallFailure::Module(body),
                        _ => RouteCallFailure::OutcomeUnknown,
                    }
                }))
            })
            .map_err(|_| RouteCallFailure::OutcomeUnknown)?
        })
    }
}

pub(crate) struct DiscoveryCatalog {
    pub(crate) modules: Value,
    pub(crate) tracker_installed: bool,
}

/// Read a complete snapshot for discovery, including after a catalog watch
/// generation change. A failed read does not change the last observed marks.
async fn read_catalog_for_discovery(
    consumer: &subc_client_rs::SubcConsumer,
    connection_file: &Path,
    timeout: std::time::Duration,
) -> Result<DiscoveryCatalog, PrefrontalRouteError> {
    let list = tokio::time::timeout(timeout, consumer.catalog_list())
        .await
        .map_err(|_| PrefrontalRouteError::OutcomeUnknown)?
        .map_err(|_| PrefrontalRouteError::NotSent)?;
    // A Tracker that is stopped still receives usage reports when it returns.
    let tracker_installed = list
        .modules
        .iter()
        .any(|entry| entry.module_id == "astrocyte");
    let mut entries = catalog_values(&list.modules)?;
    crate::subc_catalog::project_for_discovery(connection_file, &mut entries);
    Ok(DiscoveryCatalog {
        modules: Value::Array(entries),
        tracker_installed,
    })
}

fn catalog_values(modules: &[CatalogEntry]) -> Result<Vec<Value>, PrefrontalRouteError> {
    modules
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|_| PrefrontalRouteError::Transport)
}

fn service_error(failure: RouteCallFailure) -> subc_protocol::ErrorBody {
    match failure {
        RouteCallFailure::OpenRefused(body) | RouteCallFailure::Module(body) => body,
        _ => subc_protocol::ErrorBody {
            code: "unavailable".into(),
            message: "route unavailable or timed out".into(),
            detail: None,
        },
    }
}

fn route_error(failure: RouteCallFailure) -> PrefrontalRouteError {
    match failure {
        RouteCallFailure::NotSent => PrefrontalRouteError::NotSent,
        RouteCallFailure::Transport => PrefrontalRouteError::Transport,
        RouteCallFailure::OutcomeUnknown => PrefrontalRouteError::OutcomeUnknown,
        RouteCallFailure::OpenRefused(_) | RouteCallFailure::Module(_) => {
            PrefrontalRouteError::Refused
        }
    }
}

impl PrefrontalRoutePeer for SubcPrefrontalRoutePeer {
    fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
        self.call_value(operation, params).map_err(route_error)
    }

    fn call_answered(&self, operation: &str, params: Value) -> Result<Value, AnswerFailure> {
        let body = self
            .call_raw_at(
                self.target.clone(),
                operation,
                params,
                None,
                self.call_timeout,
            )
            .map_err(|failure| match failure {
                RouteCallFailure::Module(body) => AnswerFailure::Refused(Some(body.code)),
                _ => AnswerFailure::NoAnswer,
            })?;
        serde_json::from_slice(&body).map_err(|_| AnswerFailure::Refused(None))
    }
}

/// Elicitation operations over the same route. Prefrontal core answers a
/// success as `{"result": value}` and a refusal as an error frame with an
/// `elicitation_*` code, which is kept so the caller can log and branch on it.
impl crate::consent_card::ElicitationRoute for SubcPrefrontalRoutePeer {
    fn supports_card_presence(&self) -> bool {
        self.module_provides("cingulate", crate::consent_card::CARD_PRESENCE_CAPABILITY)
    }

    fn supports_transient_preview(&self) -> bool {
        self.module_provides("cingulate", crate::consent_card::preview::CAPABILITY)
    }

    fn supports_transient_preview_once(&self) -> bool {
        self.module_provides("cingulate", crate::consent_card::email::CAPABILITY)
    }

    fn supports_option_presence(&self) -> bool {
        self.module_provides(
            "cingulate",
            crate::consent_card::email::OPTION_PRESENCE_CAPABILITY,
        )
    }

    /// Asked anew each time.
    fn declared_by(&self, module_id: &str) -> Declared {
        self.declared_by_module(module_id, DECLARATIONS_TIMEOUT)
            .map_or(Declared::Unread, Declared::Read)
    }

    fn module_provides(&self, module_id: &str, capability: &str) -> bool {
        self.declared_by_module(module_id, DECLARATIONS_TIMEOUT)
            .is_some_and(|declared| declared.iter().any(|known| known == capability))
    }

    fn call_unscoped(
        &self,
        operation: &str,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value, crate::consent_card::ElicitationCallError> {
        elicitation_result(self.call_value_scoped(operation, params, None, Some(timeout)))
    }
    fn call_scoped(
        &self,
        scope: &crate::scope::CallScope,
        operation: &str,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value, crate::consent_card::ElicitationCallError> {
        use crate::consent_card::ElicitationCallError;
        let owner =
            crate::scope::parse_scope_owner(&scope.owner).ok_or(ElicitationCallError::NotSent)?;
        let selector = subc_protocol::scope::ScopeSelector::new(
            owner,
            scope.scope_ref.clone(),
            Some(scope.scope_epoch),
        );
        elicitation_result(self.call_value_scoped(operation, params, Some(selector), Some(timeout)))
    }
}

/// What the entry of `module_id` declares. None without an entry that is
/// present and verified: nobody has declared anything then, not even nothing.
fn declared(modules: &Value, module_id: &str) -> Option<Vec<String>> {
    let entry = modules.as_array()?.iter().find(|entry| {
        CatalogEntry::deserialize(*entry).is_ok_and(|entry| entry.is_present())
            && entry["module_id"] == module_id
            && entry["nonce_verified"] == true
    })?;
    let provides = entry.pointer("/capabilities/provides");
    let capabilities = provides.and_then(Value::as_array).into_iter().flatten();
    Some(
        capabilities
            .filter_map(|capability| capability.as_str().map(str::to_owned))
            .collect(),
    )
}

fn elicitation_result(
    result: Result<Value, RouteCallFailure>,
) -> Result<Value, crate::consent_card::ElicitationCallError> {
    use crate::consent_card::ElicitationCallError;
    match result {
        Ok(mut reply) => Ok(reply.get_mut("result").map(Value::take).unwrap_or(reply)),
        Err(RouteCallFailure::OpenRefused(body) | RouteCallFailure::Module(body)) => {
            Err(ElicitationCallError::Refused {
                code: body.code,
                message: body.message,
            })
        }
        Err(RouteCallFailure::NotSent) => Err(ElicitationCallError::NotSent),
        Err(RouteCallFailure::OutcomeUnknown) => Err(ElicitationCallError::OutcomeUnknown),
        Err(RouteCallFailure::Transport) => Err(ElicitationCallError::Transport),
    }
}

/// Run a blocking route wait from whatever context the caller is in. On a
/// multi-thread Tokio worker the wait moves off the worker with
/// `block_in_place`. That call panics on a current-thread runtime, which has
/// no other worker to hand its tasks to, so there the wait simply blocks the
/// calling thread: the route future itself runs on the peer's own runtime
/// (see `run_on`), so nothing it needs is stuck behind this thread.
fn blocking_route_call<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// Run a route future on its connection-owning runtime without calling
/// `Runtime::block_on` from an async worker. The consumer's background tasks
/// stay on the runtime that created them; a bounded channel carries the result
/// back to the synchronous caller without creating another OS thread.
fn run_on<F, T>(
    runtime: &Arc<tokio::runtime::Runtime>,
    future: F,
) -> Result<T, PrefrontalRouteError>
where
    F: std::future::Future<Output = Result<T, PrefrontalRouteError>> + Send + 'static,
    T: Send + 'static,
{
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    runtime.spawn(async move {
        let _ = send.send(future.await);
    });
    receive
        .recv()
        .map_err(|_| PrefrontalRouteError::OutcomeUnknown)?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provides(modules: &Value, capability: &str) -> bool {
        declared(modules, "cingulate")
            .is_some_and(|declared| declared.contains(&capability.to_owned()))
    }

    fn cingulate_supports_card_presence(modules: &Value) -> bool {
        provides(modules, crate::consent_card::CARD_PRESENCE_CAPABILITY)
    }

    fn cingulate_supports_transient_preview(modules: &Value) -> bool {
        provides(modules, crate::consent_card::preview::CAPABILITY)
    }

    fn cingulate_supports_option_presence(modules: &Value) -> bool {
        provides(
            modules,
            crate::consent_card::email::OPTION_PRESENCE_CAPABILITY,
        )
    }

    fn refusal(code: &str) -> subc_protocol::ErrorBody {
        subc_protocol::ErrorBody {
            code: code.into(),
            message: "refused".into(),
            detail: None,
        }
    }

    #[test]
    fn service_errors_preserve_refusals_and_report_timeouts_as_unavailable() {
        let mut denied = refusal("denied");
        denied.detail = Some(serde_json::json!({"reason":"flow not approved"}));
        assert_eq!(
            service_error(RouteCallFailure::Module(denied.clone())),
            denied
        );
        let unknown = refusal("unknown_module");
        assert_eq!(
            service_error(RouteCallFailure::OpenRefused(unknown.clone())),
            unknown
        );
        assert_eq!(
            service_error(RouteCallFailure::OutcomeUnknown).code,
            "unavailable"
        );
    }

    #[test]
    fn module_route_refusal_is_not_an_unknown_outcome() {
        let error = route_error(RouteCallFailure::Module(subc_protocol::ErrorBody {
            code: "denied".into(),
            message: "refused".into(),
            detail: None,
        }));
        assert_eq!(
            format!("{error:?}"),
            "Refused",
            "a definite module refusal must not be reported as outcome unknown"
        );
    }

    #[test]
    fn catalog_entries_count_as_present_until_a_terminal_or_unknown_state() {
        let entry = |state: Value| {
            serde_json::json!({
                "module_id": "sample", "roles": [], "control_ops": [], "state": state
            })
        };
        let is_present =
            |entry: &Value| CatalogEntry::deserialize(entry).is_ok_and(|entry| entry.is_present());
        let mut without_state = entry(Value::Null);
        without_state.as_object_mut().unwrap().remove("state");
        assert!(is_present(&without_state));
        for state in ["running", "starting", "restarting"] {
            assert!(is_present(&entry(serde_json::json!(state))), "{state}");
        }
        for state in ["stopped", "failed", "disabled", "hibernating"] {
            assert!(!is_present(&entry(serde_json::json!(state))), "{state}");
        }
        // CatalogEntry decodes explicit `"state": null` into `None`, the same
        // value as an omitted `state`, and `CatalogEntry::is_present` treats
        // `None` as present because older daemons omit `state` and list only
        // connected modules. Plexus's old predicate treated `null` as absent.
        // Real daemons omit `state` (and typed entries serialize `None` with
        // the field omitted), so nothing live changes.
        assert!(is_present(&entry(Value::Null)));
        assert!(!is_present(&entry(serde_json::json!(1))));
    }

    #[test]
    fn a_stopped_cingulate_does_not_count_for_card_presence() {
        let entry = |state: Option<&str>| {
            let mut entry = serde_json::json!({
                "module_id": "cingulate",
                "roles": [],
                "control_ops": [],
                "nonce_verified": true,
                "capabilities": {"provides": ["consent-card-picks/v1"]},
            });
            if let Some(state) = state {
                entry["state"] = serde_json::json!(state);
            }
            entry
        };
        assert!(cingulate_supports_card_presence(&serde_json::json!([
            entry(None)
        ])));
        assert!(cingulate_supports_card_presence(&serde_json::json!([
            entry(Some("running"))
        ])));
        assert!(!cingulate_supports_card_presence(&serde_json::json!([
            entry(Some("stopped"))
        ])));
        assert!(!cingulate_supports_card_presence(&serde_json::json!([
            entry(Some("hibernating"))
        ])));
        assert!(!cingulate_supports_card_presence(&serde_json::json!([])));
    }

    #[test]
    fn transient_previews_need_a_running_verified_cingulate_that_advertises_them() {
        let entry = |state: Option<&str>, verified: bool, provides: &[&str]| {
            let mut entry = serde_json::json!({
                "module_id": "cingulate",
                "roles": [],
                "control_ops": [],
                "nonce_verified": verified,
                "capabilities": {"provides": provides},
            });
            if let Some(state) = state {
                entry["state"] = serde_json::json!(state);
            }
            entry
        };
        let advertised = ["consent-card-picks/v1", "transient-preview/v1"];
        let reads =
            |entry: Value| cingulate_supports_transient_preview(&serde_json::json!([entry]));
        assert!(reads(entry(None, true, &advertised)));
        assert!(reads(entry(Some("running"), true, &advertised)));
        assert!(!reads(entry(Some("stopped"), true, &advertised)));
        assert!(!reads(entry(Some("hibernating"), true, &advertised)));
        assert!(!reads(entry(None, false, &advertised)));
        assert!(!reads(entry(None, true, &["consent-card-picks/v1"])));
        assert!(!cingulate_supports_transient_preview(
            &serde_json::json!([])
        ));
        let mut other = entry(None, true, &advertised);
        other["module_id"] = serde_json::json!("hippocampus");
        assert!(!reads(other));
    }

    /// Both give no capability, but only the first says that there is none.
    #[test]
    fn an_entry_that_declares_nothing_is_not_a_missing_one() {
        let entry = |state: &str, verified: bool| {
            serde_json::json!([{
                "module_id": "cingulate", "roles": [], "control_ops": [],
                "nonce_verified": verified, "state": state,
            }])
        };
        assert_eq!(declared(&entry("running", true), "cingulate"), Some(vec![]));
        for unknown in [
            entry("running", false),
            entry("stopped", true),
            serde_json::json!([]),
        ] {
            assert_eq!(declared(&unknown, "cingulate"), None, "{unknown}");
        }
    }

    #[test]
    fn option_presence_needs_its_own_advertised_capability() {
        let reads = |state: &str, provides: &[&str]| {
            cingulate_supports_option_presence(&serde_json::json!([{
                "module_id": "cingulate",
                "roles": [],
                "control_ops": [],
                "nonce_verified": true,
                "state": state,
                "capabilities": {"provides": provides},
            }]))
        };
        assert!(reads("running", &["option-presence/v1"]));
        assert!(!reads("stopped", &["option-presence/v1"]));
        assert!(!reads(
            "running",
            &["consent-card-picks/v1", "transient-preview-once/v1"]
        ));
    }

    /// A route wait may be reached from a plain thread, a multi-thread Tokio
    /// worker or a current-thread runtime; it completes in each and never
    /// panics.
    #[test]
    fn a_blocking_route_wait_completes_on_every_runtime_flavor() {
        assert_eq!(blocking_route_call(|| 1), 1);
        let multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("multi-thread runtime");
        // Spawned, so the wait runs on one of the runtime's worker threads.
        let on_worker = multi.block_on(async {
            tokio::spawn(async { blocking_route_call(|| 2) })
                .await
                .expect("worker task")
        });
        assert_eq!(on_worker, 2);
        let current = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        assert_eq!(current.block_on(async { blocking_route_call(|| 3) }), 3);
    }
}
