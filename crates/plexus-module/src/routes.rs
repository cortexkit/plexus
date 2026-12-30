//! Route bindings, admission and daemon-stamped scope and relay-origin handling.

use super::*;
use plexus_core::storage::history_reports::{PressDevice, PressPlace};

/// One accepted route bind: the principal the daemon stamped, and the daemon
/// scope the route was opened under when the bind carried one.
#[derive(Clone)]
pub(super) struct RouteBinding {
    pub(super) admission: Arc<tokio::sync::Semaphore>,
    pub(super) principal: Principal,
    pub(super) scope: Option<CallScope>,
    pub(super) mode: CallMode,
    /// The daemon's run ID, kept separately from ordinary scope authority.
    pub(super) run_id: Option<String>,
    /// Bind-scoped format support, not authority or a per-call option.
    pub(super) reads_tool_result_v1: bool,
    pub(super) held_reply_v1: bool,
    /// The Fonso that the daemon says this worker serves. Kept apart from the
    /// scope's own agent because it grants no authority to act as that Fonso.
    /// It selects the bot, budget and repositories for GitHub reads and
    /// carries the Fonso's Gmail restriction onto the worker's calls.
    pub(super) on_behalf_of_agent: Option<String>,
    pub(super) budget_attribution: Option<plexus_core::web_search::budget::Attribution>,
    pub(super) federated_caller: Option<plexus_core::federated::FederatedCaller>,
    pub(super) phone_route: bool,
    /// The paired phone or computer whose app opened this route.
    device: Option<PressDevice>,
    pub(super) peer_build: Option<String>,
    pub(super) connections_app: bool,
    pub(super) mail_management: bool,
    pub(super) agent_data: bool,
    /// Connected Devices' own route for signed permission records. It serves
    /// those three operations and nothing else.
    pub(super) fleet_guard: bool,
}

impl RouteBinding {
    /// Where a person presses who uses this route, for the history of their permissions.
    /// `None` for the services: their call doesn't show a person's press.
    pub(super) fn press_place(&self) -> Option<PressPlace> {
        if self.phone_route {
            Some(PressPlace::Phone(self.device))
        } else if self.principal == Principal::Direct {
            Some(PressPlace::ThisComputer)
        } else if self.connections_app && federated::is_callosum(Some(&self.principal)) {
            Some(PressPlace::PairedComputer(self.device))
        } else {
            None
        }
    }
}

// Held approval calls live for up to 110 seconds and share this budget with
// bursty searches. Blocking jobs have a separate, smaller budget: waiting
// requests do not occupy blocking threads, and controls acquire neither permit.
pub(super) const MAX_IN_FLIGHT_REQUESTS: usize = 256;
pub(super) const MAX_BLOCKING_REQUESTS: usize = 32;
// One caller may retain a quarter of admission, leaving room for other modules.
pub(super) const MAX_PRINCIPAL_REQUESTS: usize = 64;
// A quiet route still carries authority; bound retention instead of expiring it.
pub(super) const MAX_ROUTE_BINDINGS: usize = 4096;

#[derive(Clone)]
pub struct RouteBindings {
    pub(super) control_replies: Arc<PendingControlReplies>,
    pub(super) inner: Arc<RwLock<HashMap<(u16, u32), RouteBinding>>>,
    pub(super) in_flight: Arc<tokio::sync::Semaphore>,
    pub(super) blocking: Arc<tokio::sync::Semaphore>,
    pub(super) connections_watches: Arc<connections_app::Watches>,
    pub(super) search_waits: Arc<request_execution::SearchWaits>,
    last_capacity_warning: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    principals: Arc<std::sync::Mutex<HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>>>,
}

impl Default for RouteBindings {
    fn default() -> Self {
        Self {
            control_replies: Arc::default(),
            inner: Arc::default(),
            in_flight: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT_REQUESTS)),
            blocking: Arc::new(tokio::sync::Semaphore::new(MAX_BLOCKING_REQUESTS)),
            connections_watches: Arc::default(),
            search_waits: Arc::default(),
            last_capacity_warning: Arc::default(),
            principals: Arc::default(),
        }
    }
}

impl RouteBindings {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn insert_mode(
        &self,
        channel: u16,
        epoch: u32,
        principal: Principal,
        scope: Option<CallScope>,
        mode: CallMode,
    ) -> Result<(), ModuleError> {
        self.insert_bound(
            (channel, epoch),
            principal,
            scope,
            mode,
            None,
            None,
            None,
            false,
            false,
            None,
            false,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert_bound(
        &self,
        (channel, epoch): (u16, u32),
        principal: Principal,
        scope: Option<CallScope>,
        mode: CallMode,
        run_id: Option<String>,
        on_behalf_of_agent: Option<String>,
        budget_attribution: Option<plexus_core::web_search::budget::Attribution>,
        reads_tool_result_v1: bool,
        held_reply_v1: bool,
        federated_caller: Option<plexus_core::federated::FederatedCaller>,
        phone_route: bool,
        peer_build: Option<String>,
        connections_app: bool,
    ) -> Result<(), ModuleError> {
        let mut routes = self
            .inner
            .write()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".to_string()))?;
        // The daemon's bind for a reused channel supersedes its released epoch.
        routes.retain(|(bound_channel, _), _| *bound_channel != channel);
        self.connections_watches.close(Some(channel), None);
        self.search_waits.close_route(Some(channel), None);
        if routes.len() >= MAX_ROUTE_BINDINGS {
            if self.should_log_route_capacity(std::time::Instant::now()) {
                tracing::warn!(
                    target: "wire",
                    open_route_count = MAX_ROUTE_BINDINGS,
                    "route binding capacity exhausted; daemon close notifications may be missing"
                );
            }
            return Err(ModuleError::RouteCapacity);
        }
        let admission = {
            let mut principals = self.principals.lock().map_err(|_| {
                ModuleError::Message("principal capacity state was poisoned".into())
            })?;
            principals.retain(|_, semaphore| semaphore.strong_count() > 0);
            let key = principal::principal_key(&principal);
            match principals.get(&key).and_then(std::sync::Weak::upgrade) {
                Some(semaphore) => semaphore,
                None => {
                    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_PRINCIPAL_REQUESTS));
                    principals.insert(key, Arc::downgrade(&semaphore));
                    semaphore
                }
            }
        };
        routes.insert(
            (channel, epoch),
            RouteBinding {
                admission,
                principal,
                scope,
                mode,
                run_id,
                on_behalf_of_agent,
                budget_attribution,
                reads_tool_result_v1,
                held_reply_v1,
                federated_caller,
                phone_route,
                device: None,
                peer_build,
                connections_app,
                mail_management: false,
                agent_data: false,
                fleet_guard: false,
            },
        );
        Ok(())
    }

    pub(super) fn should_log_route_capacity(&self, now: std::time::Instant) -> bool {
        let mut last = self
            .last_capacity_warning
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if last.is_some_and(|at| {
            now.saturating_duration_since(at) < std::time::Duration::from_secs(60)
        }) {
            return false;
        }
        *last = Some(now);
        true
    }

    fn mark_device(
        &self,
        channel: u16,
        epoch: u32,
        device: PressDevice,
    ) -> Result<(), ModuleError> {
        let mut routes = self
            .inner
            .write()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".into()))?;
        let binding = routes
            .get_mut(&(channel, epoch))
            .ok_or_else(|| ModuleError::Message("a paired device's route bind was lost".into()))?;
        binding.device = Some(device);
        Ok(())
    }

    fn mark_agent_data(&self, channel: u16, epoch: u32) -> Result<(), ModuleError> {
        let mut routes = self
            .inner
            .write()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".into()))?;
        let binding = routes
            .get_mut(&(channel, epoch))
            .ok_or_else(|| ModuleError::Message("agent-data route bind was lost".into()))?;
        binding.agent_data = true;
        Ok(())
    }

    pub(super) fn mark_fleet_guard(&self, channel: u16, epoch: u32) -> Result<(), ModuleError> {
        let mut routes = self
            .inner
            .write()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".into()))?;
        let binding = routes
            .get_mut(&(channel, epoch))
            .ok_or_else(|| ModuleError::Message("fleet guard route bind was lost".into()))?;
        binding.fleet_guard = true;
        Ok(())
    }

    fn mark_mail_management(&self, channel: u16, epoch: u32) -> Result<(), ModuleError> {
        let mut routes = self
            .inner
            .write()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".into()))?;
        let binding = routes
            .get_mut(&(channel, epoch))
            .ok_or_else(|| ModuleError::Message("mail route bind was lost".into()))?;
        binding.mail_management = true;
        Ok(())
    }

    /// The whole binding on `(channel, epoch)`: principal, daemon scope and
    /// call mode, read under one lock. A caller that needs more than the
    /// principal reads them together here, because separate reads could
    /// straddle a re-bind and pair one bind's principal with another's scope.
    pub(super) fn binding(
        &self,
        channel: u16,
        epoch: u32,
    ) -> Result<Option<RouteBinding>, ModuleError> {
        let routes = self
            .inner
            .read()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".to_string()))?;
        Ok(routes.get(&(channel, epoch)).cloned())
    }

    fn clear(&self) {
        self.control_replies.clear();
        self.connections_watches.close(None, None);
        self.search_waits.close_route(None, None);
        self.inner
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    pub(super) fn remove(&self, channel: u16, epoch: u32) -> Result<(), ModuleError> {
        self.connections_watches.close(Some(channel), Some(epoch));
        self.search_waits.close_route(Some(channel), Some(epoch));
        self.inner
            .write()
            .map_err(|_| ModuleError::Message("route binding state was poisoned".into()))?
            .remove(&(channel, epoch));
        Ok(())
    }
}

/// A daemon connection owns its bindings; every loop exit invalidates the cache.
pub(super) struct ClearBindingsOnClose(pub(super) Arc<RouteBindings>);
impl Drop for ClearBindingsOnClose {
    fn drop(&mut self) {
        self.0.clear();
    }
}

pub(super) async fn handle_control_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
) -> Result<(), ModuleError> {
    if frame.body.len() > MAX_REQUEST_BYTES {
        let response = wire::build_error_frame(
            frame.header.ver,
            0,
            0,
            frame.header.corr,
            "invalid_request",
            "control request body exceeds the 1 MiB limit",
        )?;
        return send(writer, response).await;
    }
    let request: ModuleControlRequest = match serde_json::from_slice(&frame.body) {
        Ok(request) => request,
        Err(error) => {
            if let Some(principal) = federated::unknown_claim_bind(&frame.body) {
                return send_principal_denied(
                    writer,
                    frame.header.ver,
                    frame.header.corr,
                    &principal,
                )
                .await;
            }
            tracing::warn!(target: "wire", %error, "refused undecodable control request");
            let response = wire::build_error_frame(
                frame.header.ver,
                0,
                0,
                frame.header.corr,
                "invalid_request",
                &format!("cannot decode control request: {error}"),
            )?;
            return send(writer, response).await;
        }
    };
    let body = match request {
        ModuleControlRequest::RouteBind {
            route_channel,
            epoch,
            target,
            identity,
            principal,
            scope,
            call_mode,
            consumer_capabilities,
            ..
        } => {
            let agent_service = matches!(&target, subc_protocol::RouteTarget::InternalService { service_id, .. }
                if service_id == cortexkit_role_agent_data::SERVICE_ID);
            if agent_service
                && (!agent_move::admitted(principal.as_ref())
                    || scope.is_some()
                    || call_mode
                        .as_ref()
                        .is_some_and(|mode| *mode != CallMode::Classic))
            {
                let response = Frame::build_with_version(
                    frame.header.ver,
                    FrameType::Error,
                    wire::control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&agent_move::caller_error()).map_err(ModuleError::Json)?,
                )
                .map_err(|error| ModuleError::Message(error.to_string()))?;
                return send(writer, response).await;
            }
            // Connected Devices calls for itself only to bring signed permission
            // records. Such a route has no scope, because it carries nobody's
            // call; everything it carries for others comes under a federated one.
            let fleet_guard = federated::is_callosum(principal.as_ref())
                && scope.is_none()
                && call_mode
                    .as_ref()
                    .is_none_or(|mode| *mode == CallMode::Classic)
                && matches!(target, subc_protocol::RouteTarget::ManagementSurface { .. })
                && !federated::is_phone_harness(&identity.harness)
                && !federated::is_app_harness(&identity.harness);
            if !fleet_guard
                && !federated::admits_scope(&principal, scope.as_ref(), &identity.harness)
            {
                return send_principal_denied(
                    writer,
                    frame.header.ver,
                    frame.header.corr,
                    &principal,
                )
                .await;
            }
            let mode = call_mode.unwrap_or_else(|| derive_call_mode(scope.as_ref()));
            if matches!(mode, CallMode::Unknown(_)) {
                let refusal = tool_provider::mode_refusal("route.bind", &mode, None)
                    .expect("unknown call modes are refused");
                let response = Frame::build_with_version(
                    frame.header.ver,
                    FrameType::Error,
                    wire::control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&refusal).map_err(ModuleError::Json)?,
                )
                .map_err(|error| ModuleError::Message(error.to_string()))?;
                return send(writer, response).await;
            }
            // Federated admission was checked against the stamp above. It does
            // not put Callosum on the first-party list.
            // Entorhinal asks each consumer module to check its packages before
            // the install card. Its unscoped Classic route serves only the two
            // consumer operations and confers no first-party connector standing.
            let catalog_caller = catalog_consumer::is_caller(principal.as_ref());
            let mail_management = state.runtime.mail.is_some()
                && matches!(
                    &target,
                    subc_protocol::RouteTarget::ManagementSurface { .. }
                )
                && scope.is_none()
                && mode == CallMode::Classic;
            // This exception is limited to mail.source_addresses at dispatch.
            let mail_owner = catalog_caller && mail_management;
            let catalog_service = matches!(target, subc_protocol::RouteTarget::InternalService { service_id, .. } if service_id == catalog_consumer::SERVICE);
            let catalog_consumer =
                catalog_caller && catalog_service && scope.is_none() && mode == CallMode::Classic;
            let bind_label = principal
                .as_ref()
                .map(principal::principal_key)
                .unwrap_or_else(|| "absent".into());
            // Occipital is admitted only as the display reader. Tool dispatch
            // allows only tool.views, tool.catalog and role.describe on that
            // bind; the module gets no first-party connector standing.
            let display_reader = principal
                .as_ref()
                .is_some_and(principal::is_tool_display_reader);
            if !agent_service
                && !mail_owner
                && (((catalog_caller || catalog_service) && !catalog_consumer)
                    || (!federated::is_callosum(principal.as_ref())
                        && !catalog_consumer
                        && !display_reader
                        && !principal::trust_for_principal(&principal).is_first_party()))
            {
                tracing::info!(
                    target: "wire",
                    principal = %bind_label,
                    channel = route_channel,
                    "route bind refused: the principal is not first-party"
                );
                return send_principal_denied(
                    writer,
                    frame.header.ver,
                    frame.header.corr,
                    &principal,
                )
                .await;
            }
            tracing::debug!(
                target: "wire",
                principal = %bind_label,
                channel = route_channel,
                "route bind accepted"
            );
            let accepted = principal.ok_or_else(|| {
                ModuleError::Message("route admission lost principal".to_string())
            })?;
            // The daemon stamps the scope a route was opened under: the
            // session it belongs to and the agent it may act for. Plexus takes
            // that identity only from this stamp, never from a request
            // payload. A bind without a stamp behaves exactly as before.
            // A side chat that is billed to a Fonso names it only for that: who
            // pays says nothing about whose GitHub bot reads.
            let on_behalf_of_agent = scope
                .as_ref()
                .filter(|stamp| !stamp.billed_to_parent)
                .and_then(|stamp| stamp.attributes.on_behalf_of_agent.clone());
            let phone_route = federated::is_callosum(Some(&accepted))
                && federated::is_phone_harness(&identity.harness);
            let federated_app = federated::is_callosum(Some(&accepted))
                && federated::is_app_harness(&identity.harness);
            let device =
                federated::press_device(&identity.harness).filter(|_| phone_route || federated_app);
            let peer =
                serde_json::from_slice::<subc_protocol::peer::RouteBindPeer>(&frame.body).ok();
            let local_app = accepted == Principal::Direct
                && scope.is_none()
                && peer
                    .as_ref()
                    .and_then(|peer| peer.operator_app.as_ref())
                    .is_some_and(|app| app.app == "alfonso-desktop");
            let (federated_caller, peer_build) = if phone_route {
                // Only the daemon's top-level proof counts, never identity.build_class.
                (None, peer.and_then(|peer| peer.peer_build))
            } else if federated_app {
                // Paired apps act for the person, not a remote agent. They do
                // not get the agent identity a paired computer uses to request
                // consent for a connector action.
                (None, None)
            } else {
                let caller = scope
                    .as_ref()
                    .and_then(|stamp| stamp.attributes.federated.clone())
                    .map(plexus_core::federated::FederatedCaller::from_attributes)
                    .transpose()
                    .map_err(|error| ModuleError::Message(error.to_string()))?;
                (caller, None)
            };
            let budget_attribution = scope
                .as_ref()
                .map(plexus_core::web_search::budget::Attribution::from_stamp);
            let run_id = scope
                .as_ref()
                .and_then(|stamp| stamp.attributes.run_id.clone());
            let scope = scope.as_ref().map(CallScope::from_stamp);
            // One line per scoped bind is per-call routing detail, like the
            // unscoped ACCEPTED line above, so it logs at debug: core now opens
            // every worker preflight and tool route under a scope, which made
            // this the most frequent line in the log.
            if let Some(scope) = &scope {
                tracing::debug!(
                    target: "wire",
                    channel = route_channel,
                    owner = %scope.owner,
                    scope_ref = %scope.scope_ref,
                    scope_epoch = scope.scope_epoch,
                    agent_id = %scope.agent_id.as_deref().unwrap_or("none"),
                    is_delegate = scope.delegates,
                    is_owner_authorized = scope.owner_authorized,
                    "route bind is under a scope"
                );
            }
            match route_bindings.insert_bound(
                (route_channel, epoch),
                accepted,
                scope,
                mode,
                run_id,
                on_behalf_of_agent,
                budget_attribution,
                cortexkit_role_tool_provider::consumer_reads_tool_result_v1(
                    consumer_capabilities.as_deref(),
                ),
                consumer_capabilities
                    .as_deref()
                    .is_some_and(|caps| caps.iter().any(|cap| cap == "held-reply/v1")),
                federated_caller,
                phone_route,
                peer_build,
                local_app || federated_app,
            ) {
                Ok(()) => {
                    if let Some(device) = device {
                        route_bindings.mark_device(route_channel, epoch, device)?;
                    }
                    if agent_service {
                        route_bindings.mark_agent_data(route_channel, epoch)?;
                    }
                    if fleet_guard {
                        route_bindings.mark_fleet_guard(route_channel, epoch)?;
                    }
                    if mail_management {
                        route_bindings.mark_mail_management(route_channel, epoch)?;
                    }
                }
                Err(ModuleError::RouteCapacity) => {
                    let response = wire::build_error_frame(
                        frame.header.ver,
                        0,
                        0,
                        frame.header.corr,
                        "resource_exhausted",
                        "route binding capacity exhausted",
                    )?;
                    return send(writer, response).await;
                }
                Err(error) => return Err(error),
            }
            serde_json::to_vec(&ModuleControlResponse::RouteBindAck {})
        }
        ModuleControlRequest::HealthCheck {} => {
            // The supervisor gives this inline dispatch-loop handler five
            // seconds to answer. A probe makes sequential blocking vendor calls
            // across every connection, so it runs on the scheduler task and this
            // path reports the last observed state instead.
            serde_json::to_vec(&health_report(state))
        }
    };
    let body = body.map_err(ModuleError::Json)?;
    let response = Frame::build_with_version(
        frame.header.ver,
        FrameType::Response,
        wire::control_flags(),
        0,
        0,
        frame.header.corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    send(writer, response).await
}

pub(super) async fn send_principal_denied(
    writer: &mpsc::Sender<Frame>,
    version: u8,
    correlation: u64,
    principal: &Option<Principal>,
) -> Result<(), ModuleError> {
    let label = principal
        .as_ref()
        .map(principal::principal_key)
        .unwrap_or_else(|| "absent".to_string());
    let frame = wire::build_error_frame(
        version,
        0,
        0,
        correlation,
        "principal_denied",
        &format!(
            "plexus connector tools are first-party only; principal '{label}' is not eligible"
        ),
    )?;
    send(writer, frame).await
}

/// Where a route frame came from: the wire coordinates every response must echo.
#[derive(Debug, Clone, Copy)]
pub(super) struct RouteFrameContext {
    pub(super) version: u8,
    pub(super) channel: u16,
    pub(super) epoch: u32,
    pub(super) correlation: u64,
}

/// Why a tool request's `call_key` member is refused, or `None` when it is
/// absent, `null`, or a string the protocol's validator accepts.
pub(super) fn call_key_refusal(call_key: Option<&Value>) -> Option<String> {
    match call_key {
        None | Some(Value::Null) => None,
        Some(Value::String(key)) => validate_call_key(key).err().map(|error| error.to_string()),
        Some(_) => Some(format!("{CALL_KEY_FIELD} must be a string")),
    }
}

/// The top-level tool-call member naming the call a relayed call came from:
/// `{"carrier": <principal>, "call_key": <that carrier's key>,
/// "schema_pin": <the pin that caller recorded>}`.
const ORIGIN_FIELD: &str = "origin";
const ORIGIN_CARRIER_FIELD: &str = "origin.carrier";
const ORIGIN_CALL_KEY_FIELD: &str = "origin.call_key";
const ORIGIN_SCHEMA_PIN_FIELD: &str = subc_protocol::tool_call::ORIGIN_SCHEMA_PIN_FIELD;

/// Why a tool request's `origin` was refused: the field to name, and a
/// message that describes the fault without repeating the value.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct OriginRefusal {
    pub(super) field: &'static str,
    pub(super) message: String,
}

impl OriginRefusal {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

/// Read and check a tool request's top-level `origin`: absent or `null` is
/// no origin; otherwise it must be an object with `carrier`, a
/// subc-protocol [`Principal`] object such as
/// `{"kind": "reserved", "module_id": "broca"}`, and `call_key`, a string the
/// protocol's call-key validator accepts, plus the protocol's optional
/// `message_position`, which is checked and ignored. The carrier is returned in the
/// stored principal form (`reserved:broca`), the same form as the carrier
/// principal every record is keyed on.
///
/// A relay always keys the call it sends on, so an `origin` without a
/// top-level `call_key` is refused too. The shape of that `call_key` is
/// checked separately, before this runs.
///
/// Parsed from the raw request rather than through subc-protocol's typed
/// `ToolCallRequest.origin` (added in 0.28), so each malformed shape keeps
/// its own named refusal code instead of one generic decode error. All of
/// the parsing lives in this one function, so adopting the typed
/// field later replaces only this function.
pub(super) fn relay_origin_of(
    object: &serde_json::Map<String, Value>,
) -> Result<Option<plexus_core::RelayOrigin>, OriginRefusal> {
    let origin = match object.get(ORIGIN_FIELD) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(origin)) => origin,
        Some(_) => {
            return Err(OriginRefusal::new(
                ORIGIN_FIELD,
                "origin must be an object with carrier and call_key",
            ))
        }
    };
    if origin.keys().any(|member| {
        !matches!(
            member.as_str(),
            "carrier" | "call_key" | "message_position" | "schema_pin"
        )
    }) {
        return Err(OriginRefusal::new(
            ORIGIN_FIELD,
            "origin must have only the members carrier, call_key, message_position and schema_pin",
        ));
    }
    // The protocol's optional position of the call within the model message.
    // Plexus orders nothing by it, so it is checked for shape and then ignored;
    // a forwarder can send one origin shape to every module.
    if let Some(position) = origin.get("message_position") {
        let valid =
            serde_json::from_value::<subc_protocol::tool_call::MessagePosition>(position.clone())
                .ok()
                .is_some_and(|position| validate_call_key(&position.message_id).is_ok());
        if !valid {
            return Err(OriginRefusal::new(
                subc_protocol::tool_call::ORIGIN_MESSAGE_ID_FIELD,
                "origin.message_position must be {message_id, index} with a valid message_id",
            ));
        }
    }
    match origin.get("schema_pin") {
        None | Some(Value::Null) => {}
        Some(Value::String(pin)) => {
            subc_protocol::tool_call::validate_schema_pin(pin).map_err(|error| {
                OriginRefusal::new(ORIGIN_SCHEMA_PIN_FIELD, format!("{ORIGIN_FIELD}.{error}"))
            })?;
        }
        Some(_) => {
            return Err(OriginRefusal::new(
                ORIGIN_SCHEMA_PIN_FIELD,
                "origin.schema_pin must be a string",
            ));
        }
    }
    let carrier = origin
        .get("carrier")
        .and_then(|carrier| serde_json::from_value::<Principal>(carrier.clone()).ok())
        .map(|carrier| principal::principal_key(&carrier))
        .ok_or_else(|| {
            OriginRefusal::new(
                ORIGIN_CARRIER_FIELD,
                "origin.carrier must be a principal object",
            )
        })?;
    // The stored form is an identifier like every other key column: non-empty
    // printable ASCII, at most 256 bytes. A reserved principal's module id
    // could otherwise carry anything.
    if carrier.is_empty()
        || carrier.len() > 256
        || !carrier.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(OriginRefusal::new(
            ORIGIN_CARRIER_FIELD,
            "origin.carrier must name a principal in printable ASCII of at most 256 bytes",
        ));
    }
    let call_key = match origin.get("call_key") {
        Some(Value::String(call_key)) => match validate_call_key(call_key) {
            Ok(()) => call_key.clone(),
            // The validator's message names `call_key` and states the fault
            // (empty, length, or the index of a bad byte), never the value.
            Err(error) => {
                return Err(OriginRefusal::new(
                    ORIGIN_CALL_KEY_FIELD,
                    format!("{ORIGIN_FIELD}.{error}"),
                ))
            }
        },
        _ => {
            return Err(OriginRefusal::new(
                ORIGIN_CALL_KEY_FIELD,
                "origin.call_key must be a string",
            ))
        }
    };
    if !matches!(object.get(CALL_KEY_FIELD), Some(Value::String(_))) {
        return Err(OriginRefusal::new(
            ORIGIN_FIELD,
            "origin requires a top-level call_key",
        ));
    }
    Ok(Some(plexus_core::RelayOrigin { carrier, call_key }))
}
