//! Tool-frame dispatch, request execution and reply delivery.

use super::*;
use plexus_core::governance::request_deadline_refusal;

fn is_web_search_frame(frame: &Frame) -> bool {
    #[derive(serde::Deserialize)]
    struct ToolName<'a> {
        #[serde(borrow)]
        name: std::borrow::Cow<'a, str>,
    }
    serde_json::from_slice::<ToolName<'_>>(&frame.body)
        .is_ok_and(|tool| tool.name == manifest::WEB_SEARCH_TOOL)
}

pub(super) async fn handle_frame(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
) -> Result<bool, ModuleError> {
    if startup::is_stop_notice(&frame) {
        return Ok(false);
    }
    match frame.header.ty {
        FrameType::Ping if frame.header.channel == 0 => {
            let response = Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                Vec::new(),
            )
            .map_err(|error| ModuleError::Message(error.to_string()))?;
            send(writer, response).await?;
            Ok(true)
        }
        FrameType::Goodbye if frame.header.channel == 0 => Ok(false),
        FrameType::Goodbye => {
            route_bindings.remove(frame.header.channel, frame.header.epoch)?;
            Ok(true)
        }
        FrameType::Cancel => {
            route_bindings.connections_watches.cancel(&frame);
            route_bindings.search_waits.cancel((
                frame.header.channel,
                frame.header.epoch,
                frame.header.corr,
            ));
            Ok(true)
        }
        FrameType::Request if frame.header.channel == 0 => {
            handle_control_request(frame, writer, state, route_bindings).await?;
            Ok(true)
        }
        FrameType::Request => {
            let started = std::time::Instant::now();
            let binding = route_bindings.binding(frame.header.channel, frame.header.epoch);
            let federated_route = matches!(&binding, Ok(Some(binding))
                if federated::is_callosum(Some(&binding.principal)));
            if !federated_route && frame.body.len() > MAX_REQUEST_BYTES {
                send_tool_error(
                    writer,
                    frame.header.ver,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    "invalid_request",
                    "request body exceeds the 1 MiB limit",
                )
                .await?;
                return Ok(true);
            }
            let binding = match binding {
                Ok(Some(binding)) => binding,
                Ok(None) => {
                    send_tool_error(
                        writer,
                        frame.header.ver,
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        "route_not_bound",
                        "plexus tools require an accepted route.bind",
                    )
                    .await?;
                    return Ok(true);
                }
                Err(error) => {
                    tracing::error!(
                        target: "wire",
                        channel = frame.header.channel,
                        epoch = frame.header.epoch,
                        correlation = frame.header.corr,
                        %error,
                        "request failed before its reply was sent"
                    );
                    send_tool_error(
                        writer,
                        frame.header.ver,
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        "internal_error",
                        "plexus failed while serving this request; the module log names the cause",
                    )
                    .await?;
                    return Ok(true);
                }
            };
            // Catalog consumption and agent moves bind separate services. The
            // Entorhinal principal alone does not admit catalog calls here.
            let catalog_route = !binding.agent_data
                && !binding.mail_management
                && catalog_consumer::is_caller(Some(&binding.principal));
            let body = ((federated_route
                || binding.connections_app
                || catalog_route
                || binding.mail_management)
                && frame.body.len() <= MAX_REQUEST_BYTES)
                .then(|| serde_json::from_slice::<Value>(&frame.body).ok())
                .flatten();
            let method = body
                .as_ref()
                .and_then(|body| body.get("method"))
                .and_then(Value::as_str);
            let app_method = method.filter(|method| connections_app::is_method(method));
            let mail_method = method.filter(|method| mail::is_method(method));
            let mail_owner_route =
                binding.mail_management && catalog_consumer::is_caller(Some(&binding.principal));
            // A paired computer gets the general refusal for its callers below.
            if (mail_method.is_some_and(|method| !mail::admitted(method, &binding))
                && !federated_route)
                || (mail_owner_route && mail_method.is_none())
            {
                mail::operation_reply(writer, &frame, Err(mail::unadmitted())).await?;
                return Ok(true);
            }
            let operator_op = method.and_then(app_ops::Method::parse);
            if let Some(op) = operator_op.filter(|op| !op.admitted(&binding)) {
                connections_app::reply(writer, &frame, Err(app_ops::unadmitted(op))).await?;
                return Ok(true);
            }
            if app_method.is_some_and(|method| !connections_app::admitted(method, &binding)) {
                connections_app::reply(writer, &frame, Err(connections_app::unadmitted())).await?;
                return Ok(true);
            }
            // Classify federated frames as soon as the binding is known, before
            // capacity, deadline, identity validation or method/tool dispatch.
            if federated_route
                && !binding.fleet_guard
                && app_method.is_none()
                && operator_op.is_none()
            {
                let object = body.as_ref().and_then(Value::as_object);
                if !object.is_some_and(|object| {
                    if binding.connections_app {
                        plugin_access::paired_app_serves(&binding, method)
                    } else if binding.phone_route {
                        plugin_access::phone_serves(&binding, method)
                            || mail::phone_serves(&binding, method)
                    } else {
                        federated::serves(object, binding.federated_caller.as_ref())
                    }
                }) {
                    send_tool_response(
                        writer,
                        frame.header.ver,
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        federated::caller_not_allowed(),
                    )
                    .await?;
                    return Ok(true);
                }
            }
            let principal_permit = binding.admission.clone().try_acquire_owned();
            let permit = route_bindings.in_flight.clone().try_acquire_owned();
            let (Ok(permit), Ok(principal_permit)) = (permit, principal_permit) else {
                if mail_method.is_some() {
                    mail::operation_reply(writer, &frame, Err(json!({"code":"resource_exhausted",
                        "message":"Service Connections is serving too many requests", "transmission":"not_sent"}))).await?;
                    return Ok(true);
                }
                if binding.agent_data {
                    connections_app::reply(
                        writer,
                        &frame,
                        Err(ErrorBody {
                            code: "unavailable".into(),
                            message: "Service Connections is serving too many requests".into(),
                            detail: None,
                        }),
                    )
                    .await?;
                    return Ok(true);
                }
                let response = Frame::build_with_version(
                    frame.header.ver, FrameType::Error, wire::control_flags(),
                    frame.header.channel, frame.header.epoch, frame.header.corr,
                    serde_json::to_vec(&remaining_tool_guard::error_frame(json!({"code":"resource_exhausted", "retryable":true,
                        "retry_after_ms":1000, "message":"Plexus request capacity is full; retry in one second."})))
                        .map_err(ModuleError::Json)?,
                ).map_err(|error| ModuleError::Message(error.to_string()))?;
                send(writer, response).await?;
                return Ok(true);
            };
            if binding.agent_data {
                let writer = writer.clone();
                let state = Arc::clone(state);
                tokio::spawn(async move {
                    let _permits = (permit, principal_permit);
                    if let Err(error) = agent_move::serve(&state, &writer, &frame).await {
                        tracing::warn!(target: "wire", %error, "could not send agent-data reply");
                    }
                });
                return Ok(true);
            }
            if let Some(method) = mail_method {
                let watch = mail::watch_method(method);
                let request = body.expect("mail method decoded");
                if watch {
                    let Some(service) = state.runtime.mail.as_ref() else {
                        mail::operation_reply(writer, &frame, Err(mail::unadmitted())).await?;
                        return Ok(true);
                    };
                    if !mail::watch_request(request) {
                        mail::operation_reply(writer, &frame, Err(json!({"code":"invalid_request",
                            "message":"The mail watch request is not valid.","transmission":"not_sent"}))).await?;
                        return Ok(true);
                    }
                    route_bindings
                        .connections_watches
                        .start_mail(service, writer, frame, (permit, principal_permit))
                        .await?;
                } else {
                    let state = Arc::clone(state);
                    let writer = writer.clone();
                    tokio::spawn(async move {
                        let _permits = (permit, principal_permit);
                        let result = tokio::task::spawn_blocking(move || mail::serve(&state, &binding, request)).await
                            .unwrap_or_else(|_| Err(json!({"code":"source_unavailable","message":"Gmail can't be read right now. Try again in a few minutes.","transmission":"failed"})));
                        let _ = mail::operation_reply(&writer, &frame, result).await;
                    });
                }
                return Ok(true);
            }
            if binding.fleet_guard {
                let writer = writer.clone();
                let state = Arc::clone(state);
                tokio::spawn(async move {
                    let _permits = (permit, principal_permit);
                    let reply = blocking_section(|| fleet_guard::serve(&state, body.as_ref()));
                    let sent = send_tool_response(
                        &writer,
                        frame.header.ver,
                        frame.header.channel,
                        frame.header.epoch,
                        frame.header.corr,
                        reply,
                    )
                    .await;
                    if let Err(error) = sent {
                        tracing::warn!(
                            target: "wire",
                            %error,
                            "could not send a reply about shared permissions"
                        );
                    }
                });
                return Ok(true);
            }
            if method == Some(fleet_guard::RECOVERY_INVENTORY) {
                send_tool_response(
                    writer,
                    frame.header.ver,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    federated::caller_not_allowed(),
                )
                .await?;
                return Ok(true);
            }
            if let Some(method) = operator_op {
                let writer = writer.clone();
                let state = Arc::clone(state);
                let routes = Arc::clone(route_bindings);
                tokio::spawn(async move {
                    let _permits = (permit, principal_permit);
                    let request = app_ops::Request::new(
                        &frame,
                        method,
                        binding.principal,
                        binding.phone_route,
                        writer,
                        routes,
                    );
                    let result = request
                        .run(&state, body.expect("app operation decoded"))
                        .await;
                    if let Err(error) = request.reply(&frame, &state, result).await {
                        tracing::warn!(target: "wire", %error, "could not send operator app reply");
                    }
                });
                return Ok(true);
            }
            if app_method == Some(connections_app::WATCH) {
                route_bindings
                    .connections_watches
                    .start(
                        state,
                        writer,
                        frame,
                        body.expect("app method decoded"),
                        (permit, principal_permit),
                    )
                    .await?;
                return Ok(true);
            }
            let app_request = app_method.is_some().then_some(body).flatten();
            let writer = writer.clone();
            let state = Arc::clone(state);
            if catalog_route {
                tokio::spawn(async move {
                    let _permit = permit;
                    let _principal_permit = principal_permit;
                    if let Err(error) = catalog_consumer::serve(frame, &writer, &state).await {
                        tracing::warn!(
                            target: "wire",
                            %error,
                            "could not send plugin catalog check reply"
                        );
                    }
                });
                return Ok(true);
            }
            let route_bindings = Arc::clone(route_bindings);
            let web_search = app_request.is_none() && is_web_search_frame(&frame);
            let budget = request_execution::RequestBudget::for_tool(started, web_search);
            let search_registration = budget.cancel.as_ref().map(|token| {
                let key = (frame.header.channel, frame.header.epoch, frame.header.corr);
                route_bindings
                    .search_waits
                    .register(key, token.clone(), web_search)
            });
            tokio::spawn(async move {
                let _search_registration = search_registration;
                let _permit = permit;
                let _principal_permit = principal_permit;
                let coordinates = (
                    frame.header.ver,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                );
                let queue_deadline = tokio::time::Instant::from_std(budget.deadline)
                    .min(tokio::time::Instant::now() + std::time::Duration::from_secs(5));
                let queued = tokio::time::timeout_at(
                    queue_deadline,
                    route_bindings.blocking.clone().acquire_owned(),
                );
                let admitted = tokio::select! {
                    biased;
                    reply = flow_plugin::cancelled_in_queue(&state, &binding.mode, &frame, &budget) => Err(reply),
                    slot = queued => Ok(slot),
                };
                let slot = match admitted {
                    Ok(slot) => slot,
                    Err(reply) => {
                        let (version, channel, epoch, correlation) = coordinates;
                        let _ = send_tool_response(
                            &writer,
                            version,
                            channel,
                            epoch,
                            correlation,
                            reply,
                        )
                        .await;
                        return;
                    }
                };
                let Ok(Ok(blocking)) = slot else {
                    let _ = send_tool_error(
                        &writer,
                        coordinates.0,
                        coordinates.1,
                        coordinates.2,
                        coordinates.3,
                        "resource_exhausted",
                        "request expired while waiting for work capacity; nothing was sent",
                    )
                    .await;
                    return;
                };
                let failure_writer = writer.clone();
                // All synchronous route/store/vendor work, including denial and
                // agent resolution, runs on the blocking pool. The async sends
                // can still await writer capacity without occupying a worker.
                let runtime = tokio::runtime::Handle::current();
                let worker_result = tokio::task::spawn_blocking(move || {
                    let _blocking = request_execution::RequestSlot::enter(
                        route_bindings.blocking.clone(),
                        blocking,
                        budget.clone(),
                    );
                    runtime.block_on(async {
                        if let Some(request) = app_request {
                            let result =
                                connections_app::execute(&state, &binding.principal, request);
                            if let Err(error) =
                                connections_app::reply(&writer, &frame, result).await
                            {
                                tracing::warn!(
                                    target: "wire",
                                    %error,
                                    "could not send connections app reply"
                                );
                            }
                        } else {
                            serve_tool_request(frame, &writer, &state, &route_bindings, budget)
                                .await;
                        }
                    })
                })
                .await;
                answer_worker_failure(worker_result, coordinates, &failure_writer).await;
            });
            Ok(true)
        }
        _ => Ok(true),
    }
}

pub(super) async fn answer_worker_failure(
    result: Result<(), tokio::task::JoinError>,
    coordinates: (u8, u16, u32, u64),
    writer: &mpsc::Sender<Frame>,
) {
    if let Err(error) = result {
        tracing::warn!(target: "wire", %error, "request worker failed");
        if let Err(error) = send_tool_error(
            writer,
            coordinates.0,
            coordinates.1,
            coordinates.2,
            coordinates.3,
            "internal_error",
            "request worker failed; the module log names the cause",
        )
        .await
        {
            tracing::error!(target: "wire", %error, "could not send request worker failure");
        }
    }
}

/// Serve one route request so that it always gets an answer.
///
/// `handle_tool_request` returns `Err` only when it could not send its own
/// reply: a store or lock failure before the reply was built, or a failed
/// send. Dropped silently, the caller waits for an answer that never comes and
/// the module log has nothing. So the error is logged and the caller gets an
/// `internal_error` reply; if that send fails too (the route is gone), that is
/// logged as well.
pub(super) async fn serve_tool_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    budget: Arc<request_execution::RequestBudget>,
) {
    let version = frame.header.ver;
    let channel = frame.header.channel;
    let epoch = frame.header.epoch;
    let correlation = frame.header.corr;
    let Err(error) =
        handle_tool_request_with_budget(frame, writer, state, route_bindings, budget).await
    else {
        return;
    };
    tracing::error!(
        target: "wire",
        channel,
        epoch,
        correlation,
        %error,
        "request failed before its reply was sent"
    );
    if let Err(send_error) = send_tool_error(
        writer,
        version,
        channel,
        epoch,
        correlation,
        "internal_error",
        "plexus failed while serving this request; the module log names the cause",
    )
    .await
    {
        tracing::error!(
            target: "wire",
            channel,
            epoch,
            correlation,
            error = %send_error,
            "could not send the internal_error reply"
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) async fn handle_tool_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
) -> Result<(), ModuleError> {
    let budget = request_execution::RequestBudget::for_tool(
        std::time::Instant::now(),
        is_web_search_frame(&frame),
    );
    handle_tool_request_with_budget(frame, writer, state, route_bindings, budget).await
}

pub(super) async fn handle_tool_request_with_budget(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    budget: Arc<request_execution::RequestBudget>,
) -> Result<(), ModuleError> {
    handle_tool_request_with_web_search_reader(
        frame,
        writer,
        state,
        route_bindings,
        budget,
        CORE_WEB_SEARCH_TOOL_RESULT_V1_READER_READY,
    )
    .await
}

pub(super) async fn handle_tool_request_with_web_search_reader(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    budget: Arc<request_execution::RequestBudget>,
    core_web_search_reader_ready: bool,
) -> Result<(), ModuleError> {
    handle_tool_request_with_reply_guard(
        frame,
        writer,
        state,
        route_bindings,
        budget,
        core_web_search_reader_ready,
        remaining_tool_guard::ENABLED,
    )
    .await
}

pub(super) async fn handle_tool_request_with_reply_guard(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    budget: Arc<request_execution::RequestBudget>,
    core_web_search_reader_ready: bool,
    remaining_guard_enabled: bool,
) -> Result<(), ModuleError> {
    let channel = frame.header.channel;
    let epoch = frame.header.epoch;
    let correlation = frame.header.corr;
    if budget.expired() {
        // No bot write handler has run, so nothing was sent and a retry with the
        // caller's same request nonce is safe. Event reads also keep their retry hint.
        let request = serde_json::from_slice::<Value>(&frame.body).ok();
        let expired = match request.as_ref().and_then(Value::as_object) {
            Some(object) if is_bot_request_call(object) => {
                with_bot_retry_flag(request_deadline_refusal())
            }
            Some(object) if is_event_get_call(object) => {
                with_event_get_retryable(request_deadline_refusal())
            }
            _ => request_deadline_refusal(),
        };
        let plugin_named = request
            .as_ref()
            .filter(|request| request.get("method").is_none())
            .and_then(|request| request.get("name"))
            .and_then(Value::as_str)
            .is_some_and(|name| {
                blocking_section(|| state.runtime.plugin_tools.current_for_store(state.store()))
                    .names_plugin_tool(name)
            });
        let reply = if plugin_named {
            plugin_reply::tool_result(&expired)
        } else {
            remaining_tool_guard::early(&frame, expired, remaining_guard_enabled)
        };
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    // Record entry to the body handler before its validation and authority
    // gates. Saturated requests are refused earlier by handle_frame, so an
    // absent entry log can also mean admission capacity was exhausted.
    // Log only shape and wire coordinates: arguments can contain vendor data.
    tracing::debug!(
        target: "wire",
        channel,
        epoch,
        frame_bytes = frame.body.len(),
        "tool frame received"
    );
    if frame.body.len() > MAX_REQUEST_BYTES {
        return send_tool_error(
            writer,
            frame.header.ver,
            channel,
            epoch,
            correlation,
            "invalid_request",
            "request body exceeds the 1 MiB limit",
        )
        .await;
    }
    let value: Value = match serde_json::from_slice(&frame.body) {
        Ok(value) => value,
        Err(error) => {
            return send_tool_error(
                writer,
                frame.header.ver,
                channel,
                epoch,
                correlation,
                "invalid_request",
                &format!("request body not decodable: {error}"),
            )
            .await;
        }
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => {
            return send_tool_error(
                writer,
                frame.header.ver,
                channel,
                epoch,
                correlation,
                "invalid_request",
                "tool request must be an object",
            )
            .await;
        }
    };
    if object.get("method").and_then(Value::as_str) == Some(fleet_guard::RECOVERY_INVENTORY) {
        return send_tool_response(
            writer,
            frame.header.ver,
            channel,
            epoch,
            correlation,
            federated::caller_not_allowed(),
        )
        .await;
    }
    // The display reader's bind admits only authority-free view metadata.
    // Guard the whole dispatch surface here so a management method cannot
    // bypass the restriction by avoiding the facade's tool-call path.
    if let Some(binding) = route_bindings.binding(channel, epoch)? {
        if principal::is_tool_display_reader(&binding.principal) {
            let name = object.get("name").and_then(Value::as_str);
            if object.contains_key("method")
                || !matches!(
                    name,
                    Some(
                        cortexkit_role_tool_provider::ops::TOOL_VIEWS
                            | cortexkit_role_tool_provider::ops::TOOL_CATALOG
                            | cortexkit_role_tool_provider::ops::ROLE_DESCRIBE
                    )
                )
            {
                let caller = principal::principal_key(&binding.principal);
                return send_tool_response(
                    writer,
                    frame.header.ver,
                    channel,
                    epoch,
                    correlation,
                    tool_error(
                        "principal_denied",
                        &format!("plexus connector tools are first-party only; principal '{caller}' is not eligible"),
                    ),
                )
                .await;
            }
        }
    }
    // Bulk reads use the facade's identical validation and refusal rendering.
    let method = object.get("method").and_then(Value::as_str);
    if state.runtime.mail.is_some() && method.is_some_and(mail::is_method) {
        return mail::operation_reply(writer, &frame, Err(mail::unadmitted())).await;
    }
    if state.runtime.mail.is_some()
        && !object.contains_key("method")
        && object.get("name").and_then(Value::as_str) == Some(mail::TOOL)
    {
        let binding = route_bindings.binding(channel, epoch)?;
        let answer = blocking_section(|| {
            mail::call_tool(
                state.runtime.mail.as_deref(),
                binding.as_ref(),
                object.get("arguments").cloned().unwrap_or(Value::Null),
            )
        });
        if !budget.caller_waits(route_bindings, (channel, epoch)) {
            return Ok(());
        }
        return send_tool_response(
            writer,
            frame.header.ver,
            channel,
            epoch,
            correlation,
            answer,
        )
        .await;
    }
    let operator_route = operator_confirmation::ConfirmRoute {
        route: RouteFrameContext {
            version: frame.header.ver,
            channel,
            epoch,
            correlation,
        },
        writer,
        bindings: route_bindings,
    };
    if let Some(op) = method.and_then(app_ops::Method::parse) {
        return connections_app::reply(writer, &frame, Err(app_ops::unadmitted(op))).await;
    }
    if method.is_some_and(connections_app::is_method) {
        return connections_app::reply(writer, &frame, Err(connections_app::unadmitted())).await;
    }
    if object.contains_key("method")
        && !matches!(
            method,
            Some(
                plexus_core::github::reads::bot::BULK_METHOD
                    | plugin_access::GET
                    | plugin_access::LIST
                    | plugin_access::GRANT
                    | plugin_access::PREPARE
                    | plugin_access::REVOKE
                    | plugin_skills::LIST
                    | plugin_skills::READ
            )
        )
    {
        if let Some(field) = object
            .get("params")
            .and_then(Value::as_object)
            .and_then(retired_identity_field)
        {
            return send_tool_response(
                writer,
                frame.header.ver,
                channel,
                epoch,
                correlation,
                retired_identity_refusal(field),
            )
            .await;
        }
    }
    // Management-surface calls arrive on the same route frame type as tool calls
    // but carry {method, params} rather than {name, arguments}.
    if object.get("method").and_then(Value::as_str)
        == Some(plexus_core::github::reads::bot::BULK_METHOD)
    {
        // Programmatic bulk reads reuse the facade's stamped route and all of
        // its authority checks.
        let reply = blocking_section(|| {
            facade_tool_reply_with_budget(&frame, object, state, route_bindings, budget)
        })?
        .body;
        let reply = bulk_read_reply(reply);
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    if object.get("method").and_then(Value::as_str) == Some(grants_would_ask::METHOD) {
        let reply = match route_bindings.binding(channel, epoch)? {
            Some(binding) => blocking_section(|| {
                grants_would_ask::run(
                    state,
                    &principal::principal_key(&binding.principal),
                    binding.scope.as_ref(),
                    object,
                )
            }),
            None => tool_error(
                "route_not_bound",
                "grants.would_ask requires an accepted route.bind",
            ),
        };
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    // permissions/v1 operations are route operations served to cingulate and
    // the local operator; `permissions::run` admits the caller.
    if let Some(method) = object
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| permissions::is_method(method))
    {
        let reply = match route_bindings.binding(channel, epoch)? {
            Some(binding) => {
                permissions::run(state, &binding, method, object, &operator_route).await?
            }
            None => tool_error(
                "route_not_bound",
                "permissions operations require an accepted route.bind",
            ),
        };
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    if let Some(method) = method.filter(|method| plugin_skills::is_method(method)) {
        let reply = match route_bindings.binding(channel, epoch)? {
            Some(binding) => plugin_skills::run(state, &binding, method, object).await,
            None => tool_error(
                "route_not_bound",
                "plugin skills require an accepted route.bind",
            ),
        };
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    if let Some(method) = method.filter(|method| plugin_access::is_service_method(method)) {
        let reply = match route_bindings.binding(channel, epoch)? {
            Some(binding) => {
                plugin_access::run(state, &binding, method, object, &operator_route).await?
            }
            None => tool_error(
                "route_not_bound",
                "plugin access requires an accepted route.bind",
            ),
        };
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    if let Some(method) = method {
        if plugin_access::is_grant_method(method)
            && route_bindings
                .binding(channel, epoch)?
                .as_ref()
                .is_some_and(plugin_access::admits_grant)
        {
            if let Err(refusal) = plugin_access::validate_request(object) {
                return send_tool_response(
                    writer,
                    frame.header.ver,
                    channel,
                    epoch,
                    correlation,
                    refusal,
                )
                .await;
            }
        }
        let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
        return handle_management_request(
            RouteFrameContext {
                version: frame.header.ver,
                channel,
                epoch,
                correlation,
            },
            method,
            &params,
            writer,
            state,
            route_bindings,
        )
        .await;
    }
    let tool = object.get("name").and_then(Value::as_str);
    // Plugin tools are named per install, so the reply's format depends on the
    // plugin snapshot, not on a fixed tool name.
    // The call below can wait for minutes, so only this tool is kept until then.
    let (plugin_named, plugin_retired, plugin_tool) = tool
        .map(|name| {
            let plugins =
                blocking_section(|| state.runtime.plugin_tools.current_for_store(state.store()));
            (
                plugins.names_plugin_tool(name),
                plugins.retired(name),
                plugins.tool(name).cloned(),
            )
        })
        .unwrap_or_default();
    let search_started = tool
        .is_some_and(|name| matches!(name, manifest::WEB_SEARCH_TOOL | manifest::CODE_SEARCH_TOOL))
        .then(std::time::Instant::now);
    let mut facade_reply = blocking_section(|| {
        facade_tool_reply_with_budget(&frame, object, state, route_bindings, budget)
    })?;
    if let Some(call) = facade_reply.loosening.take() {
        facade_reply.body = call.run(state, &operator_route).await?;
    }
    let resumed_display = facade_reply
        .resumed_query
        .as_deref()
        .map(|query| crate::tool_display::with_reviewed_query(object, query));
    let reply = facade_reply.body;
    // A caller can still have a catalog row cached after the plugin is removed.
    let plugin_named =
        plugin_named || (reply["error"]["code"] == "plugin_tool_unavailable" && plugin_retired);
    let produced_search = search_started.as_ref().map(|_| reply.clone());
    if federated::is_admission_refusal(&reply) {
        if let (Some(started), Some(produced)) = (search_started, produced_search) {
            crate::tool_display::spawn_record(
                &frame,
                object,
                state,
                route_bindings,
                &produced,
                &reply,
                started.elapsed(),
            );
        }
        return send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply)
            .await;
    }
    // `late_results`, its acknowledgement and the withdrawal of a held call
    // answer in the bare form of the tool-provider contract. A withdrawal of
    // any other call keeps the wrapped form that its callers read today.
    let is_custody_reply = (state.runtime.late_calls.holds()
        && tool.is_some_and(late_calls::is_op))
        || (tool == Some(manifest::WITHDRAW_TOOL) && reply.get("answer").is_some());
    if is_custody_reply || tool.is_some_and(tool_provider::is_metadata_op) {
        // Role metadata is not an MCP tool result: consumers decode the role's
        // answer directly, and refusals are terminal ERROR frames.
        let (kind, body) = match reply.get("error") {
            Some(error) => (FrameType::Error, error),
            None => (FrameType::Response, &reply),
        };
        let response = Frame::build_with_version(
            frame.header.ver,
            kind,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            correlation,
            serde_json::to_vec(body).map_err(ModuleError::Json)?,
        )
        .map_err(|error| ModuleError::Message(error.to_string()))?;
        return send(writer, response).await;
    }
    // GitHub programs read the facade directly. Do not duplicate it into MCP
    // fields: every copy counts toward the legacy tool's model-visible limit.
    // The bulk operation returned above deliberately keeps its old wrapper.
    let reads_tool_result_v1 = route_bindings
        .binding(channel, epoch)?
        .is_some_and(|binding| binding.reads_tool_result_v1);
    if let Some(plugin) = &plugin_tool {
        blocking_section(|| plugin_reply::learn(state, plugin, &reply));
    }
    let guarded_facade =
        (remaining_guard_enabled && remaining_tool_guard::covers(tool)).then(|| reply.clone());
    // Local code-search errors keep their legacy bytes. Federated callers also
    // need the structured consent and liveness members, not only rendered text.
    let federated_code_error = if tool == Some(manifest::CODE_SEARCH_TOOL)
        && route_bindings
            .binding(channel, epoch)?
            .is_some_and(|binding| binding.federated_caller.is_some())
    {
        reply.get("error").cloned()
    } else {
        None
    };
    let federated_search_pending = matches!(
        tool,
        Some(manifest::WEB_SEARCH_TOOL | manifest::CODE_SEARCH_TOOL)
    ) && reply["error"]["code"] == "access_pending"
        && route_bindings
            .binding(channel, epoch)?
            .is_some_and(|binding| binding.federated_caller.is_some());
    let mut reply = if tool == Some(manifest::GITHUB_READ_TOOL) {
        let action = object
            .get("arguments")
            .and_then(|arguments| arguments.get("action"))
            .and_then(Value::as_str)
            .unwrap_or("");
        github_read_tool::guard(
            action,
            github_read_tool::shape_tail(action, reply),
            reads_tool_result_v1,
        )
    } else if tool == Some(manifest::GITHUB_WATCH_TOOL) {
        reply
    } else if plugin_named {
        plugin_reply::tool_result(&reply)
    } else if federated_search_pending {
        // Keep the full search error envelope. The legacy access_pending branch
        // in with_call_tool_result_for_route rebuilds structuredContent and
        // omits other refusal fields.
        search_content_result(
            tool.expect("a pending federated search has a tool"),
            reply,
            None,
            if tool == Some(manifest::WEB_SEARCH_TOOL)
                && reads_tool_result_v1
                && core_web_search_reader_ready
            {
                reply_guard::EffectiveFormat::ToolResultV1
            } else {
                reply_guard::EffectiveFormat::Legacy
            },
        )
    } else {
        with_call_tool_result_for_route(
            tool,
            reply,
            object
                .get("arguments")
                .and_then(|arguments| arguments.get("repo"))
                .and_then(Value::as_str),
            reads_tool_result_v1,
            core_web_search_reader_ready,
        )
    };
    if let Some(error) = federated_code_error {
        reply["structuredContent"] = error;
    }
    let reply = match guarded_facade {
        Some(facade) => {
            remaining_tool_guard::guard(tool, facade, reply, facade_reply.event_v1_has_v2)
        }
        None => reply,
    };
    if let (Some(started), Some(produced)) = (search_started, produced_search) {
        crate::tool_display::spawn_record(
            &frame,
            resumed_display.as_ref().unwrap_or(object),
            state,
            route_bindings,
            &produced,
            &reply,
            started.elapsed(),
        );
    }
    let pending = reply
        .get("error")
        .or_else(|| reply.get("structuredContent"));
    // A search that waits for its approval names its id in the detail; one whose
    // approval is kept for another try names it beside the refusal's code.
    let resume_id = pending
        .filter(|_| tool == Some(manifest::WEB_SEARCH_TOOL))
        .and_then(|error| {
            if error["code"] == "spend_approval_pending" {
                error.pointer("/detail/resume_id")
            } else {
                error.get("resume_id")
            }
        })
        .and_then(Value::as_str);
    if let Some(resume_id) = resume_id {
        let answer = tool_response_frame(frame.header.ver, channel, epoch, correlation, &reply)?;
        // Until egress has room, a restart must recover the card as unhanded.
        let permit = writer
            .reserve()
            .await
            .map_err(|_| ModuleError::Message("egress channel closed".into()))?;
        let handed_out = blocking_section(|| {
            state
                .runtime
                .web_search
                .hand_out_spending_card(state.store(), resume_id)
        });
        if !matches!(handed_out, Ok(true)) {
            return Err(ModuleError::Message(
                "could not hand out the reviewed search".into(),
            ));
        }
        permit.send(answer);
        return Ok(());
    }
    send_tool_response(writer, frame.header.ver, channel, epoch, correlation, reply).await
}
