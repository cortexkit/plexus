//! Facade subscriptions and individual event retrieval.

use super::*;

pub(super) const MAX_PROBE_SCRIPT_BYTES: usize = 64 * 1024;
const MAX_PROBE_ACTIONS: usize = 100;

pub(super) fn facade_events_register_probe(
    call: &FacadeArguments<'_>,
) -> Result<Value, ModuleError> {
    let state = call.state;
    let arguments = call.arguments;
    let principal_key = call.principal_key;
    Ok({
        let mut missing =
            missing_string_fields(arguments, &["connection", "name", "script_source"])
                .unwrap_or_default();
        let cadence = arguments.get("cadence_s").and_then(Value::as_i64);
        if cadence.is_none_or(|value| value <= 0) {
            missing.push("cadence_s".to_string());
        }
        let actions = arguments.get("actions").and_then(Value::as_array);
        if actions.is_none() {
            missing.push("actions".to_string());
        }
        if arguments.get("return_schema").is_none() {
            missing.push("return_schema".to_string());
        }
        if arguments.get("rearm").and_then(Value::as_str).is_none() {
            missing.push("rearm".to_string());
        }
        if !missing.is_empty() {
            return Ok(json!({"error": {
                "code": "invalid_request",
                "message": format!("register_probe requires {}", missing.join(" and ")),
                "missing": missing
            }}));
        }
        let connection_id = arguments
            .get("connection")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let name = arguments
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let script_source = arguments
            .get("script_source")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if script_source.len() > MAX_PROBE_SCRIPT_BYTES
            || actions.is_some_and(|items| items.len() > MAX_PROBE_ACTIONS)
        {
            return Ok(tool_error(
                "invalid_request",
                "probe script exceeds 64 KiB or actions exceed 100",
            ));
        }
        let rearm = arguments
            .get("rearm")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let action_names = actions
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if action_names.len() != actions.map_or(0, Vec::len) {
            return Ok(json!({"error": {
                "code": "invalid_request",
                "message": "actions must contain only strings"
            }}));
        }
        let return_schema = arguments
            .get("return_schema")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let fixed_args = arguments
            .get("fixed_args")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let cursor_state = arguments
            .get("cursor_state")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match state.store().register_probe(
            principal_key,
            connection_id,
            plexus_core::ProbeRegistration {
                name,
                actions: &action_names,
                script_source,
                return_schema: &return_schema,
                rearm,
                cadence_s: cadence.unwrap_or_default(),
                fixed_args: &fixed_args,
                cursor_state: &cursor_state,
            },
        ) {
            Ok(Ok(subscription)) => {
                state.runtime.probe_activated.notify_one();
                json!({"result": {"subscription": subscription}})
            }
            Ok(Err(refusal)) => json!({
                "error": {
                    "code": refusal.code(),
                    "message": refusal.to_string()
                }
            }),
            Err(error) => crate::wire::store_failure(
                "probe registered",
                "probe could not be registered",
                &error,
            ),
        }
    })
}

pub(super) fn facade_events_subscribe(call: &FacadeArguments<'_>) -> Result<Value, ModuleError> {
    let state = call.state;
    let arguments = call.arguments;
    let principal_key = call.principal_key;
    Ok({
        let mut missing =
            missing_string_fields(arguments, &["connection", "action"]).unwrap_or_default();
        let cadence = arguments.get("cadence_s").and_then(Value::as_i64);
        if cadence.is_none_or(|value| value <= 0) {
            missing.push("cadence_s".to_string());
        }
        let mut invalid = Vec::new();
        if arguments
            .get("fixed_args")
            .is_some_and(|value| !value.is_object())
        {
            invalid.push("fixed_args".to_string());
        }
        if !missing.is_empty() || !invalid.is_empty() {
            let mut reasons = Vec::new();
            if !missing.is_empty() {
                reasons.push(format!("requires {}", missing.join(" and ")));
            }
            if !invalid.is_empty() {
                reasons.push(format!("{} must be an object", invalid.join(" and ")));
            }
            return Ok(json!({"error": {
                "code": "invalid_request",
                "message": format!("subscribe {}", reasons.join("; ")),
                "missing": missing,
                "invalid": invalid,
                "example": {"op": "subscribe", "connection": "conn-exa", "action": "web_search_exa", "cadence_s": 300, "fixed_args": {}}
            }}));
        }
        let connection_id = arguments
            .get("connection")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let action = arguments
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cadence_s = cadence.unwrap_or_default();
        let cursor_state = arguments
            .get("cursor_state")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let fixed_args = arguments
            .get("fixed_args")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match state.store().subscribe_with_cursor_state(
            principal_key,
            connection_id,
            action,
            cadence_s,
            &cursor_state,
            &fixed_args,
        ) {
            Ok(Ok(subscription)) => json!({"result": {"subscription": subscription}}),
            Ok(Err(refusal)) => json!({
                "error": {
                    "code": refusal.code(),
                    "message": refusal.to_string()
                }
            }),
            Err(error) => crate::wire::store_failure(
                "subscription created",
                "subscription could not be created",
                &error,
            ),
        }
    })
}

pub(super) fn facade_events_resume(call: &FacadeArguments<'_>) -> Result<Value, ModuleError> {
    let state = call.state;
    let arguments = call.arguments;
    let principal_key = call.principal_key;
    Ok({
        let Some(subscription_id) = subscription_id_arg(arguments) else {
            return Ok(
                json!({"error": {"code": "invalid_request", "message": "resume requires subscription_id"}}),
            );
        };
        match state.store().resume(principal_key, subscription_id) {
            Ok(Ok(subscription)) => {
                if subscription.cursor_kind == "probe" {
                    state.runtime.probe_activated.notify_one();
                }
                json!({"result": {"subscription": subscription}})
            }
            Ok(Err(refusal)) => json!({
                "error": {
                    "code": refusal.code(),
                    "message": refusal.to_string()
                }
            }),
            Err(error) => crate::wire::store_failure(
                "subscription resumed",
                "subscription could not be resumed",
                &error,
            ),
        }
    })
}

/// The caller's watches, and those whose events a grant lets it read, with their
/// state and the ids that the other operations take.
pub(super) fn facade_events_list(call: &FacadeArguments<'_>) -> Result<Value, ModuleError> {
    let principal_key = call.principal_key;
    let connection_id = call.arguments.get("connection").and_then(Value::as_str);
    let subscription_id = subscription_id_arg(call.arguments);
    // Log which principal the daemon says is calling, so an operator can tell an
    // empty list from a caller using the wrong identity.
    tracing::info!(
        target: "governance",
        principal = %principal_key,
        connection_id = %connection_id.unwrap_or("<any>"),
        subscription_id = %subscription_id.unwrap_or("<any>"),
        "events list"
    );
    Ok(
        match call.state.store().list_subscriptions_including_granted(
            principal_key,
            connection_id,
            subscription_id,
            plexus_core::now_ms(),
        ) {
            Ok(subscriptions) => json!({"result": {"subscriptions": subscriptions}}),
            Err(error) => crate::wire::store_failure(
                "subscriptions listed",
                "watches could not be read",
                &error,
            ),
        },
    )
}

pub(super) fn facade_events_unsubscribe(call: &FacadeArguments<'_>) -> Result<Value, ModuleError> {
    let state = call.state;
    let arguments = call.arguments;
    let principal_key = call.principal_key;
    Ok({
        let Some(subscription_id) = subscription_id_arg(arguments) else {
            return Ok(
                json!({"error": {"code": "invalid_request", "message": "unsubscribe requires subscription_id"}}),
            );
        };
        match state.store().unsubscribe(principal_key, subscription_id) {
            Ok(true) => json!({"result": {"unsubscribed": true}}),
            Ok(false) => {
                json!({"error": {"code": "subscription_not_found", "message": "subscription was not found"}})
            }
            Err(error) => crate::wire::store_failure(
                "subscription removed",
                "subscription could not be removed",
                &error,
            ),
        }
    })
}

/// The subscription and the project a `set_project` call names, or its refusal.
pub(super) fn set_project_arguments(
    arguments: &serde_json::Map<String, Value>,
) -> Result<(&str, Option<&str>), Value> {
    let invalid = |message: &str| json!({"error": {"code": "invalid_request", "message": message}});
    let Some(subscription_id) = subscription_id_arg(arguments) else {
        return Err(invalid("set_project requires subscription_id"));
    };
    // An explicit null clears the binding. An absent `project_id` is
    // refused rather than read as a clear: otherwise a misspelled
    // field name (projectId, project) would silently wipe the binding
    // the caller meant to set. Any other value is refused for the same
    // reason.
    let project_id = match arguments.get("project_id") {
        None => {
            return Err(json!({"error": {
                "code": "invalid_request",
                "message": "set_project requires project_id (a string, or null to clear)",
                "missing": ["project_id"],
            }}));
        }
        Some(Value::Null) => None,
        Some(Value::String(project_id)) if project_id.chars().any(char::is_control) => {
            return Err(invalid("project_id must not contain control characters"));
        }
        Some(Value::String(project_id)) => Some(project_id.as_str()),
        Some(_) => return Err(invalid("project_id must be a string, or null to clear")),
    };
    Ok((subscription_id, project_id))
}

pub(super) fn set_project_reply(
    subscription_id: &str,
    project_id: Option<&str>,
    found: bool,
) -> Value {
    if found {
        json!({"result": {
            "subscription_id": subscription_id,
            "project_id": project_id
        }})
    } else {
        json!({"error": {"code": "subscription_not_found", "message": "subscription was not found"}})
    }
}

pub(super) fn set_project_failure(error: &cortexkit_store::StoreError) -> Value {
    crate::wire::store_failure(
        "subscription project set",
        "subscription project could not be set",
        error,
    )
}

/// Set a watch's project for a module. A `direct` call goes through
/// [`LooseningCall::SetProject`] instead, which can ask the person.
pub(super) fn facade_events_set_project(call: &FacadeArguments<'_>) -> Result<Value, ModuleError> {
    let (subscription_id, project_id) = match set_project_arguments(call.arguments) {
        Ok(arguments) => arguments,
        Err(refusal) => return Ok(refusal),
    };
    Ok(
        match call.state.store().set_subscription_project(
            call.principal_key,
            subscription_id,
            project_id,
        ) {
            Ok(found) => set_project_reply(subscription_id, project_id, found),
            Err(error) => set_project_failure(&error),
        },
    )
}

pub(super) fn facade_events_set_deliver_to(
    call: &FacadeArguments<'_>,
) -> Result<Value, ModuleError> {
    let state = call.state;
    let arguments = call.arguments;
    let principal_key = call.principal_key;
    Ok({
        let mut missing = Vec::new();
        // Prefer `subscription_id` over its `subscription` alias, as the
        // other operations do. Calls supplying both fields must act on the
        // same subscription regardless of the operation.
        let subscription_id = subscription_id_arg(arguments).filter(|value| !value.is_empty());
        if subscription_id.is_none() {
            missing.push("subscription_id".to_string());
        }
        let deliver_to = match arguments.get("deliver_to") {
            Some(Value::Null) => Some(None),
            Some(Value::String(agent_id)) => Some(Some(agent_id.as_str())),
            Some(_) => None,
            None => {
                missing.push("deliver_to".to_string());
                None
            }
        };
        if !missing.is_empty() {
            return Ok(json!({"error": {
                "code": "invalid_request",
                "message": format!("set_deliver_to requires {}", missing.join(" and ")),
                "missing": missing,
            }}));
        }
        let Some(subscription_id) = subscription_id else {
            unreachable!("missing subscription returned above");
        };
        let Some(deliver_to) = deliver_to else {
            return Ok(json!({"error": {
                "code": "invalid_request",
                "message": "deliver_to must be a string or null",
            }}));
        };
        match deliver_to {
            Some(agent_id) => match state.runtime.agent_registry.lookup(agent_id) {
                plexus_core::AgentLookup::Known => {
                    match state.store().set_subscription_deliver_to(
                        principal_key,
                        subscription_id,
                        Some(agent_id),
                    ) {
                        Ok(true) => json!({"result": {
                            "subscription_id": subscription_id,
                            "deliver_to": agent_id,
                        }}),
                        Ok(false) => {
                            json!({"error": {"code": "subscription_not_found", "message": "subscription was not found"}})
                        }
                        Err(error) => crate::wire::store_failure(
                            "subscription delivery target set",
                            "subscription delivery target could not be set",
                            &error,
                        ),
                    }
                }
                plexus_core::AgentLookup::Unknown => json!({"error": {
                    "code": "deliver_to_unknown_agent",
                    "message": "deliver_to does not name a known Fonso",
                }}),
                plexus_core::AgentLookup::Retired => json!({"error": {
                    "code": "deliver_to_agent_retired",
                    "message": "deliver_to names a retired Fonso",
                }}),
                plexus_core::AgentLookup::Unavailable => json!({"error": {
                    "code": "agent_registry_unavailable",
                    "message": "Fonso registry is unavailable; retry later",
                }}),
            },
            None => match state.store().set_subscription_deliver_to(
                principal_key,
                subscription_id,
                None,
            ) {
                Ok(true) => json!({"result": {
                    "subscription_id": subscription_id,
                    "deliver_to": Value::Null,
                }}),
                Ok(false) => {
                    json!({"error": {"code": "subscription_not_found", "message": "subscription was not found"}})
                }
                Err(error) => crate::wire::store_failure(
                    "subscription delivery target cleared",
                    "subscription delivery target could not be cleared",
                    &error,
                ),
            },
        }
    })
}

pub(super) fn facade_events_set_actor_source(
    call: &FacadeArguments<'_>,
) -> Result<Value, ModuleError> {
    let state = call.state;
    let arguments = call.arguments;
    let principal_key = call.principal_key;
    Ok({
        let Some(subscription_id) = subscription_id_arg(arguments) else {
            return Ok(
                json!({"error": {"code": "invalid_request", "message": "set_actor_source requires subscription_id"}}),
            );
        };
        // An explicit null clears; a missing key is refused, matching
        // `set_project` and `set_deliver_to`, so a misspelled field cannot
        // wipe the binding. An object is decoded through the closed
        // ActorSource shape before any store write, so malformed types or
        // unknown fields cannot be persisted as a complete-looking binding.
        let actor_source = match arguments.get("actor_source") {
            None => {
                return Ok(json!({"error": {
                    "code": "invalid_request",
                    "message": "set_actor_source requires actor_source (an object, or null to clear)",
                    "missing": ["actor_source"],
                }}));
            }
            Some(Value::Null) => None,
            Some(value) => match serde_json::from_value::<ActorSource>(value.clone()) {
                Ok(source) => Some(source),
                Err(error) => {
                    return Ok(json!({"error": {
                        "code": "invalid_request",
                        "message": format!("actor_source is invalid: {}", plexus_core::text::refusal_echo(&error.to_string()))
                    }}));
                }
            },
        };
        match state.store().set_subscription_actor_source(
            principal_key,
            subscription_id,
            actor_source.as_ref(),
        ) {
            Ok(true) => json!({"result": {
                "subscription_id": subscription_id,
                "actor_source": actor_source
            }}),
            Ok(false) => {
                json!({"error": {"code": "subscription_not_found", "message": "subscription was not found"}})
            }
            Err(error) => crate::wire::store_failure(
                "subscription actor source set",
                "subscription actor source could not be set",
                &error,
            ),
        }
    })
}

fn subscription_id_arg(arguments: &serde_json::Map<String, Value>) -> Option<&str> {
    arguments
        .get("subscription_id")
        .or_else(|| arguments.get("subscription"))
        .and_then(Value::as_str)
}

/// The refusal when Agents and Projects can't say what belongs to a Fonso.
/// Never `event_not_visible` or "not covered": a flow takes those as final,
/// while this one it retries.
pub(super) fn agent_projects_unavailable() -> Value {
    tool_error(
        "agent_projects_unavailable",
        "could not check which projects this Fonso belongs to; try again later",
    )
}

/// The projects whose events a Fonso may see, or the refusal to answer with.
pub(super) fn agent_projects(
    runtime: &ModuleRuntime,
    agent_id: &str,
) -> Result<std::collections::BTreeSet<String>, Value> {
    runtime
        .agent_projects
        .of(agent_id)
        .map_err(|plexus_core::agent_projects::ProjectsUnavailable| agent_projects_unavailable())
}

pub(super) fn event_get_reply(
    runtime: &ModuleRuntime,
    arguments: &serde_json::Map<String, Value>,
    principal_key: &str,
    route_scope: Option<&CallScope>,
    audience: Option<&flow_audience::Audience>,
    offer_v2_hint: bool,
    event_v1_has_v2: &mut bool,
) -> Value {
    let store: &PlexusStore = &runtime.store;
    let is_basal_flow = principal_key == principal::BASAL_PRINCIPAL
        && route_scope.is_some_and(|scope| scope.flow_id.is_some());
    let is_prefrontal = plexus_core::github::is_prefrontal(principal_key);
    if !is_basal_flow && !is_prefrontal {
        return tool_error(
            "events_get_carrier_refused",
            "events.get is restricted to reserved:basal on a flow route or reserved:prefrontal",
        );
    }
    let Some(event_key) = arguments.get("event_key").and_then(Value::as_str) else {
        return json!({
            "error": {
                "code": "invalid_request",
                "field": "event_key",
                "message": "get requires event_key",
            }
        });
    };
    if event_key.len() != 64
        || !event_key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return json!({
            "error": {
                "code": "invalid_request",
                "field": "event_key",
                "message": "event_key must be 64 lowercase hex characters",
            }
        });
    }
    let Some(event_name) = arguments.get("event_name").and_then(Value::as_str) else {
        return json!({
            "error": {
                "code": "invalid_request",
                "field": "event_name",
                "message": "get requires event_name",
            }
        });
    };
    // The source body is the default. V2 is an immutable stored envelope;
    // absent envelopes are refused without falling back to another version.
    let version = match arguments.get("version") {
        None => 1,
        Some(value) => match value.as_u64() {
            Some(version @ (1 | 2)) => version,
            _ => {
                return json!({
                    "error": {
                        "code": "invalid_request",
                        "field": "version",
                        "message": "version must be 1 or 2",
                    }
                });
            }
        },
    };

    // Who may see the event decides which reader is used:
    // - a flow run by Basal (the flow module) whose session the daemon stamped
    //   with an agent reads as that agent, so it sees only events from
    //   repositories bound to that agent's GitHub bot, items watched by that
    //   exact flow, and events stored under one of that agent's projects. The
    //   last rule needs no bot, so a Fonso hears about its own project's
    //   repository before anyone sets a bot up;
    // - every other caller, Prefrontal core included, reads only through its own
    //   events_consume grants, even on a route that carries an agent, so an
    //   agent's scope never widens a module's access.
    let agent_flow = plexus_core::scope::basal_flow_read_agent(principal_key, route_scope)
        .zip(route_scope.and_then(|scope| scope.flow_id.as_deref()));
    let read = |projects: Option<&std::collections::BTreeSet<String>>| {
        let reader = match agent_flow {
            Some((agent_id, flow_id)) => EventReader::AgentFlow {
                agent_id,
                flow_id,
                projects,
            },
            None => EventReader::Consumer {
                principal: principal_key,
            },
        };
        store.event_by_key_version(event_key, reader, plexus_core::now_ms(), version as u8)
    };
    let mut outcome = read(None);
    if let (Ok(EventLookupOutcome::ProjectsNeeded), Some((agent_id, _))) = (&outcome, agent_flow) {
        // The store is not held while the agent registry is asked.
        outcome = match agent_projects(runtime, agent_id) {
            Ok(projects) => read(Some(&projects)),
            Err(refusal) => return refusal,
        };
    }
    let repo = match &outcome {
        Ok(EventLookupOutcome::Found(event)) => Some(event.headers.repo.as_str()),
        Ok(EventLookupOutcome::PublicCheckPending { repo, .. }) => Some(repo.as_str()),
        _ => None,
    };
    if let (Some(audience), Some(repo)) = (audience, repo) {
        match flow_audience::try_repository_allowed(store, audience, repo) {
            Ok(true) => {}
            Ok(false) => return tool_error("event_not_visible", "event not visible"),
            Err(error) => {
                return crate::wire::store_failure(
                    "check event repository audience",
                    "event could not be read",
                    &error,
                );
            }
        }
    }
    match outcome {
        Ok(EventLookupOutcome::Found(event)) => {
            if event.event_name != event_name {
                tool_error(
                    "event_name_mismatch",
                    &format!(
                        "event_name mismatch: expected {}, got {}",
                        plexus_core::text::refusal_echo(&event.event_name),
                        plexus_core::text::refusal_echo(event_name)
                    ),
                )
            } else {
                *event_v1_has_v2 =
                    version == 1 && event.envelope_v2.is_some() && event.digest_v2.is_some();
                if event.body_omitted(version as u8) {
                    return crate::remaining_tool_guard::event_body_too_large(
                        offer_v2_hint && *event_v1_has_v2,
                    );
                }
                let (body, digest, published_at) = if version == 2 {
                    let (Some(body), Some(digest)) = (&event.envelope_v2, &event.digest_v2) else {
                        return tool_error("event_not_visible", "event not visible");
                    };
                    (body, digest, event.published_v2_at_ms)
                } else {
                    (&event.body, &event.digest, event.published_at_ms)
                };
                json!({
                    "result": {
                        "body": body,
                        "digest": digest,
                        "event_key": event.event_key,
                        "event_name": event.event_name,
                        "repo": event.headers.repo,
                        "published_at": published_at,
                    }
                })
            }
        }
        Ok(EventLookupOutcome::PublicCheckPending {
            event_name: stored_name,
            ..
        }) if stored_name == event_name => tool_error(
            "public_check_pending",
            "could not confirm this watch's repository is still public; try again later",
        ),
        Ok(EventLookupOutcome::NotFound)
            if runtime
                .hub_event_recovery_pending
                .load(std::sync::atomic::Ordering::Acquire) =>
        {
            tool_error(
                "event_not_yet_available",
                "could not check whether the hub has this event yet; try again later",
            )
        }
        Ok(
            EventLookupOutcome::NotFound
            | EventLookupOutcome::NotVisible
            | EventLookupOutcome::ProjectsNeeded
            | EventLookupOutcome::PublicCheckPending { .. },
        ) => tool_error("event_not_visible", "event not visible"),
        Err(error) => crate::wire::store_failure("read event", "event could not be read", &error),
    }
}
