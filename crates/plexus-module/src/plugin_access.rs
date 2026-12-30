//! The operator grant and Prefrontal's read/revoke switch for installed plugins.

use super::*;
use crate::app_causes::RefusalCause;
use crate::catalog_consumer::Fleet;
use crate::fleet_guard::writing;
use crate::routes::RouteBinding;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::Tap;
use plexus_core::causes::Why;
use plexus_core::fleet_guard::{
    prepare_switch, PageNames, PluginDescription, Preparation, PreparedRecord,
};
use plexus_core::storage::catalog_plugins::{
    Install, PluginAccessEntry, PluginAccessState, PluginGrantOutcome, PluginPairChange,
    PluginPairChangeCause,
};
use plexus_core::storage::fleet_guard::GrantRefused;
use plexus_core::storage::history_reports::PressBy;

pub(crate) const GET: &str = "plugin_access.get";
pub(crate) const LIST: &str = "plugin_access.list";
pub(crate) const GRANT: &str = "plugin_access.grant";
/// Draws up the permission that a person can sign instead of [`GRANT`] alone.
pub(crate) const PREPARE: &str = "plugin_access.prepare";
pub(crate) const REVOKE: &str = "plugin_access.revoke";

pub(super) const CONTAINER: &str = "container_b64url";

pub(super) fn is_service_method(method: &str) -> bool {
    matches!(method, GET | LIST | REVOKE)
}

/// The two steps of giving access. Whoever may take one may take the other.
pub(super) fn is_grant_method(method: &str) -> bool {
    matches!(method, GRANT | PREPARE)
}

/// What a phone route may call. The list is open; granting needs a
/// production release proof. Revoke is refused here on purpose: the phone
/// revokes through Cingulate's permissions.revoke under the shared
/// permission model, not through this per-plugin operation.
pub(super) fn phone_serves(binding: &RouteBinding, method: Option<&str>) -> bool {
    binding.phone_route
        && match method {
            Some(LIST) => true,
            Some(GRANT | PREPARE) => phone_has_production_proof(binding),
            _ => false,
        }
}

pub(super) fn phone_has_production_proof(binding: &RouteBinding) -> bool {
    binding.phone_route
        && binding.peer_build.as_deref() == Some(subc_protocol::BUILD_CLASS_PRODUCTION)
}

pub(super) fn paired_app_serves(binding: &RouteBinding, method: Option<&str>) -> bool {
    // A person can approve plugin access from a paired desktop, even when
    // the computer that hosts the plugin has no desktop app of its own.
    binding.connections_app
        && federated::is_callosum(Some(&binding.principal))
        && matches!(method, Some(LIST | GRANT | PREPARE | REVOKE))
}

pub(super) fn admits_grant(binding: &RouteBinding) -> bool {
    phone_serves(binding, Some(GRANT))
        || paired_app_serves(binding, Some(GRANT))
        || (matches!(binding.principal, Principal::Direct)
            && binding.mode == CallMode::Classic
            && binding.scope.is_none()
            && binding.federated_caller.is_none())
}

pub(super) fn validate_request(request: &serde_json::Map<String, Value>) -> Result<(), Value> {
    if let Some(field) = request
        .keys()
        .find(|field| !matches!(field.as_str(), "method" | "params"))
    {
        return Err(invalid(field, "unknown_field"));
    }
    Ok(())
}

pub(super) fn invalid(field: &str, reason: &str) -> Value {
    let field = plexus_core::text::refusal_echo(field);
    json!({"error":{"code":"invalid_request", "field":field, "reason":reason, "message":format!("{reason}: {field}")}})
}

fn parse(params: &Value) -> Result<(&str, &str), Value> {
    if let Some(params) = params.as_object() {
        if let Some(field) = params
            .keys()
            .find(|field| !matches!(field.as_str(), "agent_id" | "package"))
        {
            return Err(invalid(field, "unknown_field"));
        }
    } else if !params.is_null() {
        return Err(invalid("params", "object_required"));
    }
    let required = |field: &str| {
        params
            .get(field)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid(field, "string_required"))
    };
    Ok((required("agent_id")?, required("package")?))
}

#[derive(Debug)]
struct GrantParams<'a> {
    agent_id: &'a str,
    package: &'a str,
    /// For a local server, the settings digest the person saw. It's required there.
    server_digest: Option<&'a str>,
    /// The permission that the person signed for several computers.
    container: Option<Vec<u8>>,
}

/// `signed` tells whether a signed permission may come with the call.
fn parse_grant(params: &Value) -> Result<GrantParams<'_>, Value> {
    if let Some(fields) = params.as_object() {
        if let Some(field) = fields.keys().find(|field| {
            !["agent_id", "package", "server_digest", CONTAINER].contains(&field.as_str())
        }) {
            return Err(invalid(field, "unknown_field"));
        }
    } else if !params.is_null() {
        return Err(invalid("params", "object_required"));
    }
    let required = |field: &str| {
        params
            .get(field)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid(field, "string_required"))
    };
    let optional = |field: &str| params.get(field).map(|_| required(field)).transpose();
    let grant = GrantParams {
        agent_id: required("agent_id")?,
        package: required("package")?,
        server_digest: optional("server_digest")?,
        container: optional(CONTAINER)?
            .map(|text| {
                decode_container(text).ok_or_else(|| invalid(CONTAINER, "base64url_required"))
            })
            .transpose()?,
    };
    if grant.container.is_some() && grant.server_digest.is_some() {
        // A server that the person added is never shared.
        return Err(invalid("server_digest", "unknown_field"));
    }
    Ok(grant)
}

fn local_refusal(refusal: crate::local_mcp::LocalRefusal) -> Value {
    RefusalCause::before_change(refusal.why.clone())
        .reply(tool_error(refusal.code, refusal.message), None)
}

fn parse_list(params: &Value) -> Result<&str, Value> {
    if let Some(params) = params.as_object() {
        if let Some(field) = params
            .keys()
            .find(|field| !matches!(field.as_str(), "agent_id"))
        {
            return Err(invalid(field, "unknown_field"));
        }
    } else if !params.is_null() {
        return Err(invalid("params", "object_required"));
    }
    params
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| invalid("agent_id", "string_required"))
}

fn state_name(state: PluginAccessState) -> &'static str {
    match state {
        PluginAccessState::None => "none",
        PluginAccessState::Granted => "granted",
    }
}

fn state_reply(state: PluginAccessState) -> Value {
    json!({"result":{"state":state_name(state)}})
}

pub(crate) fn list_reply(entries: &[PluginAccessEntry]) -> Value {
    json!({"result":{"plugins":entries.iter().map(|entry| {
        let mut row = serde_json::Map::new();
        row.insert("package".into(), json!(entry.package));
        row.insert("state".into(), json!(state_name(entry.state)));
        if entry.limited {
            row.insert("limited".into(), json!(true));
        }
        if entry.shared {
            row.insert("shared".into(), json!(true));
        }
        if let Some(tag) = &entry.tag {
            row.insert("tag".into(), json!(tag));
        }
        if let Some(title) = &entry.title {
            row.insert("title".into(), json!(title));
        }
        if let Some(id) = &entry.permission_id {
            row.insert("permission_id".into(), json!(id));
        }
        if let Some(fleet) = &entry.fleet {
            row.insert("fleet".into(), json!(fleet));
        }
        Value::Object(row)
    }).collect::<Vec<_>>()}})
}

pub(super) async fn run(
    state: &ModuleState,
    binding: &RouteBinding,
    method: &str,
    request: &serde_json::Map<String, Value>,
    confirm: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let (agent_id, package) = match prepare(state, binding, method, request).await {
        Ok(target) => target,
        Err(reply) => return Ok(reply),
    };
    let place = binding.press_place();
    if place.is_some() {
        let title =
            match blocking_section(|| state.store().catalog_plugin_revoke_title(agent_id, package))
            {
                Ok(Some(title)) => title,
                Ok(None) => return Ok(state_reply(PluginAccessState::None)),
                Err(error) => {
                    return Ok(store_failure_at(
                        &error,
                        crate::app_causes::StorePhase::BeforeChange,
                    ))
                }
            };
        let agent = operator_confirmation::agent_name(state, agent_id).await;
        let question = plugin_question(agent_id, &agent, package, &title, false);
        if let Some(refusal) = confirm.check_question(state, REVOKE, &question).await? {
            return Ok(refusal);
        }
    }
    let by = place.map(|place| {
        PressBy::new(
            place,
            operator_confirmation::verified_after_confirmation(REVOKE),
        )
    });
    Ok(blocking_section(|| {
        revoke(state, binding, agent_id, package, by)
    }))
}

async fn prepare<'a>(
    state: &ModuleState,
    binding: &RouteBinding,
    method: &str,
    request: &'a serde_json::Map<String, Value>,
) -> Result<(&'a str, &'a str), Value> {
    let admitted = if binding.phone_route {
        phone_serves(binding, Some(method))
    } else {
        paired_app_serves(binding, Some(method))
            || (binding.mode == CallMode::Classic
                && binding.federated_caller.is_none()
                && match &binding.principal {
                    Principal::Direct => {
                        matches!(method, GET | LIST | REVOKE) && binding.scope.is_none()
                    }
                    Principal::Reserved { .. } => prefrontal_service(binding),
                    _ => false,
                })
    };
    if !admitted {
        return Err(tool_error(
            "plugin_access_service_required",
            "plugin access requires a Classic Prefrontal service route; the local operator can also read it",
        ));
    }
    validate_request(request)?;
    if method == LIST {
        let agent_id = parse_list(request.get("params").unwrap_or(&Value::Null))?;
        crate::fleet_guard::first_book::page(state, Some(agent_id), None).await;
        return Err(
            match blocking_section(|| {
                if prefrontal_service(binding) {
                    state.store().catalog_plugin_access_list(agent_id)
                } else {
                    state.store().catalog_plugin_access_for_operator(agent_id)
                }
            }) {
                Ok(entries) => list_reply(&entries),
                Err(error) => store_failure(&error),
            },
        );
    }
    let (agent_id, package) = parse(request.get("params").unwrap_or(&Value::Null))?;
    if method == GET {
        crate::fleet_guard::first_book::page(state, Some(agent_id), Some(package)).await;
        return Err(
            match blocking_section(|| {
                state
                    .store()
                    .catalog_plugin_grant_instance(agent_id, package)
            }) {
                Ok(Some(instance)) => {
                    json!({"result":{"state":"granted", "grant_instance":instance}})
                }
                Ok(None) => state_reply(PluginAccessState::None),
                Err(error) => store_failure(&error),
            },
        );
    }
    Ok((agent_id, package))
}

pub(super) fn prefrontal_service(binding: &RouteBinding) -> bool {
    !binding.phone_route
        && binding.mode == CallMode::Classic
        && binding.federated_caller.is_none()
        && matches!(&binding.principal, Principal::Reserved { module_id } if module_id == "prefrontal")
        && !binding
            .scope
            .as_ref()
            .is_some_and(|scope| scope.flow_id.is_some() || scope.acting_agent().is_some())
}

fn revoke(
    state: &ModuleState,
    binding: &RouteBinding,
    agent_id: &str,
    package: &str,
    by: Option<PressBy>,
) -> Value {
    let actor = principal::principal_key(&binding.principal);
    match run_write(state, |store| match by {
        Some(by) => store.switch_off_catalog_plugin_access(agent_id, package, &actor, by),
        None => store.revoke_catalog_plugin_access(agent_id, package, &actor),
    }) {
        Ok(changes) => {
            publish_changes(state, &changes);
            state_reply(PluginAccessState::None)
        }
        Err(error) => store_failure(&error),
    }
}

fn store_failure(error: &cortexkit_store::StoreError) -> Value {
    store_failure_at(error, crate::app_causes::StorePhase::Unproven)
}

fn store_failure_at(
    error: &cortexkit_store::StoreError,
    phase: crate::app_causes::StorePhase,
) -> Value {
    crate::app_causes::store_reply(
        "plugin access",
        "plugin access could not be read or changed",
        error,
        phase,
    )
}

const NOT_INSTALLED: (&str, &str) = (
    "plugin_not_installed",
    "the package does not have a reviewed plugin install",
);

fn not_installed(package: &str, title: Option<String>) -> Value {
    RefusalCause::before_change(Why::PluginGone {
        plugin: Some(plexus_core::causes::Thing {
            id: package.into(),
            name: title,
        }),
    })
    .reply(tool_error(NOT_INSTALLED.0, NOT_INSTALLED.1), None)
}

pub(super) fn recover(state: &ModuleState) -> Result<(), cortexkit_store::StoreError> {
    if let Some(changes) = state.store().recover_pending_catalog_plugin_grants()? {
        publish_recovery(state, &changes);
    }
    Ok(())
}

pub(super) fn run_write<T>(
    state: &ModuleState,
    write: impl FnOnce(&PlexusStore) -> Result<T, cortexkit_store::StoreError>,
) -> Result<T, cortexkit_store::StoreError> {
    recover(state)?;
    let result = write(state.store());
    if result.is_err() {
        recover(state)?;
    }
    result
}

/// The installed plugin, if its package was reviewed.
fn reviewed_install(
    state: &ModuleState,
    package: &str,
) -> Result<Option<Install>, cortexkit_store::StoreError> {
    let installs = state.store().catalog_plugin_installs()?;
    Ok(installs.into_iter().find(|install| {
        install.package == package
            && install.capability_tag.is_some()
            && install.capability_title.is_some()
    }))
}

/// Draw up "this Fonso may use this plugin" for all of the person's computers. It stores
/// nothing: the permission exists once it's signed and comes back with [`GRANT`].
pub(super) async fn prepare_grant(
    state: &ModuleState,
    params: &Value,
    fleet: &impl Fleet,
) -> Result<Value, ModuleError> {
    let (agent_id, package) = match parse(params) {
        Ok(fields) => fields,
        Err(refusal) => return Ok(refusal),
    };
    let only_here = || json!({"result": {"records": [], "reason": "this_computer_only"}});
    if plexus_core::storage::catalog_plugins::is_local_plugin(package) {
        return Ok(only_here());
    }
    let Some(place) = writing::place(state) else {
        return Ok(only_here());
    };
    let described = blocking_section(|| {
        let Some(install) = reviewed_install(state, package)? else {
            return Ok(None);
        };
        let title = install.capability_title.as_deref().unwrap_or_default();
        let title = catalog_consumer::plugin_title(package, title);
        let manifest = state.store().cached_manifest(&install.key)?;
        let plugin = PluginDescription::new(
            package,
            &title,
            &manifest,
            install.key_provider.as_deref(),
            &install.scopes,
        );
        Ok::<_, cortexkit_store::StoreError>(Some((title, plugin)))
    });
    let (title, plugin) = match described {
        Ok(Some((title, Some(plugin)))) => (title, plugin),
        Ok(Some((_, None))) => return Ok(only_here()),
        Ok(None) => return Ok(not_installed(package, None)),
        Err(error) => return Ok(store_failure(&error)),
    };
    let (name, computers) = tokio::join!(
        fleet.display_name(agent_id),
        writing::computer_names(state, &place.computers)
    );
    let name = match name {
        Ok(name) => name,
        Err(refusal) => return Ok(refusal.app_reply()),
    };
    let shared = &state.runtime.fleet_guard;
    let prepared = blocking_section(|| {
        prepare_switch(
            state.store(),
            &place,
            &plugin,
            &PageNames {
                agent_id,
                agent: Some(&name),
                computers: &computers,
            },
            shared.now_ms(),
            &mut || shared.new_record_id(),
        )
    });
    let prepared = match prepared {
        Ok(Preparation::Ready(prepared)) => prepared,
        Ok(Preparation::StaysHere(from_ms)) => return Ok(stays_here_reply(from_ms)),
        Ok(Preparation::Unavailable) => return Ok(only_here()),
        Err(error) => return Ok(store_failure(&error)),
    };
    Ok(prepared_reply(
        state,
        prepared,
        Signing::everyday(state),
        json!({agent_id: name}),
        json!({package: title}),
    ))
}

pub(super) fn stays_here_reply(from_ms: u64) -> Value {
    json!({"result": {"records": [], "reason": "stays_here", "from_ms": from_ms}})
}

/// What the person does so that their device signs.
#[derive(Clone, Copy)]
pub(super) enum Signing {
    Tap,
    /// "Verify it's you".
    Check,
}

impl Signing {
    /// For an everyday permission, as the person's setting has it at this moment. It asks
    /// Approvals.
    pub(super) fn everyday(state: &ModuleState) -> Self {
        match crate::fleet_guard::tap(state) {
            Tap::Allowed => Self::Tap,
            _ => Self::Check,
        }
    }
}

/// What an app needs in order to show a permission, have it signed and publish it.
pub(super) fn prepared_reply(
    state: &ModuleState,
    prepared: PreparedRecord,
    signing: Signing,
    names: Value,
    subject_names: Value,
) -> Value {
    let mut reply = json!({"result": {
        "records": [{
            "record_b64url": URL_SAFE_NO_PAD.encode(prepared.record),
            "payload_b64url": URL_SAFE_NO_PAD.encode(prepared.payload),
            "card": prepared.card,
            "lines": prepared.lines,
            "signing": match signing {
                Signing::Tap => "tap",
                Signing::Check => "check",
            },
        }],
        "names": names,
        "subject_names": subject_names,
        "computers": prepared.computers,
    }});
    let approvals = state.runtime.engine.consent_card_client();
    if approvals.is_some_and(|approvals| blocking_section(|| approvals.takes_names_of_grants())) {
        // The app hands the signed permission to Approvals. It can't always see for itself what
        // Approvals takes: on a phone or a paired computer it only knows the operations.
        reply["result"]["publish_accepts"] = json!(["subject_names"]);
    }
    reply
}

/// The signature in a request of an app, taken out of its base64url.
pub(super) fn decode_container(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// Code and message for a signed permission that wasn't taken, and whether the same call can work
/// later. `None` when it's the request itself that is wrong.
pub(super) fn grant_refusal(
    refused: GrantRefused,
) -> Option<(&'static str, &'static str, bool, Why)> {
    Some(match refused {
        GrantRefused::Invalid => return None,
        GrantRefused::NotInstalled => (NOT_INSTALLED.0, NOT_INSTALLED.1, false, Why::PluginGone { plugin: None }),
        GrantRefused::Changed => (
            "grant_changed",
            "what was signed doesn't count here any more; prepare it again and let the person read it",
            false,
            Why::PermissionOutdated,
        ),
        GrantRefused::SignerUnknown => (
            "signer_unknown",
            "this computer doesn't know the device that signed yet",
            true,
            Why::DeviceUnknown,
        ),
        GrantRefused::CatchingUp => (
            "resync_pending",
            "this computer is still catching up with the others",
            true,
            Why::CatchingUp,
        ),
        GrantRefused::Full => (
            "state_full",
            "there's no room for another shared permission now",
            true,
            Why::SharedPermissionsFull,
        ),
    })
}

/// A signed permission needs no second question: the signature is the person's yes.
fn grant_signed(state: &ModuleState, agent_id: &str, package: &str, container: &[u8]) -> Value {
    match writing::take_grant(state, container, agent_id, package) {
        Ok(Ok(_)) => state_reply(PluginAccessState::Granted),
        Ok(Err(refused)) => match grant_refusal(refused) {
            Some((code, message, retryable, why)) => {
                let mut reply = tool_error(code, message);
                if retryable {
                    reply["error"]["retryable"] = json!(true);
                }
                RefusalCause::before_change(why).reply(reply, None)
            }
            None => invalid(CONTAINER, "not_this_permission"),
        },
        Err(error) => store_failure(&error),
    }
}

pub(super) async fn grant(
    state: &ModuleState,
    route: RouteFrameContext,
    writer: &mpsc::Sender<Frame>,
    bindings: &RouteBindings,
    params: &Value,
    fleet: &impl Fleet,
) -> Result<Value, ModuleError> {
    let GrantParams {
        agent_id,
        package,
        server_digest,
        container,
    } = match parse_grant(params) {
        Ok(fields) => fields,
        Err(refusal) => return Ok(refusal),
    };
    if let Some(container) = container {
        return Ok(blocking_section(|| {
            grant_signed(state, agent_id, package, &container)
        }));
    }
    let preparation = blocking_section(|| {
        recover(state)?;
        let install = reviewed_install(state, package)?;
        let access = match install {
            Some(_) => state
                .store()
                .catalog_plugin_access_state(agent_id, package)?,
            None => PluginAccessState::None,
        };
        Ok::<_, cortexkit_store::StoreError>((install, access))
    });
    let (install, access) = match preparation {
        Ok((Some(install), access)) => (install, access),
        Ok((None, _)) => return Ok(not_installed(package, None)),
        Err(error) => return Ok(store_failure(&error)),
    };
    if access == PluginAccessState::Granted {
        return Ok(state_reply(access));
    }
    // A local server's program must still be the one the person saw.
    if let Err(refusal) = blocking_section(|| check_local_grant(state, package, server_digest)) {
        return Ok(refusal);
    }
    let name = match fleet.display_name(agent_id).await {
        Ok(name) => name,
        Err(refusal) => return Ok(refusal.app_reply()),
    };
    let question = plugin_question(
        agent_id,
        &name,
        package,
        install.capability_title.as_deref().unwrap_or_default(),
        true,
    );
    let confirmed =
        operator_confirmation::confirm(GRANT, &question, route, writer, &bindings.control_replies)
            .await;
    if let Err(refusal) = confirmed {
        return Ok(blocking_section(|| {
            let reply = operator_confirmation::audit_refusal(state, GRANT, &refusal);
            if refusal.code == "operator_confirmation_declined" {
                reply
            } else {
                operator_confirmation::app_check_cause(&refusal, reply)
            }
        }));
    }
    let Some(binding) = bindings.binding(route.channel, route.epoch)? else {
        let refusal = operator_confirmation::Refusal {
            code: "operator_confirmation_unavailable",
            reason: "the caller route closed while waiting for you to verify it's you".to_string(),
            causes: None,
        };
        return Ok(blocking_section(|| {
            let reply = operator_confirmation::audit_refusal(state, GRANT, &refusal);
            operator_confirmation::app_check_cause(&refusal, reply)
        }));
    };
    let by = binding.press_place().map(|place| {
        PressBy::new(
            place,
            operator_confirmation::verified_after_confirmation(GRANT),
        )
    });
    Ok(blocking_section(|| {
        // The settings can change while the person answers.
        if let Err(refusal) = check_local_grant(state, package, server_digest) {
            return refusal;
        }
        match run_write(state, |store| {
            store.switch_on_catalog_plugin_access(
                agent_id,
                package,
                &install.manifest_sha256,
                server_digest,
                &fresh_request_id(),
                by,
            )
        }) {
            Ok(PluginGrantOutcome::NotInstalled) => {
                not_installed(package, install.capability_title)
            }
            Ok(PluginGrantOutcome::ServerChanged) => {
                local_refusal(crate::local_mcp::SERVER_CHANGED)
            }
            Ok(PluginGrantOutcome::InstallChanged) => {
                RefusalCause::before_change(Why::ChangedMeanwhile).reply(
                    tool_error(
                        "plugin_install_changed",
                        "the plugin install changed while waiting for you to verify it's you",
                    ),
                    None,
                )
            }
            Ok(PluginGrantOutcome::Applied {
                state: access,
                pair_changes,
            }) => {
                publish_changes(state, &pair_changes);
                if access == PluginAccessState::Granted {
                    state_reply(access)
                } else {
                    crate::wire::store_failure(
                        "plugin access grant",
                        "plugin access could not be granted",
                        &"grant pair was not minted",
                    )
                }
            }
            Err(error) => store_failure(&error),
        }
    }))
}

/// For a local server, require the digest the person saw and check it against
/// the recorded entry and the adapter's current one. Other packages must not
/// carry a digest.
fn check_local_grant(
    state: &ModuleState,
    package: &str,
    server_digest: Option<&str>,
) -> Result<(), Value> {
    let local = state
        .store()
        .local_server_for_package(package)
        .map_err(|error| store_failure_at(&error, crate::app_causes::StorePhase::BeforeChange))?;
    use plexus_core::storage::catalog_plugins::LocalServer;
    // A package that is not installed is refused later as not installed.
    let Some((connection_id, local)) = local else {
        return Ok(());
    };
    match (local, server_digest) {
        (LocalServer::NotLocal, None) => Ok(()),
        (LocalServer::NotLocal, Some(_)) => Err(invalid("server_digest", "unknown_field")),
        (_, None) => Err(invalid("server_digest", "string_required")),
        // A local server whose record cannot be read is never granted.
        (LocalServer::Unreadable, Some(_)) => Err(local_refusal(crate::local_mcp::SERVER_CHANGED)),
        (LocalServer::Record(recorded), Some(seen)) => {
            crate::local_mcp::still_reviewed(state, &connection_id, &recorded, seen)
                .map_err(local_refusal)
        }
    }
}

pub(super) fn plugin_question(
    agent_id: &str,
    name: &str,
    package: &str,
    title: &str,
    grant: bool,
) -> operator_confirmation::Question {
    use plexus_core::card_words::{questions::Phrase, Thing};
    let fonso = Thing::new(
        agent_id,
        if name.trim().is_empty() {
            agent_id
        } else {
            name
        },
    );
    let plugin = Thing::new(
        package,
        if title.trim().is_empty() {
            package
        } else {
            title
        },
    );
    if grant {
        Phrase::LetUsePlugin { fonso, plugin }.into()
    } else {
        Phrase::StopPlugin { fonso, plugin }.into()
    }
}

pub(super) fn publish_changes(state: &ModuleState, changes: &[PluginPairChange]) {
    if !changes.is_empty() {
        state.runtime.catalog_plugin_wakes.uses.changed(changes);
        if let Some(sink) = state.runtime.catalog_plugin_wakes.access_sink.get() {
            sink.changed(changes);
        }
        crate::plugin_skills::publish_changes(
            state,
            changes
                .iter()
                .filter(|change| {
                    !plexus_core::storage::catalog_plugins::is_local_plugin(&change.package)
                })
                .map(|change| change.agent_id.clone())
                .collect(),
        );
    }
}

pub(super) fn publish_recovery(state: &ModuleState, changes: &[PluginPairChange]) {
    publish_changes(state, changes);
    state.runtime.catalog_plugin_wakes.uses.recovered();
}

pub(super) fn event_body(change: &PluginPairChange) -> Value {
    let cause = match change.cause {
        PluginPairChangeCause::Granted => "granted",
        PluginPairChangeCause::Revoked => "revoked",
        PluginPairChangeCause::ToolsChanged => "tools_changed",
    };
    let mut body = json!({
        "agent_id":change.agent_id, "package":change.package, "state":state_name(change.state),
        "grant_instance":change.grant_instance, "cause":cause,
    });
    // A missing name or summary is left out rather than sent as null or "".
    let base = body.clone();
    for (member, value) in [("title", &change.title), ("summary", &change.summary)] {
        if let Some(text) = value.as_deref().filter(|text| !text.trim().is_empty()) {
            body[member] = json!(text);
        }
    }
    // The bus refuses bodies over 4096 bytes. Losing the name is better
    // than losing the notice.
    if body.to_string().len() > crate::bus::PLUGIN_ACCESS_BODY_LIMIT {
        return base;
    }
    body
}

pub(super) fn bus_sink(
    bus: Arc<crate::bus::RouteFactBus>,
) -> Arc<dyn crate::catalog_consumer::activation::PluginAccessSink> {
    Arc::new(move |changes: &[PluginPairChange]| {
        let mut notices: Vec<_> = changes.iter().collect();
        notices.sort_unstable_by(|a, b| (&a.package, &a.agent_id).cmp(&(&b.package, &b.agent_id)));
        let notices: Vec<_> = notices
            .into_iter()
            .map(|change| {
                let body = event_body(change).to_string().into_bytes();
                (change.agent_id.clone(), change.package.clone(), body)
            })
            .collect();
        let bus = Arc::clone(&bus);
        tokio::spawn(async move {
            for (agent, package, body) in notices {
                if let Err(code) = bus.publish_plugin_access(&agent, &package, body).await {
                    tracing::warn!(
                        target: "bus",
                        %code,
                        "plugin_access_changed notice not published"
                    );
                }
            }
        });
    })
}

#[cfg(test)]
pub(crate) mod tests {
    mod skills;

    mod phone_routes;
    mod revoke_confirmation;
    mod shared;
    mod use_reports;

    use super::*;
    use plexus_core::storage::catalog_plugins::{
        PluginCapability, PluginPackageAccess, ReviewedPlugin, PLUGIN_CARRIER,
    };
    use plexus_core::test_scratch::Scratch;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;
    use std::time::Duration;
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
    use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
    use subc_protocol::{BindIdentity, ErrorBody, RouteTarget};

    const A: &str = "agent_0000000000000001";
    const B: &str = "agent_0000000000000002";
    const PACKAGE: &str = "@cortexkit/plugin-notion";
    const CONNECTION: &str = "plugin-ck__notion";
    const TITLE: &str = "Notion workspace";

    pub(crate) struct FixtureFleet(Result<Value, catalog_consumer::Refusal>);

    impl FixtureFleet {
        /// A fleet whose `agent.fleet_identity` result is `identity`.
        pub(crate) fn listing(identity: Value) -> Self {
            Self(Ok(identity))
        }
    }

    impl Fleet for FixtureFleet {
        async fn identity(&self) -> Result<Value, catalog_consumer::Refusal> {
            self.0.clone()
        }
    }

    fn fleet() -> Value {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json"
        ))
        .unwrap();
        vectors[0]["reply"]["result"].clone()
    }

    type Notices = Arc<Mutex<Vec<Value>>>;

    /// The `plugin_access_changed` body for the Notion fixture install.
    fn notice(agent: &str, state: &str, instance: &str) -> Value {
        let cause = if state == "granted" {
            "granted"
        } else {
            "revoked"
        };
        json!({"agent_id":agent, "package":PACKAGE, "state":state, "cause":cause,
            "grant_instance":instance,
            "title":TITLE, "summary":"Finds pages in a workspace."})
    }

    fn instance(store: &PlexusStore, agent: &str) -> String {
        store
            .catalog_plugin_grant_instance(agent, PACKAGE)
            .unwrap()
            .unwrap()
    }

    fn module(
        store: Arc<PlexusStore>,
        identity: FixtureFleet,
    ) -> (Arc<ModuleState>, Notices, Arc<MockTransport>) {
        let notices = Notices::default();
        let sink = notices.clone();
        let transport = Arc::new(MockTransport::default());
        let mut runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            transport.clone(),
        );
        runtime.plugin_access_fleet = Some(identity);
        assert!(runtime
            .catalog_plugin_wakes
            .access_sink
            .set(Arc::new(move |changes: &[PluginPairChange]| {
                sink.lock().unwrap().extend(changes.iter().map(event_body));
            }))
            .is_ok());
        (
            Arc::new(ModuleState {
                health: Arc::new(health::HealthState::new()),
                runtime,
            }),
            notices,
            transport,
        )
    }

    const PACKAGE_TWO: &str = "@cortexkit/plugin-drive";
    const TITLE_TWO: &str = "Drive files";

    pub(crate) fn install(store: &PlexusStore, version: &str, with_metadata: bool) {
        install_one(
            store,
            PACKAGE,
            "ck__notion",
            "Notion display",
            TITLE,
            "plugin:notion/v1",
            "notion_search",
            version,
            with_metadata,
        );
    }

    fn install_drive(store: &PlexusStore) {
        install_one(
            store,
            PACKAGE_TWO,
            "ck__drive",
            "Drive display",
            TITLE_TWO,
            "plugin:drive/v1",
            "drive_search",
            "v1",
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn install_one(
        store: &PlexusStore,
        package: &str,
        key: &str,
        display: &str,
        title: &str,
        tag: &str,
        tool: &str,
        version: &str,
        with_metadata: bool,
    ) {
        // The apply call takes a complete target view: every installed
        // package that is neither reviewed nor unchanged is removed. Keep
        // the other installs unchanged so a test can install two plugins.
        let installed = store.catalog_plugin_installs().unwrap();
        let unchanged: BTreeSet<&str> = installed
            .iter()
            .map(|row| row.package.as_str())
            .filter(|name| *name != package)
            .collect();
        let manifest = plexus_core::ingest_value(json!({
            "schema_version":1, "key":key, "name":display, "description":"Plugin fixture", "tier":"S2",
            "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
            "transport":{"kind":"mcp_remote", "url":"https://example.test/mcp"}, "auth":{"mode":"none"},
            "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
            "actions_baseline":[{"name":"search", "risk":"read", "input_schema":{"type":"object"}}],
            "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
        })).unwrap();
        let review = ReviewedPlugin {
            package: package.into(),
            version: version.into(),
            manifest_sha256: version.into(),
            archive_sha256: "archive".into(),
            key_provider: None,
            scopes: Default::default(),
            manifest,
        };
        if with_metadata {
            let access = PluginPackageAccess {
                capability: PluginCapability {
                    tag: tag.into(),
                    title: title.into(),
                    summary: "Finds pages in a workspace.".into(),
                    guide: "Guide".into(),
                },
                tool_names: BTreeSet::from([tool.into()]),
                picks: None,
            };
            store
                .apply_catalog_plugins_with_access(
                    version,
                    &[review],
                    &unchanged,
                    &BTreeMap::from([(package.into(), access)]),
                )
                .unwrap();
        } else {
            store
                .apply_catalog_plugins(version, &[review], &unchanged)
                .unwrap();
        }
    }

    fn reserved(module_id: &str) -> Principal {
        Principal::Reserved {
            module_id: module_id.into(),
        }
    }

    async fn bind(
        state: &Arc<ModuleState>,
        principal: Principal,
        mode: CallMode,
        scope: Option<subc_protocol::scope::ScopeStamp>,
    ) -> Arc<RouteBindings> {
        let routes = Arc::new(RouteBindings::new());
        let body = serde_json::to_vec(&ModuleControlRequest::RouteBind {
            route_channel: 17,
            epoch: 3,
            target: RouteTarget::ManagementSurface {
                module_id: DEFAULT_MODULE_ID.into(),
            },
            identity: BindIdentity::new("plugin-access-test", "session"),
            principal: Some(principal),
            scope,
            call_mode: Some(mode),
            role_versions: None,
            consumer_capabilities: None,
            admission_facts: None,
        })
        .unwrap();
        let response = bind_wire(state, &routes, body).await;
        assert_eq!(
            response.header.ty,
            FrameType::Response,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        routes
    }

    async fn bind_wire(
        state: &Arc<ModuleState>,
        routes: &Arc<RouteBindings>,
        body: Vec<u8>,
    ) -> Frame {
        let bind = Frame::build(FrameType::Request, wire::control_flags(), 0, 0, 1, body).unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        handle_control_request(bind, &writer, state, routes)
            .await
            .unwrap();
        recv_within(
            replies.recv(),
            crate::bounded::HANG_GUARD,
            "plugin access route bind",
        )
        .await
    }

    fn request(method: &str, agent_id: &str) -> Value {
        request_for(method, agent_id, PACKAGE)
    }

    fn request_for(method: &str, agent_id: &str, package: &str) -> Value {
        json!({"method":method,"params":{"agent_id":agent_id,"package":package}})
    }

    struct Call {
        replies: mpsc::Receiver<Frame>,
        worker: tokio::task::JoinHandle<Result<(), ModuleError>>,
        routes: Arc<RouteBindings>,
    }

    impl Call {
        fn start(state: &Arc<ModuleState>, routes: &Arc<RouteBindings>, body: Value) -> Self {
            Self::dispatch(state, routes, body, false)
        }

        fn on_wire(state: &Arc<ModuleState>, routes: &Arc<RouteBindings>, body: Value) -> Self {
            Self::dispatch(state, routes, body, true)
        }

        fn dispatch(
            state: &Arc<ModuleState>,
            routes: &Arc<RouteBindings>,
            body: Value,
            full_dispatch: bool,
        ) -> Self {
            let frame = Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                17,
                3,
                5,
                serde_json::to_vec(&body).unwrap(),
            )
            .unwrap();
            let (writer, replies) = mpsc::channel(4);
            let state = state.clone();
            let worker_routes = routes.clone();
            let worker = tokio::spawn(async move {
                if full_dispatch {
                    assert!(handle_frame(frame, &writer, &state, &worker_routes).await?);
                    Ok(())
                } else {
                    handle_tool_request(frame, &writer, &state, &worker_routes).await
                }
            });
            Self {
                replies,
                worker,
                routes: routes.clone(),
            }
        }

        async fn prompt(&mut self, operation: &str, summary: &str) -> Frame {
            let frame = recv_within(
                self.replies.recv(),
                crate::bounded::HANG_GUARD,
                "operator prompt",
            )
            .await;
            assert_eq!(frame.header.ty, FrameType::Request);
            assert_eq!(frame.header.channel, 0);
            let prompt: OperatorConfirmRequest = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(prompt.operation.as_deref(), Some(operation));
            assert_eq!(prompt.summary, summary);
            assert!(operator_confirmation::valid_summary(&prompt.summary));
            frame
        }

        fn answer(&self, prompt: Frame, error: Option<&str>) {
            let (ty, body) = match error {
                Some(code) => (
                    FrameType::Error,
                    serde_json::to_vec(&ErrorBody::new(code, "Fixture operator response")).unwrap(),
                ),
                None => (
                    FrameType::Response,
                    serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
                ),
            };
            let answer = Frame::build_with_version(
                prompt.header.ver,
                ty,
                wire::control_flags(),
                0,
                0,
                prompt.header.corr,
                body,
            )
            .unwrap();
            assert!(self.routes.control_replies.complete(answer));
        }

        async fn reply(mut self) -> Value {
            let reply = recv_within(
                self.replies.recv(),
                crate::bounded::HANG_GUARD,
                "plugin access route reply",
            )
            .await;
            assert_eq!(reply.header.channel, 17, "unexpected operator confirmation");
            self.worker.await.unwrap().unwrap();
            serde_json::from_slice(&reply.body).unwrap()
        }
    }

    async fn switch(
        state: &Arc<ModuleState>,
        routes: &Arc<RouteBindings>,
        method: &str,
        agent: &str,
    ) -> Value {
        Call::start(state, routes, request(method, agent))
            .reply()
            .await
    }

    async fn get_for(
        state: &Arc<ModuleState>,
        routes: &Arc<RouteBindings>,
        agent: &str,
        package: &str,
    ) -> Value {
        Call::start(state, routes, request_for(GET, agent, package))
            .reply()
            .await
    }

    async fn list(state: &Arc<ModuleState>, routes: &Arc<RouteBindings>, agent: &str) -> Value {
        Call::start(
            state,
            routes,
            json!({"method":LIST,"params":{"agent_id":agent}}),
        )
        .reply()
        .await
    }

    async fn approve(
        state: &Arc<ModuleState>,
        routes: &Arc<RouteBindings>,
        agent: &str,
        summary: &str,
    ) -> Value {
        let mut call = Call::start(state, routes, request(GRANT, agent));
        let frame = call.prompt(GRANT, summary).await;
        call.answer(frame, None);
        call.reply().await
    }

    fn take(notices: &Notices) -> Vec<Value> {
        std::mem::take(&mut *notices.lock().unwrap())
    }

    pub(crate) async fn get_from_direct(store: Arc<PlexusStore>, agent: &str) -> Value {
        let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        switch(&state, &direct, GET, agent).await
    }

    fn pin(file: &str, actual: Value) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/plugin-access-v1")
            .join(file);
        let bytes = format!("{}\n", serde_json::to_string_pretty(&actual).unwrap());
        if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() == Ok("1") {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(bytes, std::fs::read_to_string(path).unwrap());
        }
    }

    #[test]
    fn manifest_registers_switch_operations_without_grant_auto_confirmation() {
        use subc_protocol::manifest::{ManagementOperationKind, ProviderRole};
        let manifest = manifest::build(DEFAULT_MODULE_ID);
        let operations = manifest
            .provides
            .iter()
            .find_map(|provider| match provider {
                ProviderRole::ManagementSurface { operations, .. } => Some(operations),
                _ => None,
            })
            .unwrap();
        for (name, kind) in [
            (GET, ManagementOperationKind::Query),
            (LIST, ManagementOperationKind::Query),
            (GRANT, ManagementOperationKind::Mutate),
            (PREPARE, ManagementOperationKind::Query),
            (REVOKE, ManagementOperationKind::Mutate),
        ] {
            assert_eq!(
                operations
                    .iter()
                    .filter(|op| op.name == name && op.kind == kind)
                    .count(),
                1
            );
        }
        assert!(manifest
            .confirm_operations
            .unwrap()
            .iter()
            .all(|op| op != GRANT));
    }

    #[test]
    fn grant_instance_is_not_accepted_as_input() {
        let params = json!({"agent_id":A, "package":PACKAGE, "grant_instance":"opaque"});
        assert_eq!(
            parse(&params).unwrap_err(),
            invalid("grant_instance", "unknown_field")
        );
        assert_eq!(
            parse_grant(&params).unwrap_err(),
            invalid("grant_instance", "unknown_field")
        );
    }

    #[test]
    fn notice_body_omits_a_missing_or_blank_title_or_summary() {
        let change = |title: Option<&str>, summary: Option<&str>| PluginPairChange {
            package: PACKAGE.into(),
            agent_id: A.into(),
            state: PluginAccessState::Granted,
            cause: PluginPairChangeCause::Granted,
            grant_instance: "fixture-instance".into(),
            title: title.map(Into::into),
            summary: summary.map(Into::into),
        };
        assert_eq!(
            event_body(&change(Some(TITLE), None)),
            json!({"agent_id":A, "package":PACKAGE, "state":"granted", "cause":"granted",
                "grant_instance":"fixture-instance", "title":TITLE})
        );
        assert_eq!(
            event_body(&change(Some(" "), Some(""))),
            json!({"agent_id":A, "package":PACKAGE, "state":"granted", "cause":"granted",
                "grant_instance":"fixture-instance"})
        );
        // Labels that would push the body over the bus limit are dropped,
        // not the notice.
        let long = "x".repeat(crate::bus::PLUGIN_ACCESS_BODY_LIMIT);
        assert_eq!(
            event_body(&change(Some(TITLE), Some(&long))),
            json!({"agent_id":A, "package":PACKAGE, "state":"granted", "cause":"granted",
                "grant_instance":"fixture-instance"})
        );
    }

    #[tokio::test]
    async fn switch_history_distinguishes_confirmed_grant_from_potentially_silent_revoke() {
        use crate::history_reports::take_test_report;
        use plexus_core::storage::history_reports::ReportKind;
        let store = Arc::new(test_support::open_memory_store("plugin switch history"));
        install(&store, "v1", true);
        let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        crate::operator_question_tests::enable(&direct);
        let mut grant = Call::start(&state, &direct, request(GRANT, A));
        let prompt = grant.prompt(GRANT, "let Ada use Notion workspace").await;
        crate::operator_question_tests::record(
            &serde_json::from_slice(&prompt.body).unwrap(),
            "ask_let_use_plugin",
        );
        grant.answer(prompt, None);
        assert_eq!(grant.reply().await["result"]["state"], "granted");
        let given = take_test_report(&store, ReportKind::Given).unwrap();
        assert_eq!(given["pressed"], "plugin_on");
        assert_eq!(
            given["by"],
            json!({"place":"this_computer","verified":true})
        );

        let mut revoke = Call::start(&state, &direct, request(REVOKE, A));
        let prompt = revoke
            .prompt(REVOKE, "stop Ada using Notion workspace")
            .await;
        crate::operator_question_tests::record(
            &serde_json::from_slice(&prompt.body).unwrap(),
            "ask_stop_plugin",
        );
        revoke.answer(prompt, None);
        assert_eq!(revoke.reply().await, json!({"result":{"state":"none"}}));
        let removed = take_test_report(&store, ReportKind::Removed).unwrap();
        assert_eq!(removed["pressed"], "plugin_off");
        assert_eq!(removed["by"], json!({"place":"this_computer"}));
    }

    #[tokio::test]
    async fn switch_round_trip_pins_replies_and_committed_notices() {
        let store = Arc::new(test_support::open_memory_store("plugin-switch"));
        install(&store, "v1", true);
        let (state, notices, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let none = switch(&state, &service, GET, A).await;
        assert_eq!(none, json!({"result":{"state":"none"}}));

        let grant = approve(&state, &direct, A, "let Ada use Notion workspace").await;
        let granted = switch(&state, &service, GET, A).await;
        assert_eq!(grant, json!({"result":{"state":"granted"}}));
        let a = granted["result"]["grant_instance"].as_str().unwrap();
        assert_eq!(a, instance(&store, A));
        let mut published = take(&notices);
        assert_eq!(published, [notice(A, "granted", a)]);
        assert_eq!(switch(&state, &direct, GRANT, A).await, grant);
        assert_eq!(switch(&state, &direct, GET, A).await, granted);
        assert!(take(&notices).is_empty());

        assert_eq!(
            approve(&state, &direct, B, "let Lin use Notion workspace").await,
            grant
        );
        let b = instance(&store, B);
        assert_eq!(take(&notices), [notice(B, "granted", &b)]);
        let grants = store.list_all_grants("direct").unwrap();
        assert_eq!(
            grants.iter().filter(|g| g.state == "until_revoked").count(),
            3
        );
        let revoke = switch(&state, &service, REVOKE, A).await;
        assert_eq!(revoke, none);
        assert_eq!(take(&notices), [notice(A, "none", a)]);
        assert_eq!(
            switch(&state, &service, GET, B).await["result"]["grant_instance"],
            b
        );
        assert_eq!(switch(&state, &service, REVOKE, A).await, none);
        assert!(take(&notices).is_empty());
        assert_eq!(
            approve(&state, &direct, A, "let Ada use Notion workspace").await,
            grant
        );
        let second_grants = store.list_all_grants("direct").unwrap();
        assert_eq!(
            second_grants
                .iter()
                .filter(|g| g.state == "until_revoked")
                .count(),
            3
        );
        assert_eq!(
            second_grants
                .iter()
                .filter(|g| !grants.iter().any(|old| old.grant_id == g.grant_id))
                .count(),
            1
        );
        let regranted = instance(&store, A);
        assert_ne!(regranted, a);
        assert_eq!(take(&notices), [notice(A, "granted", &regranted)]);
        let headers: BTreeMap<_, _> = crate::bus::plugin_access_headers(A, PACKAGE)
            .unwrap()
            .into_iter()
            .collect();
        let mut granted = granted;
        granted["result"]["grant_instance"] = json!("<grant-instance>");
        published[0]["grant_instance"] = json!("<grant-instance>");
        pin(
            "switch.json",
            json!({"grant":grant,"get_granted":granted,"get_none":none,"revoke":revoke,
            "plugin_access_changed":{"version":1,"headers":headers,"body":published[0]}}),
        );
    }

    #[tokio::test]
    async fn confirmation_refusals_each_audit_once_and_do_not_mint() {
        let store = Arc::new(test_support::open_memory_store("plugin-decline"));
        install(&store, "v1", true);
        let (state, notices, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let mut refusals = serde_json::Map::new();
        for (error, code) in [
            (Some("operator_declined"), "operator_confirmation_declined"),
            (
                Some("operator_presence_unavailable"),
                "operator_confirmation_unavailable",
            ),
            (None, "operator_confirmation_unavailable"),
        ] {
            let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
            let mut call = Call::start(&state, &direct, request(GRANT, A));
            let frame = call.prompt(GRANT, "let Ada use Notion workspace").await;
            if error.is_none() {
                direct.remove(17, 3).unwrap();
            }
            call.answer(frame, error);
            let reply = call.reply().await;
            assert_eq!(reply["error"]["code"], code);
            refusals.insert(error.unwrap_or("route_closed").into(), reply);
            let audit = store.list_audit("direct").unwrap();
            let audit: Vec<_> = audit
                .iter()
                .filter(|record| record.action.as_deref() == Some(GRANT))
                .collect();
            assert_eq!(audit.len(), refusals.len());
            assert!(audit.iter().all(|record| record.decision == "deny"));
            assert!(store.list_all_grants("direct").unwrap().is_empty());
            assert!(take(&notices).is_empty());
            assert_eq!(
                switch(&state, &service, GET, A).await["result"]["state"],
                "none"
            );
        }
        pin("switch-confirmation-refusals.json", Value::Object(refusals));
    }

    #[tokio::test]
    async fn concurrent_confirmations_share_one_pair_and_event() {
        let store = Arc::new(test_support::open_memory_store("plugin-concurrent"));
        install(&store, "v1", true);
        let (state, notices, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let mut first = Call::start(&state, &direct, request(GRANT, A));
        let mut second = Call::start(&state, &direct, request(GRANT, A));
        let first_prompt = first.prompt(GRANT, "let Ada use Notion workspace").await;
        let second_prompt = second.prompt(GRANT, "let Ada use Notion workspace").await;
        assert!(store.list_all_grants("direct").unwrap().is_empty());
        first.answer(first_prompt, None);
        second.answer(second_prompt, None);
        let (first, second) = tokio::join!(first.reply(), second.reply());
        assert_eq!(first, json!({"result":{"state":"granted"}}));
        assert_eq!(first, second);
        assert_eq!(store.list_all_grants("direct").unwrap().len(), 2);
        assert_eq!(take(&notices).len(), 1);
    }

    #[tokio::test]
    async fn stale_confirmation_refuses_the_replaced_or_removed_install() {
        let store = Arc::new(test_support::open_memory_store("plugin-confirm-upgrade"));
        install(&store, "v1", true);
        let (state, notices, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let mut refusals = serde_json::Map::new();
        for code in ["plugin_install_changed", "plugin_not_installed"] {
            let mut call = Call::start(&state, &direct, request(GRANT, A));
            let prompt = call.prompt(GRANT, "let Ada use Notion workspace").await;
            if code == "plugin_install_changed" {
                install(&store, "v2", true);
            } else {
                store
                    .apply_catalog_plugins("removed", &[], &BTreeSet::new())
                    .unwrap();
            }
            call.answer(prompt, None);
            let response = call.reply().await;
            assert_eq!(response["error"]["code"], code);
            refusals.insert(code.into(), response);
            assert!(store.list_all_grants("direct").unwrap().is_empty());
            assert!(take(&notices).is_empty());
        }
        pin("switch-install-refusals.json", Value::Object(refusals));
    }

    #[tokio::test]
    async fn every_sanitized_name_reaches_operator_confirmation() {
        let store = Arc::new(test_support::open_memory_store("plugin-summary"));
        install(&store, "v1", true);
        for (name, expected, cut) in [
            (
                "X".repeat(250),
                format!(
                    "{}…",
                    "X".repeat(199 - format!("let  use {TITLE}").chars().count())
                ),
                true,
            ),
            ("Alice\u{200f}Bob".into(), "Alice Bob".into(), false),
            ("Alice\nBob".into(), "Alice Bob".into(), false),
            ("🦊".into(), "🦊".into(), false),
            ("Ada   O'Neill".into(), "Ada   O'Neill".into(), false),
        ] {
            let mut identity = fleet();
            identity["agents"][0]["displayName"] = json!(name);
            let (state, notices, _) = module(store.clone(), FixtureFleet(Ok(identity)));
            let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
            crate::operator_question_tests::enable(&direct);
            let mut call = Call::start(&state, &direct, request(GRANT, A));
            let frame = call
                .prompt(GRANT, &format!("let {expected} use {TITLE}"))
                .await;
            let wire: Value = serde_json::from_slice(&frame.body).unwrap();
            if cut {
                assert!(wire.get("words").is_none());
            } else {
                crate::operator_question_tests::check(&wire, "ask_let_use_plugin");
                assert_eq!(wire["words"]["values"]["fonso"]["name"], expected);
            }
            call.answer(frame, Some("operator_declined"));
            assert_eq!(
                call.reply().await["error"]["code"],
                "operator_confirmation_declined"
            );
            assert!(take(&notices).is_empty());
        }
    }

    fn scope(agent: Option<&str>, flow_id: Option<&str>) -> ScopeStamp {
        ScopeStamp::new(reserved("prefrontal"), "session", 1, ScopeKind::Head)
            .with_attributes(
                ScopeAttributes::new()
                    .with_agent_id(agent.map(str::to_owned))
                    .with_flow_id(flow_id.map(str::to_owned))
                    .with_delegates(true),
            )
            .with_owner_authorized(true)
    }

    #[tokio::test]
    async fn switch_routes_refuse_outside_the_admission_table_and_reject_unknown_fields() {
        let store = Arc::new(test_support::open_memory_store("plugin-admission"));
        install(&store, "v1", true);
        let (state, notices, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let mut fixture = serde_json::Map::new();
        for (case, principal, mode, scope, get, revoke, grant) in [
            (
                "prefrontal",
                reserved("prefrontal"),
                CallMode::Classic,
                None,
                true,
                true,
                false,
            ),
            (
                "prefrontal_agentless_scope",
                reserved("prefrontal"),
                CallMode::Classic,
                Some(scope(None, None)),
                true,
                true,
                false,
            ),
            (
                "prefrontal_agent",
                reserved("prefrontal"),
                CallMode::Classic,
                Some(scope(Some(A), None)),
                false,
                false,
                false,
            ),
            (
                "prefrontal_codemode",
                reserved("prefrontal"),
                CallMode::Codemode,
                None,
                false,
                false,
                false,
            ),
            (
                "prefrontal_flow",
                reserved("prefrontal"),
                CallMode::Flow,
                Some(scope(None, Some("flow-1"))),
                false,
                false,
                false,
            ),
            (
                "prefrontal_classic_flow_scope",
                reserved("prefrontal"),
                CallMode::Classic,
                Some(scope(None, Some("flow-1"))),
                false,
                false,
                false,
            ),
            (
                "other_module",
                reserved("cingulate"),
                CallMode::Classic,
                None,
                false,
                false,
                false,
            ),
            (
                "direct",
                Principal::Direct,
                CallMode::Classic,
                None,
                true,
                true,
                true,
            ),
            (
                "direct_scoped",
                Principal::Direct,
                CallMode::Classic,
                Some(scope(None, None)),
                false,
                false,
                false,
            ),
            (
                "direct_codemode",
                Principal::Direct,
                CallMode::Codemode,
                None,
                false,
                false,
                false,
            ),
        ] {
            let route = bind(&state, principal, mode, scope).await;
            for (method, admitted, code) in [
                (GET, get, "plugin_access_service_required"),
                (REVOKE, revoke, "plugin_access_service_required"),
                (GRANT, grant, "operator_authority_required"),
            ] {
                let reply = switch(&state, &route, method, "not-in-fleet").await;
                if admitted && method != GRANT {
                    assert_eq!(reply["result"]["state"], "none", "{case}: {method}");
                } else {
                    assert_eq!(
                        reply["error"]["code"],
                        if admitted { "unknown_agent" } else { code },
                        "{case}: {method}"
                    );
                    fixture
                        .entry(if admitted { "unknown_agent" } else { code })
                        .or_insert(reply);
                }
            }
        }
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        for (method, routes) in [(GET, &service), (REVOKE, &service), (GRANT, &direct)] {
            for (name, body, field, reason) in [
                (
                    "extra",
                    json!({"method":method,"params":{"agent_id":A,"package":PACKAGE,"acting_agent":"override"}}),
                    "acting_agent",
                    "unknown_field",
                ),
                (
                    "extra_envelope",
                    json!({"method":method,"params":{"agent_id":A,"package":PACKAGE},"extra":42}),
                    "extra",
                    "unknown_field",
                ),
                (
                    "missing",
                    json!({"method":method,"params":{"agent_id":A}}),
                    "package",
                    "string_required",
                ),
                (
                    "empty",
                    json!({"method":method,"params":{"agent_id":"","package":PACKAGE}}),
                    "agent_id",
                    "string_required",
                ),
                (
                    "not_string",
                    json!({"method":method,"params":{"agent_id":A,"package":12}}),
                    "package",
                    "string_required",
                ),
            ] {
                let reply = Call::start(&state, routes, body).reply().await;
                assert_eq!(reply["error"]["code"], "invalid_request");
                assert_eq!(reply["error"]["reason"], reason);
                assert_eq!(reply["error"]["field"], field);
                fixture.entry(name).or_insert(reply);
            }
        }
        let (offline, _, _) = module(
            store.clone(),
            FixtureFleet(Err(catalog_consumer::fleet_unavailable())),
        );
        let direct = bind(&offline, Principal::Direct, CallMode::Classic, None).await;
        let unavailable = switch(&offline, &direct, GRANT, A).await;
        assert_eq!(unavailable["error"]["code"], "fleet_unavailable");
        fixture.insert("fleet_unavailable".into(), unavailable);
        assert!(store.list_all_grants("direct").unwrap().is_empty());
        assert!(take(&notices).is_empty());
        pin("switch-admission.json", Value::Object(fixture));
    }

    async fn invoke(state: &Arc<ModuleState>, agent: &str) -> Value {
        state.runtime.plugin_tools.replace(state.store());
        let run = ScopeStamp::new(reserved("prefrontal"), "session", 1, ScopeKind::Ephemeral)
            .with_owner_authorized(true)
            .with_attributes(
                ScopeAttributes::new()
                    .with_agent_id(Some(agent.into()))
                    .with_run_id(Some("plugin-access-run".into())),
            );
        let routes = Arc::new(RouteBindings::new());
        let bound = crate::call_mode_tests::bind_route(
            state,
            &routes,
            reserved(PLUGIN_CARRIER.strip_prefix("reserved:").unwrap()),
            Some(run),
            Some(CallMode::Codemode),
        )
        .await;
        assert_eq!(bound.header.ty, FrameType::Response, "{:?}", bound.body);
        let reply = crate::call_mode_tests::call_request(
            state,
            &routes,
            &json!({"name":"notion_search","arguments":{}}),
        )
        .await;
        // Plugin tools always answer in tool-result/v1. Hand the refusal back
        // as the `error` body these tests compare.
        if reply["isError"] == true {
            assert_eq!(reply["errorCode"], reply["structuredContent"]["code"]);
            return json!({"error": reply["structuredContent"]});
        }
        reply
    }

    pub(crate) fn live_grant_rows(path: &std::path::Path) -> Vec<(String, Option<String>)> {
        let db = rusqlite::Connection::open(path).unwrap();
        let mut query = db.prepare("SELECT grant_id, agent_id FROM grants WHERE connection_id=?1 ORDER BY agent_id, grant_id").unwrap();
        query
            .query_map([CONNECTION], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Who the stored revocations of one agent's grants name, oldest first.
    fn revoked_by(path: &std::path::Path, agent: &str) -> Vec<String> {
        let db = rusqlite::Connection::open(path).unwrap();
        let mut query = db
            .prepare("SELECT revoked_by FROM grant_revocations WHERE connection_id=?1 AND agent_id=?2 ORDER BY revoked_at_ms, rowid")
            .unwrap();
        query
            .query_map([CONNECTION, agent], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[tokio::test]
    async fn admin_revoke_publishes_all_losses_and_admin_grant_cannot_revive_them() {
        let path = Scratch::database("plugin-admin-revoke");
        let store = Arc::new(test_support::open_file_store(&path));
        install(&store, "v1", true);
        let (state, notices, transport) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        for (agent, name) in [(B, "Lin"), (A, "Ada")] {
            assert_eq!(
                approve(&state, &direct, agent, &format!("let {name} use {TITLE}")).await["result"]
                    ["state"],
                "granted"
            );
        }
        take(&notices);
        let a = instance(&store, A);
        let b = instance(&store, B);
        let rows = live_grant_rows(&path);
        let module_id = &rows.iter().find(|row| row.1.is_none()).unwrap().0;
        let mut revoke = Call::start(
            &state,
            &direct,
            json!({"method":manifest::ADMIN_REVOKE_GRANT_OP,"params":{"grant_id":module_id}}),
        );
        let prompt = revoke
            .prompt(
                manifest::ADMIN_REVOKE_GRANT_OP,
                &format!(
                    "Remove {}'s action grant on Notion workspace",
                    PLUGIN_CARRIER.strip_prefix("reserved:").unwrap()
                ),
            )
            .await;
        revoke.answer(prompt, None);
        let revoke = revoke.reply().await;
        assert_eq!(revoke, json!({"result":{"revoked":true}}));
        let report = crate::history_reports::take_test_report(
            &store,
            plexus_core::storage::history_reports::ReportKind::Removed,
        )
        .expect("the plugin grant removal was reported");
        assert_eq!(report["pressed"], "command_line");
        assert!(report["by"].get("verified").is_none());
        let mut losses = take(&notices);
        assert_eq!(losses, [notice(A, "none", &a), notice(B, "none", &b)]);
        let list = Call::start(&state, &direct, json!({"method":"permissions.list"}))
            .reply()
            .await;
        assert_eq!(list["result"]["grants"], json!([]));
        let mut grant = Call::start(
            &state,
            &direct,
            json!({"method":manifest::ADMIN_GRANT_OP,"params":{
            "connection_id":CONNECTION,"grantee_principal":PLUGIN_CARRIER,"authority_kind":"invoke","action_selectors":["search"]}}),
        );
        let prompt = grant
            .prompt(
                manifest::ADMIN_GRANT_OP,
                &format!("grant {PLUGIN_CARRIER} invoke on {CONNECTION}"),
            )
            .await;
        grant.answer(prompt, None);
        let refusal = grant.reply().await;
        assert_eq!(refusal["error"]["code"], "ceiling_absent");
        assert!(take(&notices).is_empty());
        for agent in [A, B] {
            assert_eq!(
                switch(&state, &direct, GET, agent).await["result"]["state"],
                "none"
            );
        }
        assert_eq!(
            approve(&state, &direct, A, "let Ada use Notion workspace").await["result"]["state"],
            "granted"
        );
        let regranted = instance(&store, A);
        assert_ne!(regranted, a);
        assert_eq!(take(&notices), [notice(A, "granted", &regranted)]);
        assert_eq!(live_grant_rows(&path).len(), 2);
        assert_eq!(
            invoke(&state, B).await["error"]["code"],
            "agent_grant_absent"
        );
        assert!(transport.requests().is_empty());
        for (notice, label) in losses
            .iter_mut()
            .zip(["<grant-instance-a>", "<grant-instance-b>"])
        {
            notice["grant_instance"] = json!(label);
        }
        pin(
            "switch-admin.json",
            json!({"admin_revoke":revoke,"losses":losses,"permissions_after_revoke":list,"admin_grant_refusal":refusal}),
        );
    }

    #[tokio::test]
    async fn last_revoke_commit_failure_blocks_calls_until_recovery_or_reopen() {
        for recover_before_restart in [false, true] {
            let path = Scratch::database("plugin-switch-fail-revoke");
            let store = Arc::new(test_support::open_file_store(&path));
            install(&store, "v1", true);
            let (state, notices, transport) = module(store.clone(), FixtureFleet(Ok(fleet())));
            let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
            let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
            assert_eq!(
                approve(&state, &direct, A, "let Ada use Notion workspace").await["result"]
                    ["state"],
                "granted"
            );
            take(&notices);
            let a = instance(&store, A);
            let read = invoke(&state, A).await;
            assert!(
                read.get("error").is_none() && read.get("structuredContent").is_some(),
                "{read}"
            );
            let db = rusqlite::Connection::open(path.as_ref()).unwrap();
            db.execute_batch("CREATE TABLE revoke_parent (id INTEGER PRIMARY KEY);
                CREATE TABLE revoke_child (id INTEGER REFERENCES revoke_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_switch_revoke AFTER DELETE ON grants
                BEGIN INSERT INTO revoke_child VALUES (7); END;").unwrap();
            let revoke = switch(&state, &service, REVOKE, A).await;
            assert_eq!(revoke["error"]["code"], "store_failure");
            assert_eq!(
                live_grant_rows(&path).len(),
                2,
                "failed commit must roll back both deletes"
            );
            assert!(take(&notices).is_empty());
            let during = invoke(&state, A).await;
            assert_eq!(during["error"]["code"], "plugin_tool_unavailable");
            assert_eq!(transport.requests().len(), 1);
            let fenced_get = switch(&state, &service, GET, A).await;
            assert_eq!(fenced_get["result"]["state"], "none");
            assert_eq!(
                switch(&state, &direct, GRANT, A).await["error"]["code"],
                "store_failure"
            );
            db.execute_batch("DROP TRIGGER fail_switch_revoke").unwrap();
            if recover_before_restart {
                assert_eq!(switch(&state, &service, REVOKE, A).await, fenced_get);
                assert_eq!(take(&notices), [notice(A, "none", &a)]);
            }
            drop(db);
            drop(state);
            drop(store);
            let reopened = Arc::new(test_support::open_file_store(&path));
            assert!(live_grant_rows(&path).is_empty());
            let (state, notices, transport) = module(reopened, FixtureFleet(Ok(fleet())));
            let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
            let reopened_get = switch(&state, &service, GET, A).await;
            assert_eq!(reopened_get, fenced_get);
            let after = invoke(&state, A).await;
            assert_eq!(after["error"]["code"], "agent_grant_absent");
            assert!(transport.requests().is_empty());
            assert!(take(&notices).is_empty());
            if !recover_before_restart {
                pin(
                    "switch-revoke-commit-failure.json",
                    json!({"revoke":revoke,"get_while_fenced":fenced_get,"get_after_restart":reopened_get}),
                );
            }
        }
    }

    fn insert_legacy_grant(path: &std::path::Path, id: &str, agent: Option<&str>, selectors: &str) {
        let db = rusqlite::Connection::open(path).unwrap();
        db.execute("INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,authority_kind,risk_ceiling,action_selectors,generation,created_at_ms)
             VALUES ('direct',?1,?2,?3,?4,'invoke','read',?5,1,1)", (id, CONNECTION, PLUGIN_CARRIER, agent, selectors)).unwrap();
    }

    #[tokio::test]
    async fn grant_replaces_an_incomplete_carrier_without_reviving_another_alfonso() {
        let path = Scratch::database("plugin-incomplete-carrier");
        let store = Arc::new(test_support::open_file_store(&path));
        install(&store, "v1", true);
        insert_legacy_grant(&path, "partial-carrier", None, "[]");
        insert_legacy_grant(&path, "agent-b", Some(B), r#"["search"]"#);
        let (state, notices, transport) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        assert_eq!(
            switch(&state, &direct, GET, B).await["result"]["state"],
            "none"
        );
        assert_eq!(
            approve(&state, &direct, A, "let Ada use Notion workspace").await["result"]["state"],
            "granted"
        );
        assert_eq!(take(&notices), [notice(A, "granted", &instance(&store, A))]);
        assert_eq!(
            switch(&state, &direct, GET, B).await["result"]["state"],
            "none"
        );
        assert_eq!(
            invoke(&state, B).await["error"]["code"],
            "agent_grant_absent"
        );
        assert!(transport.requests().is_empty());
        let rows = live_grant_rows(&path);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|(id, _)| id.starts_with("plg_")));
    }

    #[tokio::test]
    async fn legacy_permissions_reply_keeps_its_id_through_backfill_and_revokes_all_agent_grants() {
        let path = Scratch::database("plugin-switch-backfill");
        let store = Arc::new(test_support::open_file_store(&path));
        install(&store, "v1", false);
        insert_legacy_grant(&path, "legacy-module", None, r#"["search"]"#);
        insert_legacy_grant(&path, "legacy-agent", Some(A), r#"["search"]"#);
        insert_legacy_grant(&path, "legacy-agent-duplicate", Some(A), r#"["search"]"#);
        let (state, notices, transport) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let cingulate = bind(&state, reserved("cingulate"), CallMode::Classic, None).await;
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let before = Call::start(&state, &cingulate, json!({"method":"permissions.list"}))
            .reply()
            .await;
        let rows = before["result"]["grants"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["subject_label"], "Notion display");
        let granted = switch(&state, &service, GET, A).await;
        assert_eq!(granted["result"]["state"], "granted");
        let refusal = switch(&state, &direct, GRANT, A).await;
        assert_eq!(refusal["error"]["code"], "plugin_not_installed");
        let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
        let original_grants = live_grant_rows(&path);
        assert!(store
            .backfill_catalog_plugin_capability(
                &install,
                &PluginCapability {
                    tag: "plugin:notion/v1".into(),
                    title: TITLE.into(),
                    summary: "Finds pages in a workspace.".into(),
                    guide: "Guide".into(),
                }
            )
            .unwrap());
        assert_eq!(live_grant_rows(&path), original_grants);
        let after = Call::start(&state, &cingulate, json!({"method":"permissions.list"}))
            .reply()
            .await;
        let id = &rows[0]["id"];
        assert_eq!(after["result"]["grants"][0]["id"], *id);
        assert_eq!(after["result"]["grants"][0]["subject_label"], TITLE);
        insert_legacy_grant(&path, "other-alfonso", Some(B), r#"["search"]"#);
        let revoked = Call::start(
            &state,
            &cingulate,
            json!({"method":"permissions.revoke","params":{"id":id}}),
        )
        .reply()
        .await;
        assert_eq!(revoked, json!({"result":{"outcome":"revoked"}}));
        let event = take(&notices);
        let a = granted["result"]["grant_instance"].as_str().unwrap();
        assert_eq!(event, [notice(A, "none", a)]);
        assert_eq!(
            live_grant_rows(&path),
            [
                ("legacy-module".into(), None),
                ("other-alfonso".into(), Some(B.into()))
            ]
        );
        let read = invoke(&state, B).await;
        assert!(
            read.get("error").is_none() && read.get("structuredContent").is_some(),
            "{read}"
        );
        assert_eq!(transport.requests().len(), 1);
        pin(
            "migration.json",
            json!({"permissions_before_backfill":before,"permissions_after_backfill":after,
            "grant_before_backfill":refusal,"get_before_backfill":granted,"permissions_revoke":revoked,"plugin_access_changed":event[0]}),
        );
    }

    #[tokio::test]
    async fn restoring_a_granted_backup_with_the_current_journal_does_not_restore_access() {
        let path = Scratch::database("plugin-switch-restore");
        let store = Arc::new(test_support::open_file_store(&path));
        install(&store, "v1", true);
        let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        assert_eq!(
            approve(&state, &direct, A, "let Ada use Notion workspace").await["result"]["state"],
            "granted"
        );
        let backup = Scratch::database("plugin-switch-before-revoke");
        rusqlite::Connection::open(path.as_ref())
            .unwrap()
            .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
            .unwrap();
        assert_eq!(
            switch(&state, &service, REVOKE, A).await["result"]["state"],
            "none"
        );
        let journal = "grant-revocations.jsonl";
        std::fs::copy(path.with_file_name(journal), backup.with_file_name(journal)).unwrap();
        let (state, notices, transport) = module(
            Arc::new(test_support::open_file_store(&backup)),
            FixtureFleet(Ok(fleet())),
        );
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        assert_eq!(
            switch(&state, &service, GET, A).await["result"]["state"],
            "none"
        );
        assert_eq!(
            invoke(&state, A).await["error"]["code"],
            "agent_grant_absent"
        );
        assert!(transport.requests().is_empty());
        assert!(take(&notices).is_empty());
    }

    #[tokio::test]
    async fn list_reports_every_install_sorted_and_matches_get() {
        let store = Arc::new(test_support::open_memory_store("plugin-list"));
        let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let cingulate = bind(&state, reserved("cingulate"), CallMode::Classic, None).await;
        let empty = list(&state, &service, A).await;
        assert_eq!(empty, json!({"result":{"plugins":[]}}));
        install(&store, "v1", true);
        install_drive(&store);
        assert_eq!(
            approve(&state, &direct, A, "let Ada use Notion workspace").await,
            json!({"result":{"state":"granted"}})
        );
        let granted = list(&state, &service, A).await;
        let permissions = plugin_permission_rows(&state, &cingulate, A).await;
        assert_eq!(permissions.len(), 1);
        assert_eq!(
            granted,
            json!({"result":{"plugins":[
                {"package":PACKAGE_TWO,"state":"none","tag":"plugin:drive/v1","title":TITLE_TWO},
                {"package":PACKAGE,"state":"granted","tag":"plugin:notion/v1","title":TITLE,"permission_id":permissions[0]["id"]},
            ]}})
        );
        for agent in [A, B, "not-in-fleet"] {
            let listed = list(&state, &service, agent).await;
            let mut permissions: BTreeMap<_, _> = plugin_permission_rows(&state, &cingulate, agent)
                .await
                .into_iter()
                .map(|row| (row["subject_label"].as_str().unwrap().to_owned(), row))
                .collect();
            for entry in listed["result"]["plugins"].as_array().unwrap() {
                let package = entry["package"].as_str().unwrap();
                let title = match package {
                    PACKAGE => TITLE,
                    PACKAGE_TWO => TITLE_TWO,
                    _ => panic!("unexpected plugin package {package}"),
                };
                let permission = permissions.remove(title);
                assert_eq!(
                    entry.get("permission_id"),
                    permission.as_ref().map(|row| &row["id"]),
                    "{agent} {package}"
                );
                let expected = if entry["state"] == "granted" {
                    json!({"result":{"state":"granted", "grant_instance":instance(&store, agent)}})
                } else {
                    json!({"result":{"state":"none"}})
                };
                assert_eq!(
                    get_for(&state, &service, agent, package).await,
                    expected,
                    "{agent} {package}"
                );
            }
            assert!(permissions.is_empty(), "{agent}: {permissions:?}");
        }
        let mut direct_revoke = Call::start(&state, &direct, request(REVOKE, A));
        let prompt = direct_revoke
            .prompt(REVOKE, "stop Ada using Notion workspace")
            .await;
        direct_revoke.answer(prompt, None);
        let direct_revoke = direct_revoke.reply().await;
        assert_eq!(direct_revoke, json!({"result":{"state":"none"}}));
        assert_eq!(
            list(&state, &service, A).await,
            json!({"result":{"plugins":[
                {"package":PACKAGE_TWO,"state":"none","tag":"plugin:drive/v1","title":TITLE_TWO},
                {"package":PACKAGE,"state":"none","tag":"plugin:notion/v1","title":TITLE},
            ]}})
        );
        let refusal = Call::start(
            &state,
            &service,
            json!({"method":LIST,"params":{"agent_id":A,"package":PACKAGE}}),
        )
        .reply()
        .await;
        assert_eq!(refusal["error"]["code"], "invalid_request");
        assert_eq!(refusal["error"]["field"], "package");
        assert_eq!(refusal["error"]["reason"], "unknown_field");
        pin(
            "list.json",
            json!({"empty":empty,"granted":granted,"direct_revoke":direct_revoke,"refusal":refusal}),
        );
    }

    async fn plugin_permission_rows(
        state: &Arc<ModuleState>,
        cingulate: &Arc<RouteBindings>,
        agent: &str,
    ) -> Vec<Value> {
        let reply = Call::start(
            state,
            cingulate,
            json!({"method":"permissions.list","params":{"agent_id":agent}}),
        )
        .reply()
        .await;
        reply["result"]["grants"]
            .as_array()
            .unwrap_or_else(|| panic!("expected a Permissions list: {reply}"))
            .iter()
            .filter(|row| row["scope"] == "plugin_access")
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn list_permission_id_revokes_both_grants_for_one_plugin() {
        let path = Scratch::database("plugin-list-duplicate-grants");
        let store = Arc::new(test_support::open_file_store(&path));
        install(&store, "v1", true);
        insert_legacy_grant(&path, "legacy-module", None, r#"["search"]"#);
        insert_legacy_grant(&path, "legacy-agent", Some(A), r#"["search"]"#);
        insert_legacy_grant(&path, "legacy-agent-duplicate", Some(A), r#"["search"]"#);
        let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let cingulate = bind(&state, reserved("cingulate"), CallMode::Classic, None).await;

        assert_eq!(
            live_grant_rows(&path),
            [
                ("legacy-module".into(), None),
                ("legacy-agent".into(), Some(A.into())),
                ("legacy-agent-duplicate".into(), Some(A.into())),
            ]
        );
        let list_before = list(&state, &service, A).await;
        let plugins = list_before["result"]["plugins"].as_array().unwrap();
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0]["package"], PACKAGE);
        assert_eq!(plugins[0]["state"], "granted");
        let permissions_before = plugin_permission_rows(&state, &cingulate, A).await;
        assert_eq!(permissions_before.len(), 1);
        assert_eq!(permissions_before[0]["subject_label"], TITLE);
        let id = plugins[0]["permission_id"].as_str().expect("permission_id");
        assert_eq!(id, permissions_before[0]["id"]);

        let revoked = Call::start(
            &state,
            &cingulate,
            json!({"method":"permissions.revoke","params":{"id":id}}),
        )
        .reply()
        .await;
        assert_eq!(revoked, json!({"result":{"outcome":"revoked"}}));
        assert!(live_grant_rows(&path).is_empty());

        let list_after = list(&state, &service, A).await;
        assert_eq!(
            list_after,
            json!({"result":{"plugins":[{"package":PACKAGE,"state":"none","tag":"plugin:notion/v1","title":TITLE}]}})
        );
        let permissions_after = plugin_permission_rows(&state, &cingulate, A).await;
        assert!(permissions_after.is_empty());
        pin(
            "list-two-grants.json",
            json!({"list_before":list_before,"permission_before":permissions_before[0],
                "permissions_revoke":revoked,"list_after":list_after,"permissions_after":permissions_after}),
        );
    }

    #[tokio::test]
    async fn list_carries_permission_id_for_revocable_partial_grant() {
        use plexus_core::storage::GrantInput;

        let store = Arc::new(test_support::open_memory_store("plugin-list-partial-grant"));
        install(&store, "v1", true);
        let carrier = GrantInput {
            grant_id: "legacy-module".into(),
            principal: "direct".into(),
            connection_id: CONNECTION.into(),
            grantee_principal: PLUGIN_CARRIER.into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["search".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        };
        store.insert_grant(&carrier).unwrap();
        // A legacy grant can name the requested action but still be too narrow
        // to enable the plugin, because current plugin access must not expire.
        store
            .insert_agent_grant_for_test(
                &GrantInput {
                    grant_id: "legacy-partial-agent".into(),
                    expires_at: Some(i64::MAX),
                    ..carrier
                },
                A,
            )
            .unwrap();
        let (state, _, transport) = module(store, FixtureFleet(Ok(fleet())));
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let cingulate = bind(&state, reserved("cingulate"), CallMode::Classic, None).await;

        let permissions = plugin_permission_rows(&state, &cingulate, A).await;
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0]["subject_label"], TITLE);
        let listed = list(&state, &service, A).await;
        assert_eq!(
            listed,
            json!({"result":{"plugins":[{
                "package":PACKAGE,"state":"none","tag":"plugin:notion/v1","title":TITLE,"permission_id":permissions[0]["id"]
            }]}})
        );
        assert_eq!(
            invoke(&state, A).await["error"]["code"],
            "agent_grant_absent"
        );
        assert!(transport.requests().is_empty());
        pin("list-partial-grant.json", listed);
    }

    #[tokio::test]
    async fn list_never_reports_a_non_plugin_connection() {
        let store = Arc::new(test_support::open_memory_store("plugin-list-plain"));
        install(&store, "v1", true);
        store
            .create_connection("direct", "plain-conn", "plain-key")
            .unwrap();
        let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        assert_eq!(
            list(&state, &service, A).await,
            json!({"result":{"plugins":[{"package":PACKAGE,"state":"none","tag":"plugin:notion/v1","title":TITLE}]}})
        );
    }

    #[tokio::test]
    async fn list_rows_carry_the_catalog_capability_tag() {
        use cortexkit_role_tool_provider::ops::TOOL_CATALOG;

        let store = Arc::new(test_support::open_memory_store("plugin-list-tags"));
        install(&store, "v1", true);
        install_drive(&store);
        let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        state.runtime.plugin_tools.replace(&store);
        let listed = list(&state, &service, A).await;
        let plugins = listed["result"]["plugins"].as_array().unwrap();
        assert_eq!(plugins.len(), 2);
        let installs: std::collections::BTreeMap<_, _> = store
            .catalog_plugin_installs()
            .unwrap()
            .into_iter()
            .map(|row| (row.package.clone(), row.capability_tag.clone()))
            .collect();
        let snapshot = state.runtime.plugin_tools.current();
        for entry in plugins {
            let package = entry["package"].as_str().unwrap();
            let tag = entry
                .get("tag")
                .and_then(Value::as_str)
                .expect("list row carries its capability tag");
            assert_eq!(installs[package].as_deref(), Some(tag));
            let arguments = serde_json::json!({"preset":"head","params":{"tools":[tag]}});
            let reply = crate::tool_provider::reply_for_snapshot(
                TOOL_CATALOG,
                arguments.as_object().unwrap(),
                &snapshot,
                None,
                None,
            )
            .unwrap();
            let tools = reply["tools"].as_array().unwrap();
            assert!(
                !tools.is_empty(),
                "{package} has no catalog tools for {tag}"
            );
            for tool in tools {
                assert!(
                    tool["capabilities"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|cap| cap == tag),
                    "{package} catalog tool without {tag}: {tool}"
                );
            }
        }
        // A legacy install without stored capability metadata omits the tag and the title.
        let legacy = Arc::new(test_support::open_memory_store("plugin-list-legacy-tag"));
        install_one(
            &legacy,
            PACKAGE,
            "ck__notion",
            "Notion display",
            TITLE,
            "plugin:notion/v1",
            "notion_search",
            "v1",
            false,
        );
        let (legacy_state, _, _) = module(legacy.clone(), FixtureFleet(Ok(fleet())));
        let legacy_service = bind(
            &legacy_state,
            reserved("prefrontal"),
            CallMode::Classic,
            None,
        )
        .await;
        let legacy_listed = list(&legacy_state, &legacy_service, A).await;
        let legacy_plugins = legacy_listed["result"]["plugins"].as_array().unwrap();
        assert_eq!(legacy_plugins.len(), 1);
        assert!(legacy_plugins[0].get("tag").is_none());
        assert!(legacy_plugins[0].get("title").is_none());
    }

    #[tokio::test]
    async fn list_admission_matches_get() {
        let store = Arc::new(test_support::open_memory_store("plugin-list-admission"));
        install(&store, "v1", true);
        let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
        for (case, principal, mode, scope, admitted) in [
            (
                "prefrontal",
                reserved("prefrontal"),
                CallMode::Classic,
                None,
                true,
            ),
            (
                "prefrontal_agentless_scope",
                reserved("prefrontal"),
                CallMode::Classic,
                Some(scope(None, None)),
                true,
            ),
            (
                "prefrontal_agent",
                reserved("prefrontal"),
                CallMode::Classic,
                Some(scope(Some(A), None)),
                false,
            ),
            (
                "prefrontal_codemode",
                reserved("prefrontal"),
                CallMode::Codemode,
                None,
                false,
            ),
            (
                "prefrontal_flow",
                reserved("prefrontal"),
                CallMode::Flow,
                Some(scope(None, Some("flow-1"))),
                false,
            ),
            (
                "prefrontal_classic_flow_scope",
                reserved("prefrontal"),
                CallMode::Classic,
                Some(scope(None, Some("flow-1"))),
                false,
            ),
            (
                "other_module",
                reserved("cingulate"),
                CallMode::Classic,
                None,
                false,
            ),
            ("direct", Principal::Direct, CallMode::Classic, None, true),
            (
                "direct_scoped",
                Principal::Direct,
                CallMode::Classic,
                Some(scope(None, None)),
                false,
            ),
            (
                "direct_codemode",
                Principal::Direct,
                CallMode::Codemode,
                None,
                false,
            ),
        ] {
            let route = bind(&state, principal, mode, scope).await;
            let get = switch(&state, &route, GET, A).await;
            let listed = list(&state, &route, A).await;
            if admitted {
                assert_eq!(get["result"]["state"], "none", "{case}: get");
                assert!(listed["result"]["plugins"].is_array(), "{case}: list");
            } else {
                assert_eq!(
                    get["error"]["code"], "plugin_access_service_required",
                    "{case}: get"
                );
                assert_eq!(listed, get, "{case}: list refuses exactly like get");
            }
        }
        let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        for (name, body, field, reason) in [
            (
                "extra",
                json!({"method":LIST,"params":{"agent_id":A,"acting_agent":"override"}}),
                "acting_agent",
                "unknown_field",
            ),
            (
                "extra_envelope",
                json!({"method":LIST,"params":{"agent_id":A},"extra":42}),
                "extra",
                "unknown_field",
            ),
            (
                "missing",
                json!({"method":LIST,"params":{}}),
                "agent_id",
                "string_required",
            ),
            (
                "empty",
                json!({"method":LIST,"params":{"agent_id":""}}),
                "agent_id",
                "string_required",
            ),
            (
                "not_string",
                json!({"method":LIST,"params":{"agent_id":12}}),
                "agent_id",
                "string_required",
            ),
        ] {
            let reply = Call::start(&state, &service, body).reply().await;
            assert_eq!(reply["error"]["code"], "invalid_request", "{name}");
            assert_eq!(reply["error"]["reason"], reason, "{name}");
            assert_eq!(reply["error"]["field"], field, "{name}");
        }
    }
}
