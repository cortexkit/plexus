//! Direct-only management operations for provisioning a second GitHub watcher.

use std::collections::BTreeSet;
use std::sync::Arc;

use plexus_core::storage::github_watch_provision::{
    GithubWatchPlan, ProvisionCheck, ProvisionRefusal, ProvisionStatus, WatchConnection,
};
use serde_json::{json, Value};
use subc_protocol::Frame;
use tokio::sync::mpsc;

use crate::composite_admin::{self, prompt_list, refusal, Caller, Composite};
use crate::{
    blocking_section, manifest, ModuleError, ModuleState, RouteBindings, RouteFrameContext,
};

pub(crate) fn export(state: &Arc<ModuleState>, params: &Value) -> Value {
    if !params.is_object() || params.as_object().is_some_and(|p| !p.is_empty()) {
        return refusal("invalid_request", "GitHub watch export takes no parameters");
    }
    match blocking_section(|| state.store().export_github_watch_plan()) {
        Ok(Ok(plan)) => json!({"result": plan}),
        Ok(Err(error)) => plan_refusal(error),
        Err(error) => store_failure(&error),
    }
}

pub(crate) async fn provision(
    route: RouteFrameContext,
    params: &Value,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
) -> Result<Value, ModuleError> {
    composite_admin::run(
        Caller {
            route,
            writer,
            state,
            route_bindings,
            method: manifest::ADMIN_GITHUB_WATCH_PROVISION_OP,
        },
        || blocking_section(|| plan(state, params)),
        |planned, _| blocking_section(|| apply(state, planned)),
    )
    .await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    plan: GithubWatchPlan,
    dry_run: Option<bool>,
}

struct Planned {
    plan: GithubWatchPlan,
    check: ProvisionCheck,
    dry_run: bool,
}

fn plan(state: &ModuleState, params: &Value) -> Result<Planned, Value> {
    let request: Request = serde_json::from_value(params.clone()).map_err(|_| {
        refusal(
            "invalid_request",
            "expected a versioned GitHub watch plan and optional dry_run",
        )
    })?;
    let check = state
        .store()
        .preview_github_watch_plan(&request.plan)
        .map_err(|error| store_failure(&error))?
        .map_err(plan_refusal)?;
    let planned = Planned {
        plan: request.plan,
        check,
        dry_run: request.dry_run.unwrap_or(true),
    };
    let conflicts = planned
        .entries()
        .filter_map(|(spec, status)| match status {
            ProvisionStatus::Conflicting { difference } => {
                Some(format!("{}: {difference}", spec.connection_id))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if !conflicts.is_empty() {
        let mut response = refusal("github_watch_conflict", conflicts.join("; "));
        response["error"]["connections"] = Value::Array(planned.connections());
        return Err(response);
    }
    verify_vault(state, &planned.plan)?;
    Ok(planned)
}

fn verify_vault(state: &ModuleState, plan: &GithubWatchPlan) -> Result<(), Value> {
    if plan.connections.is_empty() {
        return Ok(());
    }
    let unavailable = || {
        refusal(
            "github_watch_vault_unavailable",
            "could not read scoped vault metadata for reserved:plexus",
        )
    };
    let peer = state.runtime.vault_peer.as_ref().ok_or_else(unavailable)?;
    let reply = peer
        .call("credential.list_scoped", json!({}))
        .map_err(|_| unavailable())?;
    let rows = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array)
        .ok_or_else(unavailable)?;
    let readable: BTreeSet<_> = rows
        .iter()
        .filter_map(|row| {
            (row["state"] == "active"
                && row["operations"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "read")))
            .then(|| row["id"].as_str())
            .flatten()
        })
        .collect();
    for spec in &plan.connections {
        if !readable.contains(spec.credential_id.as_str()) {
            return Err(refusal(
                "github_watch_credential_missing",
                format!(
                    "{}: vault id {} needs an active read grant to reserved:plexus",
                    spec.connection_id, spec.credential_id,
                ),
            ));
        }
    }
    Ok(())
}

fn apply(state: &ModuleState, planned: &Planned) -> Value {
    if let Err(error) = verify_vault(state, &planned.plan) {
        return error;
    }
    match state
        .store()
        .apply_github_watch_plan(&planned.plan, &planned.check)
    {
        Ok(Ok(())) => {
            let mut response = json!({"result": planned.preview()});
            for (spec, status) in planned.entries() {
                if *status != ProvisionStatus::Create {
                    continue;
                }
                if let Err(error) = state.runtime.reconciler.register_connection_transport(
                    "direct",
                    &spec.connection_id,
                    state.runtime.endpoint_override.as_deref(),
                ) {
                    tracing::warn!(
                        target: "transport",
                        connection_id = %spec.connection_id,
                        %error,
                        "GitHub watch connection committed but transport registration failed"
                    );
                    response["warning"] = json!({"code": "transport_registration_failed",
                        "message": "provisioning committed, but a transport could not be registered; see the module log"});
                }
            }
            response
        }
        Ok(Err(error)) => plan_refusal(error),
        Err(error) => store_failure(&error),
    }
}

fn plan_refusal(error: ProvisionRefusal) -> Value {
    refusal(error.code, error.message)
}

fn store_failure(error: &cortexkit_store::StoreError) -> Value {
    crate::wire::store_failure(
        "GitHub watch provisioning",
        "could not read or provision GitHub watch authority",
        error,
    )
}

impl Planned {
    fn entries(&self) -> impl Iterator<Item = (&WatchConnection, &ProvisionStatus)> {
        self.plan.connections.iter().zip(&self.check.connections)
    }

    fn connections(&self) -> Vec<Value> {
        self.entries()
            .map(|(spec, status)| {
                let mut item = json!(status);
                item["connection"] = json!(spec);
                item
            })
            .collect()
    }
}

impl Composite for Planned {
    fn dry_run(&self) -> bool {
        self.dry_run
    }

    fn preview(&self) -> Value {
        json!({"version": self.plan.version, "dry_run": self.dry_run, "connections": self.connections()})
    }

    fn already_satisfied(&self) -> bool {
        self.check
            .connections
            .iter()
            .all(|status| *status == ProvisionStatus::AlreadyIdentical)
    }

    fn summary(&self) -> String {
        let creating: Vec<_> = self
            .entries()
            .filter_map(|(spec, status)| (*status == ProvisionStatus::Create).then_some(spec))
            .collect();
        let names = creating
            .iter()
            .take(3)
            .map(|spec| spec.connection_id.chars().take(24).collect::<String>())
            .collect::<Vec<_>>();
        let wildcard = creating.iter().any(|spec| {
            spec.ceiling_selectors
                .iter()
                .chain(spec.grants.iter().flat_map(|g| &g.action_selectors))
                .any(|a| a == "*")
        });
        let grants = creating.iter().map(|spec| spec.grants.len()).sum::<usize>();
        format!(
            "Provision GitHub watching: create {} connections ({}) and {} grants{}",
            creating.len(),
            prompt_list(&names),
            grants,
            if wildcard {
                "; includes a literal * action selector"
            } else {
                ""
            }
        )
    }
}
