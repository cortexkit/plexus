//! Confirm exactly the connection label and module authority changes shown in the preview.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use plexus_core::instance_url::InstanceUrl;
use plexus_core::storage::labels::{
    BindingLabels, LabelChange, LabelGrant, LabelGrantSpec, LabelPlan, LabelRefusal, LabelRemoval,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::composite_admin::{self, prompt_host, prompt_label, refusal, Caller, Composite};
use crate::operator_confirmation::ConfirmRoute;
use crate::{ceremony, loosening, manifest, ModuleError, ModuleState};

fn store_failure(error: &impl std::fmt::Display) -> Value {
    crate::wire::store_failure(
        "label authority",
        "label authority could not be read or changed",
        error,
    )
}

fn refused(error: LabelRefusal) -> Value {
    match error {
        LabelRefusal::Invalid(reason) => refusal("invalid_request", reason),
        LabelRefusal::Ceremony(error) => ceremony::refusal_response(&error),
        LabelRefusal::BotConnection => refusal(
            "bot_connection_label_refused",
            "GitHub bot connections cannot carry labels",
        ),
        LabelRefusal::Stale => stale(),
    }
}

fn stale() -> Value {
    refusal(
        "stale_plan",
        "label authority changed; preview and confirm a new plan",
    )
}

fn digest(plan: &impl serde::Serialize) -> Result<String, Value> {
    let value = serde_json::to_value(plan)
        .map_err(|_| refusal("plan_failed", "plan could not be encoded"))?;
    plexus_core::jcs::jcs_sha256(&value)
        .map_err(|_| refusal("plan_failed", "plan could not be hashed"))
}

fn bind_summary(named: &str, counted: &str, digest: &str) -> String {
    let named = format!("{named} [plan {digest}]");
    if crate::operator_confirmation::valid_summary(&named) {
        named
    } else {
        format!("{counted} [plan {digest}]")
    }
}

fn modules(grants: &[LabelGrant]) -> BTreeSet<&str> {
    grants.iter().map(LabelGrant::module_id).collect()
}

fn dry_run_default() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddRequest {
    connection_id: String,
    label: String,
    #[serde(default = "dry_run_default")]
    dry_run: bool,
    plan_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRequest {
    grantee_principal: String,
    label: String,
    kind: String,
    actions: Vec<String>,
    #[serde(default)]
    label_connections: BTreeSet<String>,
    #[serde(default)]
    widen: BTreeMap<String, Vec<String>>,
    expires_at: Option<i64>,
    #[serde(default = "dry_run_default")]
    dry_run: bool,
    plan_digest: Option<String>,
}

struct Plan {
    plan: LabelPlan,
    digest: String,
    dry_run: bool,
}

impl Composite for Plan {
    fn dry_run(&self) -> bool {
        self.dry_run
    }

    fn preview(&self) -> Value {
        json!({"plan": self.plan, "plan_digest": self.digest, "summary": self.summary(),
               "dry_run": self.dry_run, "applied": false})
    }

    fn summary(&self) -> String {
        let label = &self.plan.change().label;
        if let Some(grant) = &self.plan.change().grant {
            let added_actions: usize = self
                .plan
                .ceiling_plans()
                .iter()
                .filter_map(|row| row["added_actions"].as_array())
                .map(Vec::len)
                .sum();
            let grantee = grant
                .grantee_principal
                .strip_prefix("reserved:")
                .unwrap_or(&grant.grantee_principal);
            let named = format!("Grant {grantee} {} on {label}: {} named actions, {} label adds, {added_actions} ceiling adds",
                grant.authority_kind, grant.actions.len(), self.plan.added_labels().len());
            let counted = format!(
                "{}: {} actions, {} label adds, {added_actions} ceiling adds; see preview",
                grant.authority_kind,
                grant.actions.len(),
                self.plan.added_labels().len()
            );
            bind_summary(&named, &counted, &self.digest)
        } else {
            let id = self
                .plan
                .change()
                .label_connections
                .iter()
                .next()
                .expect("label-add names a connection");
            let holders = modules(self.plan.existing_grants());
            let gain = if holders.is_empty() {
                "no module gains access".into()
            } else {
                format!(
                    "modules that gain access: {}",
                    holders.iter().copied().collect::<Vec<_>>().join(", ")
                )
            };
            let named = if self.plan.added_labels().is_empty() {
                format!("Keep {label} on {}: no change", prompt_label(id))
            } else {
                format!("Add {label} to {}: {gain}", prompt_label(id))
            };
            let counted = format!(
                "Add {label} to 1 connection: {} modules hold grants; full list in preview",
                holders.len()
            );
            bind_summary(&named, &counted, &self.digest)
        }
    }
}

fn label_plan(
    state: &Arc<ModuleState>,
    owner: &str,
    method: &str,
    params: &Value,
) -> Result<Plan, Value> {
    let invalid = |_| refusal("invalid_request", "invalid label operation parameters");
    let (change, dry_run, expected) = if method == manifest::ADMIN_LABEL_ADD_OP {
        let request: AddRequest = serde_json::from_value(params.clone()).map_err(invalid)?;
        (
            LabelChange {
                label: request.label,
                label_connections: BTreeSet::from([request.connection_id]),
                widen: BTreeMap::new(),
                grant: None,
            },
            request.dry_run,
            request.plan_digest,
        )
    } else {
        let request: GrantRequest = serde_json::from_value(params.clone()).map_err(invalid)?;
        let actions = composite_admin::named_actions("actions", request.actions)?;
        let widen = request
            .widen
            .into_iter()
            .map(|(id, actions)| {
                composite_admin::named_actions("widen", actions).map(|actions| (id, actions))
            })
            .collect::<Result<_, _>>()?;
        (
            LabelChange {
                label: request.label,
                label_connections: request.label_connections,
                widen,
                grant: Some(LabelGrantSpec {
                    grantee_principal: request.grantee_principal,
                    authority_kind: request.kind,
                    actions,
                    expires_at: request.expires_at,
                }),
            },
            request.dry_run,
            request.plan_digest,
        )
    };
    let plan = state
        .store()
        .plan_label_change(owner, &change)
        .map_err(|error| store_failure(&error))?
        .map_err(refused)?;
    let digest = digest(&plan)?;
    if !dry_run && expected.as_deref() != Some(&digest) {
        return Err(stale());
    }
    Ok(Plan {
        plan,
        digest,
        dry_run,
    })
}

pub(crate) async fn change(
    caller: Caller<'_>,
    owner: &str,
    params: &Value,
) -> Result<Value, ModuleError> {
    let (state, method) = (caller.state, caller.method);
    composite_admin::run(
        caller,
        || label_plan(state, owner, method, params),
        |plan, verified| match state.store().apply_label_change(
            &plan.plan,
            plexus_core::storage::history_reports::PressBy::command(verified),
        ) {
            Ok(Ok(grant_id)) => {
                json!({"result":{"applied":true,"grant_id":grant_id,"plan_digest":plan.digest}})
            }
            Ok(Err(refusal)) => refused(refusal),
            Err(error) => store_failure(&error),
        },
    )
    .await
}

/// Take a label off a connection. The person confirms it when a module may use
/// the connection only through that label.
pub(crate) async fn remove(
    state: &Arc<ModuleState>,
    owner: &str,
    params: &Value,
    route: &ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let (Some(id), Some(label)) = (params["connection_id"].as_str(), params["label"].as_str())
    else {
        return Ok(refusal(
            "invalid_request",
            "connection_id and label are required",
        ));
    };
    let store = state.store();
    loosening::ask_if_loosening(
        state,
        route,
        manifest::ADMIN_LABEL_REMOVE_OP,
        |removal: &LabelRemoval| {
            let modules: Vec<_> = modules(&removal.grants).into_iter().collect();
            loosening::remove_label_summary(store, id, label, &modules)
        },
        |confirmed| {
            loosening::answer(
                store.remove_connection_label_checked(owner, id, label, confirmed),
                |removed| json!({"result":{"connection_id":id,"label":label,"removed":removed}}),
                store_failure,
            )
        },
    )
    .await
}

pub(crate) fn binding_labels(
    state: &Arc<ModuleState>,
    owner: &str,
    app: &str,
    id: &str,
) -> Result<BindingLabels, Value> {
    state
        .store()
        .binding_labels(owner, id, app)
        .map_err(|error| store_failure(&error))
}

/// `at` names the host an address leads to, for example " at searx.example.org",
/// and is empty without one. Both forms of the sentence say it.
fn binding_summary(base: &str, at: &str, labels: &BindingLabels, digest: &str) -> String {
    let holders = modules(&labels.grants);
    let named = format!(
        "{base}{at}; labels: {}; grant holders: {}",
        labels.labels.iter().cloned().collect::<Vec<_>>().join(", "),
        if holders.is_empty() {
            "none".into()
        } else {
            holders.iter().copied().collect::<Vec<_>>().join(", ")
        }
    );
    let counted = format!(
        "Connect{at} with {} labels and {} module grant holders; full list in preview",
        labels.labels.len(),
        holders.len()
    );
    bind_summary(&named, &counted, digest)
}

struct TicketPlan {
    app: String,
    id: String,
    instance: Option<InstanceUrl>,
    labels: BindingLabels,
    digest: String,
    dry_run: bool,
}

impl Composite for TicketPlan {
    fn dry_run(&self) -> bool {
        self.dry_run
    }

    fn preview(&self) -> Value {
        let mut preview = json!({"app_key":self.app,"connection_id":self.id,
            "binding_labels":self.labels, "summary":self.summary(),
            "plan_digest":self.digest,"dry_run":true});
        if let Some(instance) = &self.instance {
            preview["instance_url"] = json!(instance.host());
        }
        preview
    }

    fn summary(&self) -> String {
        let base = format!(
            "issue a binding ticket for {} on {}",
            prompt_label(&self.app),
            prompt_label(&self.id)
        );
        let at = match &self.instance {
            Some(instance) => format!(" at {}", prompt_host(instance)),
            None => String::new(),
        };
        if self.labels.labels.is_empty() {
            base + &at
        } else {
            binding_summary(&base, &at, &self.labels, &self.digest)
        }
    }
}

fn ticket_plan(state: &Arc<ModuleState>, owner: &str, params: &Value) -> Result<TicketPlan, Value> {
    let invalid = || {
        refusal(
            "invalid_request",
            "issue-ticket requires an app_key and optional connection_id, dry_run and plan_digest",
        )
    };
    let app = params["app_key"].as_str().ok_or_else(invalid)?;
    let id = match params.get("connection_id") {
        None => format!("conn-{app}"),
        Some(value) => value.as_str().ok_or_else(invalid)?.to_string(),
    };
    let dry_run = params
        .get("dry_run")
        .map(|value| value.as_bool().ok_or_else(invalid))
        .transpose()?
        .unwrap_or(false);
    // The person confirms where the connection will lead, so an address that
    // can't be read is refused before anyone is asked.
    let instance = params
        .get("instance_url")
        .map(|value| InstanceUrl::parse(value.as_str().unwrap_or_default()))
        .transpose()
        .map_err(|message| refusal("invalid_request", message))?;
    let labels = binding_labels(state, owner, app, &id)?;
    let mut snapshot = params.clone();
    let fields = snapshot.as_object_mut().ok_or_else(invalid)?;
    fields.remove("dry_run");
    fields.remove("plan_digest");
    let digest = digest(&(owner, &snapshot, &labels))?;
    // Older clients can still request a ticket when no module gains access.
    // If they did preview it, honor that digest even for an unlabeled ticket.
    if !dry_run
        && (!labels.grants.is_empty() || params.get("plan_digest").is_some())
        && params["plan_digest"].as_str() != Some(&digest)
    {
        return Err(stale());
    }
    Ok(TicketPlan {
        app: app.into(),
        id,
        instance,
        labels,
        digest,
        dry_run,
    })
}

pub(crate) async fn issue_ticket(
    caller: Caller<'_>,
    owner: &str,
    params: &Value,
) -> Result<Value, ModuleError> {
    let state = caller.state;
    composite_admin::run(
        caller,
        || ticket_plan(state, owner, params),
        |plan, _| ceremony::issue_ticket_with_labels(state, owner, params, Some(&plan.labels)),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_includes_names_at_exact_limit_and_counts_above_it() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let labels = BindingLabels {
            labels: ["github".into()].into(),
            grants: vec![LabelGrant {
                grant_id: "lg_base".into(),
                principal: "direct".into(),
                grantee_principal: "reserved:basal".into(),
                label: "github".into(),
                authority_kind: "poll".into(),
                action_selectors: vec!["list_issues".into()],
                expires_at: None,
                generation: 0,
                created_at_ms: 0,
                connection_count: 1,
            }],
        };
        let overhead = binding_summary("a", "", &labels, &digest).chars().count() - 1;
        let base = "x".repeat(200 - overhead);
        let fits = binding_summary(&base, "", &labels, &digest);
        assert_eq!(fits.chars().count(), 200);
        assert!(fits.contains("labels: github; grant holders: basal"));
        let at = format!(" at …{}", "h".repeat(39));
        let exceeds = binding_summary(&base, &at, &labels, &digest);
        assert!(crate::operator_confirmation::valid_summary(&exceeds));
        assert!(exceeds.contains(&at), "{exceeds}");
        assert!(exceeds.contains("1 labels and 1 module grant holders; full list in preview"));
        assert!(exceeds.contains(&digest));
    }
}
