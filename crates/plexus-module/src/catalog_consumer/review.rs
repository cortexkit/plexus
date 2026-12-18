use super::{Package, ReviewedConnector};
use plexus_core::{
    jcs,
    manifest::{ActionBaseline, AppManifest, AuthMode, Risk},
    permissions::action_short_title,
    storage::catalog_plugins::{preserves_plugin_authority, Install},
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

const MAX_REVIEW_BYTES: usize = 1024 * 1024;

fn scope_label(profile: Option<&str>, scope: &str) -> Option<&'static str> {
    static GOOGLE_WORKSPACE: OnceLock<BTreeMap<&str, &str>> = OnceLock::new();
    static SLACK: OnceLock<BTreeMap<&str, &str>> = OnceLock::new();
    let (labels, source) = match profile {
        Some("google-workspace") => (
            &GOOGLE_WORKSPACE,
            include_str!("scope_labels/google-workspace.tsv"),
        ),
        Some("slack") => (&SLACK, include_str!("scope_labels/slack.tsv")),
        _ => return None,
    };
    labels
        .get_or_init(|| {
            source
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(|line| {
                    line.split_once('\t')
                        .expect("scope and label separated by tab")
                })
                .collect()
        })
        .get(scope)
        .copied()
}

fn scope_facts<'a>(
    profile: Option<&str>,
    scopes: impl IntoIterator<Item = &'a String>,
) -> Vec<Value> {
    scopes
        .into_iter()
        .map(|scope| json!({"scope":scope,"label":scope_label(profile, scope)}))
        .collect()
}

pub(super) fn append_card_scopes(
    card: &mut String,
    profile: Option<&str>,
    scopes: &BTreeSet<String>,
) {
    if !scopes.is_empty() {
        let labels = scopes
            .iter()
            .map(|scope| scope_label(profile, scope).unwrap_or(scope))
            .collect::<Vec<_>>();
        card.push_str("\nSign-in access: ");
        card.push_str(&labels.join("; "));
    }
}

pub(super) fn append_server_tools_card(card: &mut String, manifest: &AppManifest) {
    let exempt = exception_names(manifest, ActionBaseline::permits_unprompted_server_write);
    card.push_str("Its tools are listed after you connect.");
    if exempt.is_empty() {
        card.push_str(" Each one asks you first unless the service marks it read-only.");
    } else {
        card.push_str(" Writes ask you first, except for these tools when the service marks them as non-destructive writes: ");
        card.push_str(&exempt);
        card.push('.');
    }
}

fn exception_names(manifest: &AppManifest, predicate: impl Fn(&ActionBaseline) -> bool) -> String {
    manifest
        .actions_baseline
        .iter()
        .filter(|action| predicate(action))
        .map(|action| action_short_title(&action.name, &action.name.replace(['_', '-'], " "), None))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn exception_warnings(manifest: &AppManifest) -> Vec<String> {
    let writes = exception_names(manifest, ActionBaseline::permits_unprompted_server_write);
    let reads = exception_names(manifest, |action| {
        !action.use_server_risk
            && action.risk == Risk::Read
            && action.ask_first != Some(true)
            && action.targets.is_none()
            && !action.returns_credential_material()
    });
    let mut warnings = Vec::new();
    if !writes.is_empty() {
        warnings.push(format!("Some tools run without asking you when the service marks them as ordinary changes: {writes}."));
    }
    if !reads.is_empty() {
        warnings.push(format!(
            "Some tools are treated as read-only, so they run without asking you: {reads}."
        ));
    }
    warnings
}

fn oauth_profile(manifest: &AppManifest) -> Option<&str> {
    manifest
        .auth
        .oauth
        .as_ref()
        .map(|oauth| oauth.profile_id.as_str())
}

pub(super) fn sign_in_need(manifest: &AppManifest, key_provider: Option<&str>) -> Option<Value> {
    let provider = oauth_profile(manifest).or(key_provider)?;
    Some(match manifest.mcp_oauth_resource() {
        Some(resource) => json!({"provider":provider,"resource":resource}),
        None => json!({"provider":provider}),
    })
}

pub(super) enum Prior<'a> {
    Installed(&'a Install, Arc<AppManifest>),
    Replaced(&'a Package, Option<Box<ReviewedConnector>>),
}

impl Prior<'_> {
    fn connector(&self) -> Option<Connector<'_>> {
        match self {
            Self::Installed(install, manifest) => Some(Connector {
                manifest,
                key_provider: install.key_provider.as_deref(),
                scopes: &install.scopes,
            }),
            Self::Replaced(_, connector) => connector.as_deref().map(Connector::from),
        }
    }

    fn version(&self) -> &str {
        match self {
            Self::Installed(install, _) => &install.version,
            Self::Replaced(package, _) => package.version(),
        }
    }

    fn matches_pin(&self, package: &Package) -> bool {
        package.version() == self.version()
            && match self {
                Self::Installed(install, _) => package.matches_install(install),
                Self::Replaced(replaced, _) => {
                    package.manifest_sha256 == replaced.manifest_sha256
                        && package.archive_sha256 == replaced.archive_sha256
                }
            }
    }
}

struct Connector<'a> {
    manifest: &'a AppManifest,
    key_provider: Option<&'a str>,
    scopes: &'a BTreeSet<String>,
}

impl<'a> From<&'a ReviewedConnector> for Connector<'a> {
    fn from(connector: &'a ReviewedConnector) -> Self {
        Self {
            manifest: &connector.manifest.manifest,
            key_provider: connector.key_provider.as_deref(),
            scopes: &connector.scopes,
        }
    }
}

impl Connector<'_> {
    fn fact(&self) -> Value {
        let mut fact = connector_fact(self.manifest);
        if !self.scopes.is_empty() {
            fact["scopes"] = json!(scope_facts(oauth_profile(self.manifest), self.scopes));
        }
        fact
    }

    fn sign_in(&self) -> Option<Value> {
        sign_in_need(self.manifest, self.key_provider)
    }
}

pub(super) fn fact(
    package: &Package,
    connector: Option<&ReviewedConnector>,
    prior: Option<&Prior<'_>>,
) -> Value {
    let connector = connector.map(Connector::from);
    let needs = connector.as_ref().and_then(Connector::sign_in);
    let (update, no_new_asks) = prior.map_or((Value::Null, false), |prior| {
        let (update, no_new_asks) = update_for(prior, connector.as_ref());
        (update, no_new_asks && !prior.matches_pin(package))
    });
    let mut fact = json!({
        "package":package.name,
        "version":package.version(),
        "connector":connector.as_ref().map(Connector::fact),
        "needs":needs.into_iter().collect::<Vec<_>>(),
        "update":update,
        "warnings":connector.as_ref().map(|connector| exception_warnings(connector.manifest)).unwrap_or_default(),
        "choices":[],
    });
    if no_new_asks {
        fact["asks"] = json!(false);
    }
    fact
}

fn connector_fact(manifest: &AppManifest) -> Value {
    let tools = tool_listing(manifest);
    let mut fact = json!({
        "name":manifest.name,
        "url":manifest.transport.url,
        "tools":tools,
    });
    if manifest.tools.is_none() {
        let (reads, writes) = super::action_counts(manifest);
        fact["reads"] = json!(reads);
        fact["writes"] = json!(writes);
    }
    fact
}

fn update_for(prior: &Prior<'_>, next: Option<&Connector<'_>>) -> (Value, bool) {
    let old = prior.connector();
    let before = old.as_ref().map(|connector| connector.manifest);
    let after = next.map(|connector| connector.manifest);
    let mut rows = Vec::new();
    match (before, next) {
        (Some(old), Some(next)) => {
            let next = next.manifest;
            if old.transport.url != next.transport.url {
                rows.push(row(
                    "changed",
                    "url",
                    Some(json!(old.transport.url)),
                    Some(json!(next.transport.url)),
                ));
            }
            if old.tools != next.tools {
                rows.push(row(
                    "changed",
                    "tools",
                    Some(json!(tool_listing(old))),
                    Some(json!(tool_listing(next))),
                ));
            }
        }
        (Some(old), None) => {
            rows.push(row("removed", "connector", Some(connector_fact(old)), None))
        }
        (None, Some(next)) => rows.push(row("added", "connector", None, Some(next.fact()))),
        (None, None) => {}
    }
    let old_need = old.as_ref().and_then(Connector::sign_in);
    let next_need = next.and_then(Connector::sign_in);
    let api_key_binding_changed = before.zip(after).is_some_and(|(old, next)| {
        old.auth.mode == AuthMode::ApiKey
            && next.auth.mode == AuthMode::ApiKey
            && old.credential_bindings != next.credential_bindings
    });
    if old_need != next_need || api_key_binding_changed {
        let change = match (&old_need, &next_need) {
            (None, Some(_)) => "added",
            (Some(_), None) => "removed",
            _ => "changed",
        };
        rows.push(row(change, "sign_in", old_need, next_need));
    }
    // A newly added connector is one change, not a row per tool it supplies.
    if before.is_some() {
        action_rows(before, after, &mut rows);
    }
    let keeps_access = match (prior, next) {
        (Prior::Installed(install, old), Some(next)) => preserves_plugin_authority(
            old,
            next.manifest,
            install.key_provider.as_deref(),
            next.key_provider,
            &install.scopes,
            next.scopes,
        ),
        _ => false,
    };
    let mut update = json!({
        "from_version":prior.version(),
        "keeps_access":keeps_access,
        "rows":rows,
    });
    let empty = BTreeSet::new();
    let old_scopes = old.as_ref().map_or(&empty, |connector| connector.scopes);
    let next_scopes = next.map_or(&empty, |connector| connector.scopes);
    if old_scopes != next_scopes {
        update["added_scopes"] = json!(scope_facts(
            after.and_then(oauth_profile),
            next_scopes.difference(old_scopes),
        ));
        update["removed_scopes"] = json!(scope_facts(
            before.and_then(oauth_profile),
            old_scopes.difference(next_scopes),
        ));
    }
    // An update asks for nothing new only when it keeps the Fonsos' access, or when
    // neither version has a connector. Everything else waits for a person, even
    // where Service Connections gains no authority: removing the connector, a prior
    // connector known only from the replaced package, and tier or defaults changes.
    (
        update,
        keeps_access || (before.is_none() && after.is_none()),
    )
}

fn tool_listing(manifest: &AppManifest) -> &'static str {
    if manifest.tools.is_some() {
        "from_server"
    } else {
        "reviewed"
    }
}

fn action_projection(action: &ActionBaseline, server_listed: bool) -> Value {
    let targets = action
        .targets
        .as_ref()
        .into_iter()
        .flatten()
        .map(|target| json!(target.kind))
        .collect::<Vec<_>>();
    let mut projection = json!({
        "risk":action.risk,
        "ask_first":if server_listed {
            !action.permits_unprompted_server_write() && (
                action.risk != Risk::Read || action.ask_first == Some(true) || action.targets.is_some()
            )
        } else {
            action.ask_first.unwrap_or(false)
        },
        "targets":targets,
    });
    if let Some(words) = &action.words {
        projection["title"] = json!(action_short_title(
            &action.name,
            "",
            Some(words.to.as_str()),
        ));
    }
    projection
}

fn action_rows(old: Option<&AppManifest>, next: Option<&AppManifest>, rows: &mut Vec<Value>) {
    let before = old
        .into_iter()
        .flat_map(|manifest| {
            manifest.actions_baseline.iter().map(|action| {
                (
                    action.name.as_str(),
                    action_projection(action, manifest.tools.is_some()),
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    let after = next
        .into_iter()
        .flat_map(|manifest| {
            manifest.actions_baseline.iter().map(|action| {
                (
                    action.name.as_str(),
                    action_projection(action, manifest.tools.is_some()),
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    let names = before
        .keys()
        .chain(after.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    for name in names {
        match (before.get(name), after.get(name)) {
            (Some(old), None) => rows.push(row("removed", name, Some(old.clone()), None)),
            (None, Some(next)) => rows.push(row("added", name, None, Some(next.clone()))),
            (Some(old), Some(next)) if old != next => {
                rows.push(row("changed", name, Some(old.clone()), Some(next.clone())))
            }
            _ => {}
        }
    }
}

fn row(change: &str, label: &str, before: Option<Value>, after: Option<Value>) -> Value {
    let mut row = json!({"change":change,"label":label});
    if let Some(before) = before {
        row["before"] = before;
    }
    if let Some(after) = after {
        row["after"] = after;
    }
    row
}

pub(super) fn enforce_size_limit(reply: Value, packages: &[&str]) -> Value {
    let canonical = jcs::canonicalize(&reply).expect("catalog check replies are canonicalizable");
    if canonical.len() <= MAX_REVIEW_BYTES {
        return reply;
    }
    json!({"error":{"code":"review_too_large","detail":{"packages":packages}}})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gmail() -> AppManifest {
        crate::catalog_loader::parse_catalog_manifest(include_str!(
            "../../../plexus-core/tests/fixtures/reviewed-gmail.jsonc"
        ))
        .unwrap()
        .manifest
    }

    #[test]
    fn action_rows_expose_only_risk_ask_first_target_kinds_and_short_title() {
        let next = gmail();
        let mut rows = Vec::new();
        action_rows(None, Some(&next), &mut rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["label"], "gmail.send");
        assert_eq!(
            rows[0]["after"],
            json!({
                "risk":"write",
                "ask_first":false,
                "targets":["email","email","email"],
                "title":"Send mail",
            })
        );
    }

    #[test]
    fn action_rows_ignore_schema_http_and_error_signal_only_changes() {
        use plexus_core::manifest::{ErrorMatch, ErrorSignal, ErrorSignalRule};

        let old = gmail();
        let mut next = old.clone();
        let action = &mut next.actions_baseline[0];
        let http = action.http.as_mut().unwrap();
        http.path = "/internal/v2/send".into();
        http.args_schema = json!({"internal":{"schema":"x".repeat(4096)}});
        action.error_signals = Some(vec![ErrorSignalRule {
            status: 429,
            signal: ErrorSignal::QuotaExhausted,
            matches: ErrorMatch::Json {
                pointer: "/error".into(),
                value: json!("quota"),
            },
        }]);

        let mut rows = Vec::new();
        action_rows(Some(&old), Some(&next), &mut rows);
        assert_eq!(rows, Vec::<Value>::new());
        let scopes = BTreeSet::new();
        assert!(!preserves_plugin_authority(
            &old, &next, None, None, &scopes, &scopes
        ));
    }
}
