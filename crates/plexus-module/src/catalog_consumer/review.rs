use super::{Package, ReviewedConnector};
use plexus_core::{
    jcs,
    manifest::{ActionBaseline, AppManifest},
    permissions::action_short_title,
    storage::catalog_plugins::{preserves_plugin_authority, Install},
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_REVIEW_BYTES: usize = 1024 * 1024;

pub(super) fn sign_in_need(manifest: &AppManifest, key_provider: Option<&str>) -> Option<Value> {
    let provider = manifest
        .auth
        .oauth
        .as_ref()
        .map(|oauth| oauth.profile_id.as_str())
        .or(key_provider)?;
    Some(match manifest.mcp_oauth_resource() {
        Some(resource) => json!({"provider":provider,"resource":resource}),
        None => json!({"provider":provider}),
    })
}

pub(super) fn fact(
    package: &Package,
    version: &str,
    connector: &ReviewedConnector,
    prior: Option<(&Install, &AppManifest)>,
) -> Value {
    let manifest = &connector.manifest.manifest;
    let needs = sign_in_need(manifest, connector.key_provider.as_deref())
        .into_iter()
        .collect::<Vec<_>>();
    let update = prior.map(|(install, old)| {
        update_for(
            install,
            Some(old),
            Some(manifest),
            connector.key_provider.as_deref(),
        )
    });
    package_fact(
        package,
        version,
        Some(connector_fact(manifest)),
        needs,
        update,
    )
}

pub(super) fn without_connector_fact(
    package: &Package,
    version: &str,
    prior: Option<(&Install, &AppManifest)>,
) -> Value {
    let update = prior.map(|(install, old)| update_for(install, Some(old), None, None));
    package_fact(package, version, None, Vec::new(), update)
}

fn package_fact(
    package: &Package,
    version: &str,
    connector: Option<Value>,
    needs: Vec<Value>,
    update: Option<Value>,
) -> Value {
    json!({
        "package":package.name,
        "version":version,
        "connector":connector,
        "needs":needs,
        "update":update,
        "warnings":[],
        "choices":[],
    })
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

fn update_for(
    install: &Install,
    old: Option<&AppManifest>,
    next: Option<&AppManifest>,
    next_key_provider: Option<&str>,
) -> Value {
    let mut rows = Vec::new();
    match (old, next) {
        (Some(old), Some(next)) => {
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
        (None, Some(next)) => {
            rows.push(row("added", "connector", None, Some(connector_fact(next))))
        }
        (None, None) => {}
    }
    let old_need = old.and_then(|old| sign_in_need(old, install.key_provider.as_deref()));
    let next_need = next.and_then(|next| sign_in_need(next, next_key_provider));
    if old_need != next_need {
        let change = match (&old_need, &next_need) {
            (None, Some(_)) => "added",
            (Some(_), None) => "removed",
            _ => "changed",
        };
        rows.push(row(change, "sign_in", old_need, next_need));
    }
    action_rows(old, next, &mut rows);
    let keeps_access = match (old, next) {
        (Some(old), Some(next)) => preserves_plugin_authority(
            old,
            next,
            install.key_provider.as_deref(),
            next_key_provider,
        ),
        _ => false,
    };
    json!({
        "from_version":install.version,
        "keeps_access":keeps_access,
        "rows":rows,
    })
}

fn tool_listing(manifest: &AppManifest) -> &'static str {
    if manifest.tools.is_some() {
        "from_server"
    } else {
        "reviewed"
    }
}

fn action_projection(action: &ActionBaseline) -> Value {
    let targets = action
        .targets
        .as_ref()
        .into_iter()
        .flatten()
        .map(|target| json!(target.kind))
        .collect::<Vec<_>>();
    let mut projection = json!({
        "risk":action.risk,
        "ask_first":action.ask_first,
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
        .flat_map(|manifest| manifest.actions_baseline.iter())
        .map(|action| (action.name.as_str(), action_projection(action)))
        .collect::<BTreeMap<_, _>>();
    let after = next
        .into_iter()
        .flat_map(|manifest| manifest.actions_baseline.iter())
        .map(|action| (action.name.as_str(), action_projection(action)))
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

pub(super) fn enforce_size_limit(reply: Value, packages: &[Package]) -> Value {
    let canonical = jcs::canonicalize(&reply).expect("catalog check replies are canonicalizable");
    if canonical.len() <= MAX_REVIEW_BYTES {
        return reply;
    }
    let packages = packages
        .iter()
        .filter(|package| package.kind == "plugin")
        .map(|package| package.name.clone())
        .collect::<Vec<_>>();
    json!({"error":{"code":"review_too_large","detail":{"packages":packages}}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_a_connector_to_an_installed_version_has_an_added_row() {
        let next =
            super::super::parse_catalog_manifest(&super::super::tests::linear("cortexkit__linear"))
                .unwrap()
                .manifest;
        let install = Install {
            package: "@cortexkit/plugin-linear".into(),
            version: "0.9.0".into(),
            manifest_sha256: "old-manifest".into(),
            archive_sha256: "old-archive".into(),
            key: "cortexkit__linear".into(),
            connection_id: "old-connection".into(),
            generation_id: "old-generation".into(),
            key_provider: None,
            credential_id: None,
            capability_tag: None,
            capability_title: None,
            capability_guide: None,
        };
        let update = update_for(&install, None, Some(&next), None);
        assert_eq!(update["from_version"], "0.9.0");
        assert_eq!(update["keeps_access"], false);
        let rows = update["rows"].as_array().unwrap();
        let connector = rows.iter().find(|row| row["label"] == "connector").unwrap();
        assert_eq!(connector["change"], "added");
        assert_eq!(connector["after"]["name"], "Linear");
        assert_eq!(connector["after"]["tools"], "reviewed");
        assert!(connector.get("before").is_none());
    }

    fn gmail() -> AppManifest {
        super::super::parse_catalog_manifest(include_str!("../../../../catalog/gmail.jsonc"))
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
        assert!(!preserves_plugin_authority(&old, &next, None, None));
    }
}
