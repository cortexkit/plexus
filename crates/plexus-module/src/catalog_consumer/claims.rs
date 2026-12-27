use super::{body, Refusal};
use cortexkit_role_tool_provider::catalog::schema_digest;
use plexus_core::manifest::{AppManifest, TransportKind};
use plexus_core::storage::catalog_plugins::Install;
use plexus_core::PlexusStore;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static FACADE_NAMES: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    crate::manifest::build(crate::DEFAULT_MODULE_ID)
        .provides
        .into_iter()
        .flat_map(|role| match role {
            subc_protocol::manifest::ProviderRole::ToolProvider { tools, .. } => tools,
            _ => Vec::new(),
        })
        .map(|tool| tool.name)
        .collect()
});

fn is_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(super) fn tool_names(
    package: &str,
    manifest: &AppManifest,
) -> Result<BTreeSet<String>, Refusal> {
    if manifest.tools.is_some() {
        // An override labels a discovered tool; it does not reserve a name.
        return Ok(BTreeSet::new());
    }
    let prefix = body::package_name_parts(package)
        .and_then(|(_, name)| name.strip_prefix("plugin-"))
        .ok_or_else(|| {
            Refusal::new("plugin_tool_name_invalid", "invalid plugin package name")
                .with_why(plexus_core::causes::Why::PluginInvalid)
        })?
        .replace('-', "_");
    let mut names = BTreeSet::new();
    for action in manifest.actions_baseline.iter().filter(|a| !a.facade_only) {
        let name = format!("{prefix}_{}", action.name);
        if !is_name(&action.name) || !is_name(&name) || name.len() > 64 {
            return Err(Refusal::new("plugin_tool_name_invalid", name)
                .with_why(plexus_core::causes::Why::PluginInvalid));
        }
        let schema = match manifest.transport.kind {
            TransportKind::McpRemote => action.input_schema.as_ref(),
            TransportKind::RestApi => action.http.as_ref().map(|http| &http.args_schema),
            _ => None,
        };
        if !schema.is_some_and(|schema| schema_digest(schema).is_ok()) {
            return Err(Refusal::new(
                "connector_manifest_invalid",
                format!(
                    "served action {:?} requires a valid tool schema",
                    action.name
                ),
            )
            .with_why(plexus_core::causes::Why::PluginInvalid));
        }
        names.insert(name);
    }
    if names.is_empty() {
        return Err(Refusal::new(
            "connector_manifest_invalid",
            "plugin must have at least one served action",
        )
        .with_why(plexus_core::causes::Why::PluginInvalid));
    }
    Ok(names)
}

pub(super) fn store_read_failure(error: cortexkit_store::StoreError) -> Refusal {
    Refusal::new(
        "connector_catalog_unavailable",
        "could not read the connector catalog",
    )
    .with_store(&error)
}

#[derive(Clone)]
pub(super) struct Claims {
    names: BTreeMap<String, String>,
    tags: BTreeMap<String, String>,
    titles: BTreeMap<String, String>,
}

impl Claims {
    pub(super) fn load(
        store: &PlexusStore,
        installed: &[Install],
        retains_tag: impl Fn(&Install) -> bool,
    ) -> Result<Self, Refusal> {
        let mut claims = Self {
            names: store
                .catalog_plugin_retired_tool_names()
                .map_err(store_read_failure)?,
            tags: BTreeMap::new(),
            titles: BTreeMap::new(),
        };
        for install in installed {
            let Some(tag) = &install.capability_tag else {
                continue;
            };
            let manifest = store
                .cached_manifest(&install.key)
                .map_err(store_read_failure)?;
            let names = tool_names(&install.package, &manifest)?;
            claims.claim(
                &install.package,
                &manifest.name,
                retains_tag(install).then_some(tag),
                &names,
            )?;
        }
        Ok(claims)
    }

    pub(super) fn claim(
        &mut self,
        package: &str,
        title: &str,
        tag: Option<&str>,
        names: &BTreeSet<String>,
    ) -> Result<(), Refusal> {
        for name in names {
            let reserved = FACADE_NAMES.contains(name);
            let owner = self
                .names
                .get(name)
                .filter(|owner| owner.as_str() != package);
            if reserved || owner.is_some() {
                return Err(Refusal::new(
                    "plugin_tool_name_taken",
                    format!("{name} is already in use"),
                )
                .with_why(plexus_core::causes::Why::PluginConflicts {
                    name: Some(name.clone()),
                    other: owner.filter(|_| !reserved).map(|owner| self.plugin(owner)),
                }));
            }
        }
        if let Some(tag) = tag {
            if let Some(owner) = self.tags.get(tag).filter(|owner| owner.as_str() != package) {
                return Err(Refusal::new(
                    "plugin_capability_taken",
                    format!("{tag} is already in use"),
                )
                .with_why(plexus_core::causes::Why::PluginConflicts {
                    name: Some(tag.into()),
                    other: Some(self.plugin(owner)),
                }));
            }
            self.tags.insert(tag.into(), package.into());
        }
        self.names
            .extend(names.iter().map(|name| (name.clone(), package.into())));
        self.titles.insert(package.into(), title.into());
        Ok(())
    }

    fn plugin(&self, package: &str) -> plexus_core::causes::Thing {
        plexus_core::causes::Thing {
            id: package.into(),
            name: self.titles.get(package).cloned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plugin_conflicts_name_the_other_plugin_but_not_plexus() {
        let store = crate::test_support::open_memory_store("plugin-conflicts-causes");
        let mut claims = Claims::load(&store, &[], |_| true).unwrap();
        let names = BTreeSet::from(["demo_list".into()]);
        claims
            .claim("@first/plugin-demo", "First Demo", Some("demo"), &names)
            .unwrap();
        let conflicting = [
            claims
                .claim("@second/plugin-demo", "Second Demo", None, &names)
                .unwrap_err(),
            claims
                .claim(
                    "@second/plugin-demo",
                    "Second Demo",
                    Some("demo"),
                    &BTreeSet::new(),
                )
                .unwrap_err(),
        ];
        for refusal in conflicting {
            let entry = refusal.entry("@second/plugin-demo", true);
            assert_eq!(entry["causes"][0]["code"], "plugin_conflicts");
            assert_eq!(
                entry["causes"][0]["values"]["other"],
                json!({"id":"@first/plugin-demo","name":"First Demo"})
            );
            assert!(refusal
                .entry("@second/plugin-demo", false)
                .get("causes")
                .is_none());
        }
        let own = BTreeSet::from([FACADE_NAMES.first().unwrap().clone()]);
        let builtin = claims
            .claim("@second/plugin-demo", "Second Demo", None, &own)
            .unwrap_err();
        let entry = builtin.entry("@second/plugin-demo", true);
        assert_eq!(entry["causes"][0]["code"], "plugin_conflicts");
        assert!(entry["causes"][0]["values"].get("other").is_none());
    }
}
