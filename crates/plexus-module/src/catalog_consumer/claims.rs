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

pub(super) fn store_read_failure(_: cortexkit_store::StoreError) -> Refusal {
    Refusal::new(
        "connector_catalog_unavailable",
        "could not read the connector catalog",
    )
}

#[derive(Clone)]
pub(super) struct Claims {
    names: BTreeMap<String, String>,
    tags: BTreeMap<String, String>,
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
                retains_tag(install).then_some(tag),
                &names,
            )?;
        }
        Ok(claims)
    }

    pub(super) fn claim(
        &mut self,
        package: &str,
        tag: Option<&str>,
        names: &BTreeSet<String>,
    ) -> Result<(), Refusal> {
        for name in names {
            if FACADE_NAMES.contains(name)
                || self.names.get(name).is_some_and(|owner| owner != package)
            {
                return Err(Refusal::new(
                    "plugin_tool_name_taken",
                    format!("{name} is already in use"),
                )
                .with_why(plexus_core::causes::Why::PluginConflicts {
                    name: Some(name.clone()),
                }));
            }
        }
        if let Some(tag) = tag {
            if self.tags.get(tag).is_some_and(|owner| owner != package) {
                return Err(Refusal::new(
                    "plugin_capability_taken",
                    format!("{tag} is already in use"),
                )
                .with_why(plexus_core::causes::Why::PluginConflicts {
                    name: Some(tag.into()),
                }));
            }
            self.tags.insert(tag.into(), package.into());
        }
        self.names
            .extend(names.iter().map(|name| (name.clone(), package.into())));
        Ok(())
    }
}
