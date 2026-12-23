//! Prefrontal's inventory and on-demand file reads for installed plugin skills.

use crate::{
    catalog_consumer::skills, plugin_access, replies::blocking_section, routes::RouteBinding,
    ModuleState,
};
use plexus_core::{
    event_key::PLUGIN_SKILLS_CHANGED,
    jcs::sha256_hex,
    storage::catalog_plugins::{GrantedSkillPackage, PluginSkill, PluginSkillIndex},
    PlexusStore,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

pub(crate) const LIST: &str = "plugin_skills.list";
pub(crate) const READ: &str = "plugin_skills.read";
const KIND: &str = "plugin_package";

pub(super) fn is_method(method: &str) -> bool {
    matches!(method, LIST | READ)
}

pub(crate) fn relative_path(path: &str) -> bool {
    !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
}

fn skill_id(package: &str, path: &str) -> String {
    // The separators cannot occur in a package name, source kind or accepted path.
    let hash = Sha256::digest(format!("{package}\0{KIND}\0{path}"));
    format!(
        "ps_{}",
        data_encoding::BASE32_NOPAD
            .encode(&hash)
            .to_ascii_lowercase()
    )
}

struct Inventory {
    packages: Vec<GrantedSkillPackage>,
    revision: String,
}

fn inventory(store: &PlexusStore, agent: &str) -> Result<Inventory, Value> {
    let packages =
        blocking_section(|| store.granted_catalog_skill_packages(agent)).map_err(|error| {
            crate::wire::store_failure(
                "plugin skills",
                "plugin skill inventory could not be read",
                &error,
            )
        })?;
    let digest =
        sha256_hex(&serde_json::to_vec(&packages).expect("serialize plugin skill inventory"));
    Ok(Inventory {
        packages,
        revision: format!("psr_{digest}"),
    })
}

fn source(package: &GrantedSkillPackage) -> Value {
    json!({"kind":KIND,"package":package.package,"plugin_title":package.plugin_title})
}

fn rows(package: &GrantedSkillPackage) -> impl Iterator<Item = (&str, &PluginSkill)> {
    let skills = match &package.index {
        Some(PluginSkillIndex::Ready { skills, .. }) => Some(skills),
        _ => None,
    };
    skills
        .into_iter()
        .flatten()
        .map(|(path, skill)| (path.as_str(), skill))
}

impl Inventory {
    fn list(&self) -> Value {
        let mut skills = Vec::new();
        let mut unavailable_sources = Vec::new();
        for package in &self.packages {
            for (path, skill) in rows(package) {
                let mut row = json!({
                    "id":skill_id(&package.package, path), "name":skill.name,
                    "description":skill.description, "guide":skill.guide, "source":source(package)
                });
                if let Some(title) = &skill.title {
                    row["title"] = json!(title);
                }
                skills.push(row);
            }
            let reasons: BTreeSet<_> = match &package.index {
                Some(PluginSkillIndex::Ready { unavailable, .. }) => {
                    unavailable.values().map(|problem| problem.code()).collect()
                }
                Some(PluginSkillIndex::Unverified) => BTreeSet::from(["skill_file_unverified"]),
                None => BTreeSet::from(["inventory_pending"]),
            };
            for reason in reasons {
                unavailable_sources
                    .push(json!({"kind":KIND,"package":package.package,"reason_code":reason}));
            }
        }
        json!({"result":{"revision":self.revision,"skills":skills,"unavailable_sources":unavailable_sources}})
    }

    fn resolve(
        &self,
        id: &str,
        revision: &str,
    ) -> Result<(&GrantedSkillPackage, &str, &PluginSkill), Value> {
        let mut matches = self
            .packages
            .iter()
            .flat_map(|package| rows(package).map(move |(path, skill)| (package, path, skill)))
            .filter(|(package, path, _)| skill_id(&package.package, path) == id);
        let target = matches
            .next()
            .filter(|_| matches.next().is_none())
            .ok_or_else(|| {
                crate::tool_error(
                    "skill_not_available",
                    "The plugin skill is not available to this Fonso",
                )
            })?;
        if self.revision != revision {
            return Err(crate::tool_error(
                "skill_inventory_stale",
                "List plugin skills again before reading a file",
            ));
        }
        Ok(target)
    }
}

pub(super) async fn run(
    state: &ModuleState,
    binding: &RouteBinding,
    method: &str,
    request: &Map<String, Value>,
) -> Value {
    if !plugin_access::prefrontal_service(binding) {
        return crate::tool_error(
            "plugin_access_service_required",
            "Plugin skills require a Classic Prefrontal service route",
        );
    }
    match dispatch(state, method, request).await {
        Ok(reply) | Err(reply) => reply,
    }
}

async fn dispatch(
    state: &ModuleState,
    method: &str,
    request: &Map<String, Value>,
) -> Result<Value, Value> {
    use plugin_access::invalid;
    plugin_access::validate_request(request)?;
    let params = request
        .get("params")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("params", "object_required"))?;
    if let Some(field) = params.keys().find(|field| {
        field.as_str() != "agent_id"
            && !(method == READ && matches!(field.as_str(), "id" | "revision" | "path"))
    }) {
        return Err(invalid(field, "unknown_field"));
    }
    let required = |field: &str| {
        params
            .get(field)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| invalid(field, "string_required"))
    };
    let agent = required("agent_id")?;
    if method == LIST {
        return Ok(inventory(state.store(), agent)?.list());
    }
    let id = required("id")?;
    let revision = required("revision")?;
    let path = params
        .get("path")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid("path", "string_required"))
        })
        .transpose()?
        .unwrap_or("SKILL.md");
    let inventory_before = inventory(state.store(), agent)?;
    let (package, skill_path, skill) = inventory_before.resolve(id, revision)?;
    let unsupported = || {
        crate::tool_error("skill_file_unsupported", "The requested file must be pinned UTF-8 text of at most 1 MiB inside this skill folder")
    };
    let pin = skill
        .files
        .get(path)
        .filter(|pin| relative_path(path) && pin.bytes <= skills::FILE_LIMIT)
        .ok_or_else(unsupported)?;
    let folder = skill_path
        .strip_suffix("SKILL.md")
        .expect("skill path suffix");
    let file = skills::read_file(
        state,
        &package.archive_sha256,
        &format!("{folder}{path}"),
        pin,
    )
    .await;
    // The archive read is asynchronous. Do not hand out bytes if access or
    // the accepted package changed while Entorhinal was answering.
    inventory(state.store(), agent)?.resolve(id, revision)?;
    // Only a digest mismatch says the bytes differ from the installed package;
    // any other failure is Entorhinal being unreachable or answering badly, which
    // a later read can get past.
    let bytes = file.map_err(|refusal| match refusal.code {
        "sha_mismatch" => crate::tool_error(
            "skill_file_unverified",
            "The file could not be verified against the installed package",
        ),
        _ => crate::tool_error(
            "skill_source_unavailable",
            "The installed package could not be read right now; try again",
        ),
    })?;
    let text = String::from_utf8(bytes).map_err(|_| unsupported())?;
    Ok(
        json!({"result":{"text":text,"digest":pin.sha256,"size":pin.bytes,"source":source(package)}}),
    )
}

pub(crate) type Sink = Arc<dyn Fn(Vec<(String, Value)>) + Send + Sync>;

pub(crate) fn publish_changes(state: &ModuleState, agents: BTreeSet<String>) {
    let Some(sink) = state.runtime.catalog_plugin_wakes.skills_sink.get() else {
        return;
    };
    let notices = agents
        .into_iter()
        .filter_map(|agent| {
            let revision = inventory(state.store(), &agent).ok()?.revision;
            let body = json!({"agent_id":agent,"revision":revision});
            Some((agent, body))
        })
        .collect::<Vec<_>>();
    if !notices.is_empty() {
        sink(notices);
    }
}

pub(crate) fn bus_sink(bus: Arc<crate::bus::RouteFactBus>) -> Sink {
    Arc::new(move |notices| {
        let bus = Arc::clone(&bus);
        tokio::spawn(async move {
            for (agent, body) in notices {
                let Some(headers) = crate::bus::plugin_skills_headers(&agent) else {
                    continue;
                };
                if let Err(code) = bus
                    .publish_plugin_notice(
                        PLUGIN_SKILLS_CHANGED,
                        &headers,
                        body.to_string().into_bytes(),
                    )
                    .await
                {
                    tracing::warn!(
                        target: "bus",
                        %code,
                        "plugin_skills_changed notice not published"
                    );
                }
            }
        });
    })
}
