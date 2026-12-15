//! Review signed plugin packages and record offers for Entorhinal's install card.

pub(super) mod activation;
mod blobs;
mod body;
mod claims;
mod picks;
mod review;
pub(super) mod uses;
pub(super) use picks::{card_fleet_labels, picked_names, EntorhinalFleet, Fleet};

use crate::{
    catalog_loader::parse_catalog_manifest,
    replies::{blocking_section, send_tool_response, tool_error},
    ModuleError, ModuleState,
};
use plexus_core::manifest::{AppManifest, AuthMode, IngestedManifest, Risk, TransportKind};
use plexus_core::storage::catalog_plugins::{Install, PluginCapability};
use plexus_core::PlexusStore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;
use subc_protocol::{Frame, Principal};
use tokio::sync::mpsc;

pub(super) const CAPABILITY: &str = "ck-catalog-consumer-plugin/v1";
pub(super) const SERVICE: &str = "catalog-consumer";
pub(super) const CHECK: &str = "catalog_consumer.check";
pub(super) const PREFETCH: &str = "catalog_consumer.prefetch";

pub(super) fn is_caller(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "entorhinal")
}

pub(super) async fn serve(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &ModuleState,
) -> Result<(), ModuleError> {
    let response = match serde_json::from_slice::<Value>(&frame.body) {
        Ok(body) if body.get("name").is_none() => match body["method"].as_str() {
            Some(method @ (CHECK | PREFETCH)) => {
                run(
                    method,
                    &body["params"],
                    state.store(),
                    state.runtime.catalog_consumer_connection_file.as_deref(),
                )
                .await
            }
            _ => service_refusal(),
        },
        _ => service_refusal(),
    };
    send_tool_response(
        writer,
        frame.header.ver,
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        response,
    )
    .await
}

fn service_refusal() -> Value {
    tool_error("unknown_method", "the catalog-consumer service only serves catalog_consumer.check and catalog_consumer.prefetch")
}

async fn run(
    method: &str,
    params: &Value,
    store: &PlexusStore,
    connection_file: Option<&Path>,
) -> Value {
    let peer = blobs::Entorhinal::new(connection_file);
    dispatch(
        method,
        params,
        &peer,
        store,
        &picks::EntorhinalFleet(connection_file),
    )
    .await
}

#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
}

impl Refusal {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    fn entry(&self, package: &str) -> Value {
        // Entorhinal's check reply carries one reason string per refused
        // package (tests/fixtures/catalog-consumer-v1/check.json), with no
        // separate code field, so the code leads the reason.
        json!({"package": package, "reason": format!("{}: {}", self.code, self.detail)})
    }
}

#[derive(Deserialize)]
struct Package {
    name: String,
    kind: String,
    manifest_sha256: String,
    archive_sha256: String,
}

#[derive(Deserialize)]
struct Check {
    plan_id: String,
    packages: Vec<CheckPackage>,
}

#[derive(Deserialize)]
struct CheckPackage {
    #[serde(flatten)]
    pin: Package,
    #[serde(default)]
    version: Value,
    #[serde(default, deserialize_with = "decode_package_status")]
    status: PackageStatus,
}

#[derive(Default, PartialEq, Eq)]
enum PackageStatus {
    #[default]
    Added,
    Present,
    Invalid,
}

fn decode_package_status<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<PackageStatus, D::Error> {
    Ok(
        if Value::deserialize(deserializer)?.as_str() == Some("present") {
            PackageStatus::Present
        } else {
            PackageStatus::Invalid
        },
    )
}

impl CheckPackage {
    fn needs_review(&self, installed: &[Install]) -> Result<bool, Refusal> {
        let pin = &self.pin;
        refuse_local_scope(&pin.name)?;
        if pin.kind != "plugin" {
            return Ok(false);
        }
        if self.status == PackageStatus::Present {
            if installed.iter().any(|row| {
                row.package == pin.name
                    && row.manifest_sha256 == pin.manifest_sha256
                    && row.archive_sha256 == pin.archive_sha256
            }) {
                return Ok(false);
            }
            return Err(Refusal::new(
                "present_package_unknown",
                "no installed plugin matches the package name and both digests",
            ));
        }
        Ok(true)
    }
}

async fn dispatch(
    method: &str,
    params: &Value,
    peer: &impl blobs::CatalogPeer,
    store: &PlexusStore,
    fleet: &impl picks::Fleet,
) -> Value {
    if method == PREFETCH {
        return json!({"result": {"ready": true}});
    }
    let Ok(Check { plan_id, packages }) = serde_json::from_value(params.clone()) else {
        return tool_error("invalid_params", "expected plan_id and packages");
    };
    if packages.iter().any(|p| p.status == PackageStatus::Invalid) {
        return tool_error(
            "invalid_params",
            "package status must be \"present\" when provided",
        );
    }
    if plan_id.is_empty() {
        return tool_error("invalid_params", "plan_id must not be empty");
    }
    // Entorhinal has 20 seconds for the whole call; leave time for the response.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(19);
    let compact = params.get("review").and_then(Value::as_str) == Some("compact/v2");
    check_packages(&packages, deadline, peer, store, fleet, compact).await
}

fn finish_check<'a>(
    reply: Result<Value, Refusal>,
    packages: impl Iterator<Item = &'a CheckPackage>,
    compact: bool,
) -> Value {
    let names = packages
        .filter(|package| package.pin.kind == "plugin")
        .map(|package| package.pin.name.as_str())
        .collect::<Vec<_>>();
    let reply = reply.unwrap_or_else(|error| {
        let refusals = names
            .iter()
            .map(|name| error.entry(name))
            .collect::<Vec<_>>();
        json!({"result":{"ok":false,"refusals":refusals}})
    });
    if compact {
        review::enforce_size_limit(reply, &names)
    } else {
        reply
    }
}

struct InstalledPlugins {
    records: Vec<Install>,
    claims: claims::Claims,
}

async fn check_packages(
    packages: &[CheckPackage],
    deadline: tokio::time::Instant,
    peer: &impl blobs::CatalogPeer,
    store: &PlexusStore,
    fleet: &impl picks::Fleet,
    compact: bool,
) -> Value {
    let installed = blocking_section(|| {
        let records = store
            .catalog_plugin_installs()
            .map_err(claims::store_read_failure)?;
        let claims = claims::Claims::load(store, &records, |_| true)?;
        Ok(InstalledPlugins { records, claims })
    });
    let installed = match installed {
        Ok(installed) => installed,
        Err(error) => return finish_check(Err(error), packages.iter(), compact),
    };
    let entries = packages
        .iter()
        .filter_map(|package| match package.needs_review(&installed.records) {
            Ok(false) => None,
            Ok(true) => Some((package, None)),
            Err(error) => Some((package, Some(error))),
        })
        .collect::<Vec<_>>();
    let reply = review_packages(&entries, installed, deadline, peer, store, fleet, compact).await;
    finish_check(reply, entries.iter().map(|(package, _)| *package), compact)
}

async fn review_packages(
    entries: &[(&CheckPackage, Option<Refusal>)],
    InstalledPlugins {
        records: installed,
        mut claims,
    }: InstalledPlugins,
    deadline: tokio::time::Instant,
    peer: &impl blobs::CatalogPeer,
    store: &PlexusStore,
    fleet: &impl picks::Fleet,
    compact: bool,
) -> Result<Value, Refusal> {
    let mut sections = Vec::new();
    let mut needs = Vec::new();
    let mut refusals = Vec::new();
    let mut candidates = Vec::new();
    let mut facts = Vec::new();
    for (entry, refusal) in entries {
        let package = &entry.pin;
        let version = entry.version.as_str().unwrap_or_default();
        if let Some(refusal) = refusal {
            refusals.push(refusal.entry(&package.name));
            continue;
        }
        let result = if tokio::time::Instant::now() < deadline {
            tokio::time::timeout_at(
                deadline,
                review_package(
                    package,
                    peer,
                    |key| blocking_section(|| key_is_loaded(store, &package.name, key)),
                    None,
                ),
            )
            .await
            .ok()
        } else {
            None
        };
        match result.unwrap_or_else(|| {
            Err(Refusal::new(
                "catalog_check_timeout",
                "could not review package before the deadline",
            ))
        }) {
            Ok(Some(connector)) => {
                let manifest = &connector.manifest.manifest;
                if manifest.tools.is_none()
                    && manifest.resource_filters.write_enabling.is_empty()
                    && manifest
                        .actions_baseline
                        .iter()
                        .any(|action| action.risk != Risk::Read)
                {
                    // Already-approved plugin versions stay installable, but governance
                    // refuses their unscoped writes until a scoped version replaces them.
                    refusals.push(
                        Refusal::new(
                            "plugin_writes_unscoped",
                            "write actions require at least one resource_filters.write_enabling key",
                        )
                        .entry(&package.name),
                    );
                    continue;
                }
                if let Err(error) = claims.claim(
                    &package.name,
                    Some(&connector.capability.tag),
                    &connector.tool_names,
                ) {
                    refusals.push(error.entry(&package.name));
                    continue;
                }
                let need = review::sign_in_need(manifest, connector.key_provider.as_deref());
                if let Some(need) = need {
                    needs.push(need);
                }
                sections.push(connector.card.clone());
                let prior = installed.iter().find(|row| row.package == package.name);
                let prior_manifest = if compact {
                    cached_prior_manifest(store, prior)?
                } else {
                    None
                };
                if compact {
                    facts.push(review::fact(
                        package,
                        version,
                        &connector,
                        prior.zip(prior_manifest.as_deref()),
                    ));
                }
                if !prior.is_some_and(|row| row.manifest_sha256 == package.manifest_sha256) {
                    candidates.push((package, connector, prior));
                }
            }
            Ok(None) => {
                sections.push("Adds no service connection.".into());
                if compact {
                    let prior = installed.iter().find(|row| row.package == package.name);
                    let prior_manifest = cached_prior_manifest(store, prior)?;
                    facts.push(review::without_connector_fact(
                        package,
                        version,
                        prior.zip(prior_manifest.as_deref()),
                    ));
                }
            }
            Err(error) => refusals.push(error.entry(&package.name)),
        }
    }
    if refusals.is_empty() {
        let mut reply = json!({"result": {"ok": true, "card_section": sections.join("\n\n")}});
        if !needs.is_empty() {
            reply["result"]["needs"] = Value::Array(needs);
        }
        if let [(package, connector, prior)] = &candidates[..] {
            match tokio::time::timeout_at(
                deadline,
                picks::offer(package, connector, *prior, store, fleet),
            )
            .await
            .unwrap_or_else(|_| Err(picks::fleet_unavailable()))
            {
                Ok(Some((card_picks, digest))) => {
                    if compact {
                        let fact = facts
                            .iter_mut()
                            .find(|fact| fact["package"] == package.name)
                            .expect("every candidate has a compact review fact");
                        fact["choices"] = card_picks.clone();
                    }
                    reply["result"]["card_picks"] = card_picks;
                    reply["result"]["picks_digest"] = json!(digest);
                }
                Ok(None) => {}
                Err(error) => {
                    return Ok(
                        json!({"result":{"ok":false,"refusals":[error.entry(&package.name)]}}),
                    )
                }
            }
        }
        if compact {
            reply["result"]["facts"] = Value::Array(facts);
        }
        Ok(reply)
    } else {
        Ok(json!({"result": {"ok": false, "refusals": refusals}}))
    }
}

fn cached_prior_manifest(
    store: &PlexusStore,
    prior: Option<&Install>,
) -> Result<Option<std::sync::Arc<AppManifest>>, Refusal> {
    prior
        .map(|row| {
            blocking_section(|| store.cached_manifest(&row.key)).map_err(claims::store_read_failure)
        })
        .transpose()
}

fn key_is_loaded(store: &PlexusStore, package: &str, key: &str) -> Result<bool, Refusal> {
    store.catalog_plugin_key_taken(package, key).map_err(|_| {
        Refusal::new(
            "connector_catalog_unavailable",
            "could not read the loaded connector keys",
        )
    })
}

struct ReviewedConnector {
    manifest: IngestedManifest,
    key_provider: Option<String>,
    card: String,
    capability: PluginCapability,
    tool_names: BTreeSet<String>,
}

fn refuse_local_scope(package: &str) -> Result<(), Refusal> {
    if plexus_core::storage::catalog_plugins::is_local_plugin(package) {
        return Err(Refusal::new(
            "reserved_scope",
            "@local is reserved for servers added on this computer",
        ));
    }
    Ok(())
}

async fn review_package(
    package: &Package,
    peer: &impl blobs::CatalogPeer,
    key_is_taken: impl FnOnce(&str) -> Result<bool, Refusal> + Send,
    version: Option<&str>,
) -> Result<Option<ReviewedConnector>, Refusal> {
    refuse_local_scope(&package.name)?;
    let bytes = blobs::manifest(package, peer).await?;
    let manifest: Value = serde_json::from_slice(&bytes)
        .map_err(|error| Refusal::new("manifest_invalid", format!("ck.json: {error}")))?;
    if manifest["name"].as_str() != Some(&package.name)
        || manifest["kind"] != "plugin"
        || manifest["schema"] != "ck-package/v1"
        || version.is_some_and(|version| manifest["version"].as_str() != Some(version))
    {
        return Err(Refusal::new(
            "manifest_invalid",
            "ck.json is not the selected plugin manifest",
        ));
    }
    let Some(connector) = body::parse(&manifest)? else {
        return Ok(None);
    };
    if let Some(owner) =
        cortexkit_role_tool_provider::plugin_package_for_tag(connector.capability.tag)
    {
        refuse_local_scope(&owner)?;
    }
    let (manifest_bytes, guide_bytes) = blobs::connector_files(package, &connector, peer).await?;
    let guide = String::from_utf8(guide_bytes).map_err(|_| {
        Refusal::new(
            "manifest_invalid",
            "body.capability.guide: expected UTF-8 text",
        )
    })?;
    let ingested = review_connector(&package.name, &connector, &manifest_bytes, key_is_taken)?;
    // Review and activation share the card's sign-in and transport checks.
    let card = render_card(&ingested.manifest)?;
    let tool_names = claims::tool_names(&package.name, &ingested.manifest)?;
    Ok(Some(ReviewedConnector {
        manifest: ingested,
        key_provider: connector.key_provider.map(str::to_owned),
        card,
        capability: PluginCapability {
            tag: connector.capability.tag.into(),
            title: connector.capability.title.into(),
            summary: connector.capability.summary.into(),
            guide,
        },
        tool_names,
    }))
}

fn connector_key(name: &str) -> Option<String> {
    let (scope, name) = body::package_name_parts(name)?;
    let name = name
        .strip_prefix("plugin-")
        .filter(|name| !name.is_empty())?;
    Some(format!(
        "{}__{}",
        scope.replace('-', "_"),
        name.replace('-', "_")
    ))
}

fn review_connector(
    package_name: &str,
    connector: &body::Connector<'_>,
    bytes: &[u8],
    key_is_taken: impl FnOnce(&str) -> Result<bool, Refusal>,
) -> Result<IngestedManifest, Refusal> {
    let source = std::str::from_utf8(bytes)
        .map_err(|_| Refusal::new("connector_manifest_invalid", "manifest is not UTF-8"))?;
    let ingested = parse_catalog_manifest(source)
        .map_err(|error| Refusal::new("connector_manifest_invalid", error.to_string()))?;
    let manifest = &ingested.manifest;
    let expected_key = connector_key(package_name)
        .ok_or_else(|| Refusal::new("manifest_invalid", "name must be a canonical plugin name"))?;
    if key_is_taken(&manifest.key)? {
        return Err(Refusal::new(
            "connector_key_taken",
            format!("{} is already in use", manifest.key),
        ));
    }
    if manifest.key != expected_key {
        return Err(Refusal::new(
            "connector_key_mismatch",
            format!("expected {expected_key}"),
        ));
    }
    let profile = manifest
        .auth
        .oauth
        .as_ref()
        .map(|oauth| oauth.profile_id.as_str());
    if manifest.auth.mode != connector.auth || profile != connector.oauth_profile {
        return Err(Refusal::new(
            "connector_auth_mismatch",
            "package and connector sign-in differ",
        ));
    }
    if matches!(connector.actions, body::Actions::FromServer) != manifest.tools.is_some() {
        return Err(Refusal::new(
            "connector_tools_mismatch",
            "package and connector disagree on where tools are listed",
        ));
    }
    if let body::Actions::Listed { reads, writes } = connector.actions {
        let (actual_reads, actual_writes) = action_counts(manifest);
        if reads != actual_reads as u64 || writes != actual_writes as u64 {
            return Err(Refusal::new(
                "connector_action_counts_mismatch",
                format!("manifest declares {actual_reads} reads and {actual_writes} changes"),
            ));
        }
    }
    Ok(ingested)
}

fn action_counts(manifest: &AppManifest) -> (usize, usize) {
    let reads = manifest
        .actions_baseline
        .iter()
        .filter(|action| action.risk == Risk::Read)
        .count();
    (reads, manifest.actions_baseline.len() - reads)
}

fn render_card(manifest: &AppManifest) -> Result<String, Refusal> {
    let kind = match manifest.transport.kind {
        TransportKind::McpRemote => "mcp_remote",
        TransportKind::RestApi => "rest_api",
        _ => {
            return Err(Refusal::new(
                "connector_manifest_invalid",
                "plugin transport must be remote MCP or REST",
            ))
        }
    };
    let host = manifest.transport.fixed_host().ok_or_else(|| {
        Refusal::new(
            "connector_manifest_invalid",
            "plugin transport must name a fixed host",
        )
    })?;
    let auth = match manifest.auth.mode {
        AuthMode::Oauth => format!(
            "oauth ({})",
            card_label(
                &manifest
                    .auth
                    .oauth
                    .as_ref()
                    .expect("validated OAuth profile")
                    .profile_id
            )
        ),
        AuthMode::ApiKey => "api_key".into(),
        AuthMode::None => "none".into(),
        _ => unreachable!("plugin auth was checked against the manifest"),
    };
    let mut card = format!(
        "{}\nCalls: {kind} · {host}\nSign-in: {auth}\n",
        card_label(&manifest.name)
    );
    if manifest.tools.is_some() {
        card.push_str("Its tools are listed after you connect. Each one asks you first unless the service marks it read-only.");
        return Ok(card);
    }
    let (read_actions, change_actions): (Vec<_>, Vec<_>) = manifest
        .actions_baseline
        .iter()
        .partition(|action| action.risk == Risk::Read);
    for action in read_actions.into_iter().chain(change_actions) {
        let asks_first =
            action.risk != Risk::Read && manifest.defaults.ask_first_risk.contains(&action.risk);
        let suffix = if asks_first { "; asks first" } else { "" };
        writeln!(
            card,
            "- {} ({}{suffix})",
            card_label(&action.name),
            action.risk
        )
        .expect("write to String");
    }
    let (reads, writes) = action_counts(manifest);
    write!(card, "Reads {reads} · Changes {writes}").expect("write to String");
    Ok(card)
}

fn card_label(value: &str) -> String {
    // Keep signed names on one line so they cannot add card headings or actions.
    value
        .chars()
        .map(|c| match c {
            '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '�',
            c if c.is_control() => '�',
            c => c,
        })
        .collect()
}

#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(test)]
mod tests;
