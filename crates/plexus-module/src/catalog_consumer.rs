//! Review signed plugin packages and record offers for Entorhinal's install card.

pub(super) mod activation;
mod agent_plugin;
mod blobs;
mod body;
mod claims;
mod picks;
mod review;
pub(super) mod skills;
pub(super) mod uses;
#[cfg(test)]
pub(super) use picks::fleet_unavailable;
pub(super) use picks::{card_fleet_labels, picked_names, plugin_title, EntorhinalFleet, Fleet};

use crate::{
    app_causes::RefusalCause,
    replies::{blocking_section, send_tool_response, tool_error},
    ModuleError, ModuleState,
};
use cortexkit_causes::{Cause, Causes};
use plexus_core::card_words::{Phrase, Say, SignInHow};
use plexus_core::causes::{Thing, Why};
use plexus_core::manifest::{AppManifest, AuthMode, IngestedManifest, Risk};
use plexus_core::storage::catalog_plugins::{may_use_its_sign_in, Install, PluginCapability};
use plexus_core::PlexusStore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;
use subc_protocol::{ErrorBody, Frame, Principal};
use tokio::sync::mpsc;

pub(super) const CAPABILITY: &str = "ck-catalog-consumer-plugin/v1";
pub(super) const CHECK_REPLACES_CAPABILITY: &str = "ck-catalog-consumer-check-replaces/v1";
pub(super) const SERVICE: &str = "catalog-consumer";
pub(super) const CHECK: &str = "catalog_consumer.check";

#[cfg(test)]
pub(super) use tests::causes_samples;
pub(super) const PREFETCH: &str = "catalog_consumer.prefetch";

/// The refusal of another publisher's plugin that asks for a stored key, or for
/// a sign-in that isn't made for its own server address.
const SIGN_IN_PUBLISHER: &str = "plugin_sign_in_publisher";

/// Asking Approvals takes up to five seconds and reading the Fonsos three.
const TIME_FOR_GRANTS: Duration = Duration::from_secs(10);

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
            Some(method @ (CHECK | PREFETCH)) => run(method, &body["params"], state).await,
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

async fn run(method: &str, params: &Value, state: &ModuleState) -> Value {
    let connection_file = state.runtime.catalog_consumer_connection_file.as_deref();
    let peer = blobs::Entorhinal::new(connection_file);
    let fleet = picks::ModuleFleet(state);
    dispatch(method, params, &peer, state.store(), &fleet).await
}

#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
    cause: Option<Box<RefusalCause>>,
    upstream: Option<Causes>,
    store_cause: Option<Box<Cause>>,
}

impl Refusal {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            cause: None,
            upstream: None,
            store_cause: None,
        }
    }

    fn with_why(mut self, why: Why) -> Self {
        self.cause = Some(Box::new(RefusalCause::new(why)));
        self
    }

    fn with_upstream(mut self, error: &ErrorBody) -> Self {
        self.upstream = error.detail.as_ref().and_then(Causes::from_detail);
        self
    }

    fn upstream(&self) -> Option<(&Causes, &str)> {
        self.upstream.as_ref().map(|causes| (causes, "entorhinal"))
    }

    fn with_store(mut self, error: &cortexkit_store::StoreError) -> Self {
        self.store_cause = Some(Box::new(crate::app_causes::store_cause(
            error,
            crate::app_causes::StorePhase::Unproven,
        )));
        self
    }

    fn causes(&self, before_change: bool) -> Option<Causes> {
        let store = self.store_cause.as_deref().map(|cause| {
            let cause = cause.clone();
            Causes::from(if before_change {
                cause.with_started(cortexkit_causes::Started::NO)
            } else {
                cause
            })
        });
        self.cause
            .as_deref()
            .cloned()
            .and_then(|cause| {
                cause.not_started(before_change).causes(
                    store
                        .as_ref()
                        .map(|causes| (causes, "cortexkit-store"))
                        .or_else(|| self.upstream()),
                )
            })
            .or(store)
    }

    pub(crate) fn app_error(&self) -> ErrorBody {
        let body = ErrorBody::new(self.code, &self.detail);
        match self.causes(true) {
            Some(causes) => body.with_detail(causes.add_to_detail(None)),
            None => body,
        }
    }

    pub(crate) fn app_reply(&self) -> Value {
        let mut reply = tool_error(self.code, &self.detail);
        if let Some(causes) = self.causes(true) {
            reply["error"]["detail"] = causes.add_to_detail(None);
        }
        reply
    }

    fn entry(&self, package: &str, with_causes: bool) -> Value {
        // Entorhinal's check reply carries one reason string per refused
        // package (tests/fixtures/catalog-consumer-v1/check.json), with no
        // separate code field, so the code leads the reason.
        let entry =
            json!({"package": package, "reason": format!("{}: {}", self.code, self.detail)});
        if with_causes {
            if let Some(causes) = self.causes(false) {
                return causes.add_to_object(Some(entry));
            }
        }
        entry
    }
}

#[derive(Deserialize)]
struct Package {
    name: String,
    kind: String,
    #[serde(default)]
    version: Value,
    manifest_sha256: String,
    archive_sha256: String,
}

impl Package {
    fn from_install(install: &Install) -> Self {
        Self {
            name: install.package.clone(),
            kind: "plugin".into(),
            version: json!(install.version),
            manifest_sha256: install.manifest_sha256.clone(),
            archive_sha256: install.archive_sha256.clone(),
        }
    }

    fn version(&self) -> &str {
        self.version.as_str().unwrap_or_default()
    }

    fn matches_install(&self, install: &Install) -> bool {
        self.name == install.package
            && self.manifest_sha256 == install.manifest_sha256
            && self.archive_sha256 == install.archive_sha256
    }
}

#[derive(Deserialize)]
struct Check {
    plan_id: String,
    packages: Vec<CheckPackage>,
    #[serde(default, deserialize_with = "decode_accepts")]
    accepts: Accepts,
}

/// The optional reply features the checking build reads, from the request's
/// `accepts` list. Features this build does not know are ignored.
#[derive(Default, Clone, Copy)]
struct Accepts {
    /// The pick section may carry a plain-text `note` under its label.
    picks_note: bool,
    /// The pick section may name the options that start ticked.
    picks_preselected: bool,
    /// One pick section may ask about several packages and name them all.
    picks_packages: bool,
    /// A pick section may carry the permissions that its answer signs for
    /// several computers.
    picks_grant: bool,
    card_words: bool,
    refusals_causes: bool,
}

/// Which kind of check this is.
#[derive(Clone, Copy)]
struct CheckMode {
    compact: bool,
    accepts: Accepts,
    activating: bool,
}

/// Whether Entorhinal makes this check to activate a set on a computer, after
/// the approval. Only that check skips `module_off`. A check behind a card that
/// a Fonso proposed can look the same in everything else.
fn is_activation_check(params: &Value) -> bool {
    params.get("review").is_none()
        && params.get("agent_id").is_none()
        && params["skip_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|code| code == "module_off"))
}

/// How the pick sections of a reply say which packages they are about.
#[derive(Clone, Copy)]
enum SectionPackages {
    /// Not at all. The consent card's reader refuses members it doesn't know,
    /// and a check of one package needs no name.
    Unnamed,
    /// Each section names its one package.
    One,
    /// A section can also name several.
    Several,
}

fn decode_accepts<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Accepts, D::Error> {
    let features = Vec::<String>::deserialize(deserializer)?;
    let accepts = |name: &str| features.iter().any(|feature| feature == name);
    Ok(Accepts {
        picks_note: accepts("picks.note"),
        picks_preselected: accepts("picks.preselected"),
        picks_packages: accepts("picks.packages"),
        picks_grant: accepts("picks.grant"),
        card_words: accepts("card.words"),
        refusals_causes: accepts("refusals.causes"),
    })
}

#[derive(Deserialize)]
struct CheckPackage {
    #[serde(flatten)]
    pin: Package,
    #[serde(default, deserialize_with = "decode_package_status")]
    status: PackageStatus,
    #[serde(default, deserialize_with = "decode_replaces")]
    replaces: Option<Package>,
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

fn decode_replaces<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Package>, D::Error> {
    let pin = Package::deserialize(deserializer)?;
    if pin.version().is_empty()
        || !blobs::valid_digest(&pin.manifest_sha256)
        || !blobs::valid_digest(&pin.archive_sha256)
    {
        return Err(serde::de::Error::custom("invalid replaces package pin"));
    }
    Ok(Some(pin))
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
    let Ok(Check {
        plan_id,
        packages,
        accepts,
    }) = serde_json::from_value(params.clone())
    else {
        return tool_error("invalid_params", "expected plan_id and packages");
    };
    if packages.iter().any(|p| p.status == PackageStatus::Invalid) {
        return tool_error(
            "invalid_params",
            "package status must be \"present\" when provided",
        );
    }
    if packages.iter().any(|entry| {
        entry.replaces.as_ref().is_some_and(|pin| {
            entry.status != PackageStatus::Added
                || pin.name != entry.pin.name
                || pin.kind != entry.pin.kind
        })
    }) {
        return tool_error(
            "invalid_params",
            "replaces must pin the same package and kind on an added entry",
        );
    }
    if plan_id.is_empty() {
        return tool_error("invalid_params", "plan_id must not be empty");
    }
    // Entorhinal has 20 seconds for the whole call; leave time for the response.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(19);
    let compact = params.get("review").and_then(Value::as_str) == Some("compact/v2");
    // Only the compact review reads these pick section members; the consent
    // card refuses them whatever the request lists.
    let accepts = if compact {
        accepts
    } else {
        Accepts {
            refusals_causes: accepts.refusals_causes,
            card_words: accepts.card_words,
            ..Accepts::default()
        }
    };
    let mode = CheckMode {
        compact,
        accepts,
        activating: is_activation_check(params),
    };
    check_packages(&packages, deadline, peer, store, fleet, mode).await
}

fn finish_check<'a>(
    reply: Result<Value, Refusal>,
    packages: impl Iterator<Item = &'a CheckPackage>,
    mode: CheckMode,
) -> Value {
    let names = packages
        .filter(|package| package.pin.kind == "plugin")
        .map(|package| package.pin.name.as_str())
        .collect::<Vec<_>>();
    let reply = reply.unwrap_or_else(|error| {
        let refusals = names
            .iter()
            .map(|name| error.entry(name, mode.accepts.refusals_causes))
            .collect::<Vec<_>>();
        json!({"result":{"ok":false,"refusals":refusals}})
    });
    if mode.compact {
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
    mode: CheckMode,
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
        Err(error) => return finish_check(Err(error), packages.iter(), mode),
    };
    let reply = review_packages(packages, installed, deadline, peer, store, fleet, mode).await;
    finish_check(
        reply,
        packages
            .iter()
            .filter(|entry| entry.status == PackageStatus::Added),
        mode,
    )
}

async fn review_packages(
    entries: &[CheckPackage],
    InstalledPlugins {
        records: installed,
        mut claims,
    }: InstalledPlugins,
    deadline: tokio::time::Instant,
    peer: &impl blobs::CatalogPeer,
    store: &PlexusStore,
    fleet: &impl picks::Fleet,
    CheckMode {
        compact,
        accepts,
        activating,
    }: CheckMode,
) -> Result<Value, Refusal> {
    let mut sections = Vec::new();
    let mut needs = Vec::new();
    let mut refusals = Vec::new();
    let mut candidates = Vec::new();
    let mut facts = Vec::new();
    let with_causes = accepts.refusals_causes;
    for entry in entries {
        let package = &entry.pin;
        if let Err(refusal) = refuse_local_scope(&package.name) {
            refusals.push(refusal.entry(&package.name, with_causes));
            continue;
        }
        if package.kind != "plugin" {
            continue;
        }
        let install = installed.iter().find(|row| row.package == package.name);
        // Entorhinal checks a new install generation with every package in it as a
        // plain entry, so an unchanged installed plugin arrives without `present`.
        let unchanged = entry.replaces.is_none()
            && install.is_some_and(|row| {
                package.matches_install(row) && package.version() == row.version
            });
        if entry.status == PackageStatus::Present {
            if let Err(refusal) = check_present(package, install, deadline, peer).await {
                refusals.push(refusal.entry(&package.name, with_causes));
            }
            continue;
        }
        let prior = match review_replaced(entry, install, deadline, peer).await {
            Ok(prior) => prior,
            Err(error) => {
                refusals.push(error.entry(&package.name, with_causes));
                continue;
            }
        };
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
        let reviewed = match result.unwrap_or_else(|| Err(check_timeout())) {
            Ok(reviewed) => reviewed,
            // The exact installed pin was reviewed when it was installed. A package
            // published in a format this build no longer reads stays usable, and is
            // left out of the review instead of refusing every other package. So does a
            // plugin of another publisher from before its kind of sign-in was refused:
            // it stays installed and never gets one.
            Err(error)
                if unchanged && matches!(error.code, "manifest_invalid" | SIGN_IN_PUBLISHER) =>
            {
                // Entorhinal requires a card line for every plain entry it sends,
                // even in a generation check that shows no card.
                let title = install
                    .and_then(|row| blocking_section(|| store.cached_manifest(&row.key)).ok())
                    .map(|manifest| manifest.name.clone())
                    .unwrap_or_else(|| package.name.clone());
                sections.push(Say::list(
                    "lines",
                    [Phrase::AlreadyInstalled { plugin: title }.into()],
                ));
                continue;
            }
            Err(error) => {
                refusals.push(error.entry(&package.name, with_causes));
                continue;
            }
        };
        let ReviewedPackage {
            connector,
            script_warning,
        } = reviewed;
        let mut section = if let Some(connector) = &connector {
            let manifest = &connector.manifest.manifest;
            if let Err(error) = claims.claim(
                &package.name,
                &manifest.name,
                Some(&connector.capability.tag),
                &connector.tool_names,
            ) {
                refusals.push(error.entry(&package.name, with_causes));
                continue;
            }
            let need = review::sign_in_need(manifest, connector.key_provider.as_deref());
            if let Some(need) = need {
                needs.push(need);
            }
            connector.card.clone()
        } else {
            vec![Phrase::NoServiceConnection.into()]
        };
        if let Some(warning) = &script_warning {
            section.push(warning.clone());
        }
        sections.push(Say::list("lines", section));
        if compact {
            let prior = if let Some(install) = install {
                Some(review::Prior::Installed(
                    install,
                    blocking_section(|| store.cached_manifest(&install.key))
                        .map_err(claims::store_read_failure)?,
                ))
            } else {
                prior
            };
            facts.push(review::fact(
                package,
                connector.as_ref(),
                prior.as_ref(),
                script_warning
                    .as_ref()
                    .map(|warning| warning.english.as_str()),
            ));
        }
        if let Some(connector) = connector
            .filter(|_| !install.is_some_and(|row| row.manifest_sha256 == package.manifest_sha256))
        {
            candidates.push((package, connector, install));
        }
    }
    // Entorhinal refuses a compact review of several packages when a section
    // doesn't name its own. Packages sent as `present` don't count.
    let checked = entries
        .iter()
        .filter(|entry| entry.status != PackageStatus::Present)
        .count();
    let section_packages = match (compact && checked > 1, accepts.picks_packages) {
        (false, _) => SectionPackages::Unnamed,
        (true, false) => SectionPackages::One,
        (true, true) => SectionPackages::Several,
    };
    if refusals.is_empty() {
        let card = Say::list("paragraphs", sections);
        let mut pick_words = Some(Vec::new());
        let mut reply = json!({"result": {"ok": true, "card_section": card.english}});
        if !needs.is_empty() {
            reply["result"]["needs"] = Value::Array(needs);
        }
        if !candidates.is_empty() {
            // Without the time to ask Approvals, the answer counts here only. An
            // installation never fails for it.
            let place = (accepts.picks_grant
                && tokio::time::Instant::now() + TIME_FOR_GRANTS < deadline)
                .then(|| fleet.place_for_records())
                .flatten();
            match tokio::time::timeout_at(
                deadline,
                picks::offer(&candidates, section_packages, store, fleet, accepts, place),
            )
            .await
            .unwrap_or_else(|_| Err(picks::fleet_unavailable()))
            {
                Ok(Some(offer)) => {
                    reply["result"]["card_picks"] = offer.card_picks;
                    reply["result"]["picks_digest"] = json!(offer.digest);
                    pick_words = offer.words;
                }
                Ok(None) => {}
                // The card was approved already and nobody reads these picks,
                // but too many of them would stop the activation. An approved
                // card can grow past the limit: another computer has other
                // holders and so more questions, or a Fonso was hired since.
                Err(error) if activating && error.code == picks::TOO_MANY_OPTIONS => {}
                Err(error) => {
                    // The question is about the card as a whole, so every plugin
                    // on it is refused for the same reason.
                    let refusals: Vec<_> = candidates
                        .iter()
                        .map(|(package, _, _)| error.entry(&package.name, with_causes))
                        .collect();
                    return Ok(json!({"result":{"ok":false,"refusals":refusals}}));
                }
            }
        }
        if compact {
            reply["result"]["facts"] = Value::Array(facts);
        }
        if let (true, Some(card_words), Some(pick_words)) =
            (accepts.card_words, card.words, pick_words)
        {
            let result = &mut reply["result"];
            result["card_section_words"] = json!(card_words);
            if let Some(sections) = result
                .get_mut("card_picks")
                .and_then(|picks| picks["sections"].as_array_mut())
            {
                for (section, label) in sections.iter_mut().zip(pick_words) {
                    section["words"] = json!({"label": label});
                }
            }
            review::drop_oversized_words(&mut reply);
        }
        Ok(reply)
    } else {
        Ok(json!({"result": {"ok": false, "refusals": refusals}}))
    }
}

fn check_timeout() -> Refusal {
    Refusal::new(
        "catalog_check_timeout",
        "could not review package before the deadline",
    )
    .with_why(Why::PluginReviewSlow)
}

async fn check_present(
    package: &Package,
    install: Option<&Install>,
    deadline: tokio::time::Instant,
    peer: &impl blobs::CatalogPeer,
) -> Result<(), Refusal> {
    // An exact installed pin is already reviewed. Keep it usable as a dependency
    // without re-reading its files or retaining a reader for old package formats.
    if install.is_some_and(|row| package.matches_install(row) && package.version() == row.version) {
        return Ok(());
    }
    if install.is_none() {
        let version = package.version();
        let reviewed = tokio::time::timeout_at(
            deadline,
            review_package(
                package,
                peer,
                |_| Ok(false),
                (!version.is_empty()).then_some(version),
            ),
        )
        .await
        .map_err(|_| check_timeout())??;
        if reviewed.connector.is_none() {
            return Ok(());
        }
    }
    Err(Refusal::new(
        "present_package_unknown",
        "no installed plugin matches the package name, version and both digests",
    )
    .with_why(Why::ChangedMeanwhile))
}

async fn review_replaced<'a>(
    entry: &'a CheckPackage,
    install: Option<&Install>,
    deadline: tokio::time::Instant,
    peer: &impl blobs::CatalogPeer,
) -> Result<Option<review::Prior<'a>>, Refusal> {
    let Some(replaces) = entry.replaces.as_ref() else {
        return Ok(None);
    };
    if let Some(install) = install {
        // Never attribute the active connector's access to a different version.
        if !replaces.matches_install(install) || replaces.version() != install.version {
            return Err(Refusal::new(
                "replaces_mismatch",
                "the installed plugin does not match replaces by version and both digests",
            )
            .with_why(Why::ChangedMeanwhile));
        }
        return Ok(None);
    }

    let reviewed = tokio::time::timeout_at(deadline, async {
        let bytes = blobs::archived_manifest(replaces, peer).await?;
        review_package_bytes(
            replaces,
            peer,
            |_| Ok(false),
            Some(replaces.version()),
            &bytes,
        )
        .await
    })
    .await
    .unwrap_or_else(|_| Err(check_timeout()))
    .map_err(|error| Refusal {
        code: "replaced_package_unavailable",
        detail: format!(
            "could not review the replaced package ({}: {})",
            error.code, error.detail
        ),
        ..error
    })?;
    Ok(Some(review::Prior::Replaced(
        replaces,
        reviewed.connector.map(Box::new),
    )))
}

fn key_is_loaded(store: &PlexusStore, package: &str, key: &str) -> Result<bool, Refusal> {
    let owner = store
        .catalog_plugin_key_owner(package, key)
        .map_err(|error| {
            Refusal::new(
                "connector_catalog_unavailable",
                "could not read the loaded connector keys",
            )
            .with_store(&error)
        })?;
    match owner {
        None => Ok(false),
        Some(other) => Err(key_conflict(key, other)),
    }
}

fn key_conflict(key: &str, other: Option<Thing>) -> Refusal {
    Refusal::new("connector_key_taken", format!("{key} is already in use")).with_why(
        Why::PluginConflicts {
            name: Some(key.into()),
            other,
        },
    )
}

struct ReviewedPackage {
    connector: Option<ReviewedConnector>,
    script_warning: Option<Say>,
}

struct ReviewedConnector {
    manifest: IngestedManifest,
    key_provider: Option<String>,
    scopes: BTreeSet<String>,
    card: Vec<Say>,
    capability: PluginCapability,
    tool_names: BTreeSet<String>,
}

fn refuse_local_scope(package: &str) -> Result<(), Refusal> {
    if plexus_core::storage::catalog_plugins::is_local_plugin(package) {
        return Err(Refusal::new(
            "reserved_scope",
            "@local is reserved for servers added on this computer",
        )
        .with_why(Why::PluginInvalid));
    }
    Ok(())
}

async fn review_package(
    package: &Package,
    peer: &impl blobs::CatalogPeer,
    key_is_taken: impl FnOnce(&str) -> Result<bool, Refusal> + Send,
    version: Option<&str>,
) -> Result<ReviewedPackage, Refusal> {
    refuse_local_scope(&package.name)?;
    let bytes = blobs::manifest(package, peer).await?;
    let reviewed = review_package_bytes(package, peer, key_is_taken, version, &bytes).await?;
    if let Some(connector) = &reviewed.connector {
        refuse_borrowed_sign_in(&package.name, &connector.manifest.manifest)?;
    }
    Ok(reviewed)
}

/// Another publisher's package can name any provider beside its own server
/// address, and the stored key or sign-in would be sent there.
fn refuse_borrowed_sign_in(package: &str, manifest: &AppManifest) -> Result<(), Refusal> {
    if may_use_its_sign_in(package, manifest) {
        return Ok(());
    }
    Err(Refusal::new(
        SIGN_IN_PUBLISHER,
        "For now, only plugins from CortexKit can use this kind of sign-in.",
    )
    .with_why(Why::SignInOnlyCortexkit))
}

fn parse_plugin_manifest(
    bytes: &[u8],
    package: &Package,
    version: Option<&str>,
) -> Result<Value, Refusal> {
    let manifest = agent_plugin::document(bytes, "ck.json")?;
    if manifest["name"].as_str() != Some(&package.name)
        || manifest["kind"] != "plugin"
        || manifest["schema"] != "ck-package/v1"
        || version.is_some_and(|version| manifest["version"].as_str() != Some(version))
    {
        return Err(Refusal::new(
            "manifest_invalid",
            "ck.json is not the selected plugin manifest",
        )
        .with_why(Why::PluginInvalid));
    }
    Ok(manifest)
}

async fn review_package_bytes(
    package: &Package,
    peer: &impl blobs::CatalogPeer,
    key_is_taken: impl FnOnce(&str) -> Result<bool, Refusal> + Send,
    version: Option<&str>,
    bytes: &[u8],
) -> Result<ReviewedPackage, Refusal> {
    let manifest = parse_plugin_manifest(bytes, package, version)?;
    if !blobs::valid_digest(&package.archive_sha256) {
        return Err(Refusal::new(
            "manifest_invalid",
            "archive_sha256: expected a lowercase SHA-256 digest",
        ));
    }
    let body::Plugin {
        slug,
        manifest: plugin,
        server,
    } = body::parse(&manifest)?;
    let metadata = agent_plugin::document(
        &read_plugin_document(package, &plugin, peer).await?,
        plugin.path,
    )?;
    agent_plugin::check_manifest(&metadata, slug, &manifest)?;
    let script_warning = review::script_warning(&manifest);
    let Some((mcp, capability)) = server else {
        return Ok(ReviewedPackage {
            connector: None,
            script_warning,
        });
    };
    let mcp = agent_plugin::document(&read_plugin_document(package, &mcp, peer).await?, mcp.path)?;
    let key = connector_key(&package.name)
        .ok_or_else(|| body::invalid("name", "expected a canonical plugin name"))?;
    let agent_plugin::BuiltConnector {
        manifest,
        key_provider,
        scopes,
        oauth_profile,
    } = agent_plugin::Server::parse(&mcp)?.build(&key, &capability)?;
    if key_is_taken(&key)? {
        return Err(key_conflict(&key, None));
    }
    let guide = blobs::read_member(package, &capability.guide, body::GUIDE_LIMIT, peer).await?;
    let guide = String::from_utf8(guide)
        .map_err(|_| body::invalid("body.capability.guide", "expected UTF-8 text"))?;
    let mut card = render_card(&package.name, &manifest.manifest)?;
    review::append_card_scopes(&mut card, oauth_profile, &scopes);
    Ok(ReviewedPackage {
        connector: Some(ReviewedConnector {
            manifest,
            key_provider: key_provider.map(str::to_owned),
            scopes,
            card,
            capability: PluginCapability {
                tag: capability.tag.into(),
                title: capability.title.into(),
                summary: capability.summary.into(),
                guide,
            },
            // Tool names are assigned by discovery, not reserved by policy overrides.
            tool_names: BTreeSet::new(),
        }),
        script_warning,
    })
}

async fn read_plugin_document(
    package: &Package,
    file: &body::File<'_>,
    peer: &impl blobs::CatalogPeer,
) -> Result<Vec<u8>, Refusal> {
    if file.bytes > agent_plugin::DOCUMENT_LIMIT {
        return Err(body::invalid(file.path, "exceeds 64 KiB"));
    }
    blobs::read_member(package, file, agent_plugin::DOCUMENT_LIMIT, peer).await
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

fn action_counts(manifest: &AppManifest) -> (usize, usize) {
    let reads = manifest
        .actions_baseline
        .iter()
        .filter(|action| action.risk == Risk::Read)
        .count();
    (reads, manifest.actions_baseline.len() - reads)
}

fn render_card(package: &str, manifest: &AppManifest) -> Result<Vec<Say>, Refusal> {
    let host = manifest.transport.fixed_host().ok_or_else(|| {
        Refusal::new(
            "connector_manifest_invalid",
            "plugin transport must name a fixed host",
        )
        .with_why(Why::PluginInvalid)
    })?;
    let (how, profile) = match manifest.auth.mode {
        AuthMode::Oauth => (
            SignInHow::Oauth,
            Some(card_label(
                &manifest
                    .auth
                    .oauth
                    .as_ref()
                    .expect("validated OAuth profile")
                    .profile_id,
            )),
        ),
        AuthMode::ApiKey => (SignInHow::ApiKey, None),
        AuthMode::None => (SignInHow::None, None),
        _ => unreachable!("plugin auth was checked against the manifest"),
    };
    let mut card = vec![
        Say::as_written(card_label(&manifest.name)),
        Phrase::CallsService { host }.into(),
        Phrase::SignInWith { how, profile }.into(),
    ];
    review::append_server_tools_card(&mut card, package, manifest);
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
pub(crate) mod tests;
