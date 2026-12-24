use super::{blobs::CatalogPeer, Accepts, Package, Refusal, ReviewedConnector, SectionPackages};
use crate::blocking_section;
use futures_util::{stream::FuturesUnordered, StreamExt};
use plexus_core::jcs::{canonicalize, sha256_hex};
use plexus_core::storage::catalog_plugins::{
    preserves_plugin_authority, Install, InstallPicks, PluginPickOffer, PluginPickSection,
    FIRST_PICK_SECTION,
};
use plexus_core::{now_ms, PlexusStore, SubcPrefrontalRoutePeer};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::time::Duration;
use subc_protocol::BindIdentity;

const FLEET_IDENTITY: &str = "agent.fleet_identity";
pub(super) const CARD_STATUS: &str = "catalog.card_status";
pub(super) const TOO_MANY_OPTIONS: &str = "card_picks_too_many_options";
/// Entorhinal's limits for one consumer's part of a card. The options are
/// counted over all sections together, the bytes over all of `card_picks`.
const MAX_CARD_OPTIONS: usize = 500;
const MAX_CARD_BYTES: usize = 256 * 1024;
const MAX_CARD_SECTIONS: usize = 16;
const MAX_CARD_LABEL_BYTES: usize = 200;
/// How many plugins a question names before it only counts the others.
const MAX_NAMED_PLUGINS: usize = 3;

pub(crate) trait Fleet: Sync {
    fn identity(&self) -> impl Future<Output = Result<Value, Refusal>> + Send;

    fn display_name(&self, agent_id: &str) -> impl Future<Output = Result<String, Refusal>> + Send {
        async move {
            let FleetIdentity { agents } = decode_fleet(self.identity().await?)?;
            agents
                .into_iter()
                .find(|agent| agent.id == agent_id)
                .map(|agent| agent.label)
                .ok_or_else(|| Refusal::new("unknown_agent", "the Fonso is not in the fleet"))
        }
    }
}

pub(crate) struct EntorhinalFleet<'a>(pub(crate) Option<&'a Path>);

impl Fleet for EntorhinalFleet<'_> {
    async fn identity(&self) -> Result<Value, Refusal> {
        // Use Plexus's existing management route and identity for Entorhinal agent reads.
        let path = self.0.ok_or_else(fleet_unavailable)?.to_owned();
        tokio::task::spawn_blocking(move || {
            let peer = SubcPrefrontalRoutePeer::connect(
                &path,
                "entorhinal",
                BindIdentity::new("plexus", "module"),
            )
            .map_err(|_| fleet_unavailable())?
            .with_call_timeout(Duration::from_secs(3));
            let reply = peer
                .call_service(FLEET_IDENTITY, json!({}))
                .map_err(|_| fleet_unavailable())?;
            crate::role_lease::role_reply(reply).map_err(|_| fleet_unavailable())
        })
        .await
        .map_err(|_| fleet_unavailable())?
    }
}

/// A slow lookup must not delay the other names or extend a card's budget.
/// Missing names are left absent for Plexus core to render consistently.
pub(crate) async fn card_fleet_labels(
    fleet: &impl Fleet,
    agents: &[&str],
) -> BTreeMap<String, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut pending = agents
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|agent| async move { (agent, fleet.display_name(agent).await) })
        .collect::<FuturesUnordered<_>>();
    let mut labels = BTreeMap::new();
    while let Ok(Some((agent, result))) = tokio::time::timeout_at(deadline, pending.next()).await {
        if let Ok(label) = result {
            labels.insert(agent.to_owned(), label);
        }
    }
    labels
}

#[cfg(test)]
mod card_fleet_tests {
    use super::*;

    #[derive(Default)]
    struct Stub(std::sync::Mutex<Vec<String>>);

    impl Fleet for Stub {
        async fn identity(&self) -> Result<Value, Refusal> {
            unreachable!()
        }

        async fn display_name(&self, agent: &str) -> Result<String, Refusal> {
            self.0.lock().unwrap().push(agent.into());
            match agent {
                "ALF" => Ok("Alf the writer".into()),
                "gone" => Err(fleet_unavailable()),
                _ => std::future::pending().await,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deduplicates_lookups_and_keeps_only_names_returned_within_one_budget() {
        let stub = Stub::default();
        let start = tokio::time::Instant::now();
        let names =
            card_fleet_labels(&stub, &["hang", "ALF", "ALF", "hang", "gone", "stuck"]).await;
        assert_eq!(names, [("ALF".into(), "Alf the writer".into())].into());
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        let mut looked_up = stub.0.into_inner().unwrap();
        looked_up.sort();
        assert_eq!(looked_up, ["ALF", "gone", "hang", "stuck"]);
    }
}

pub(super) fn fleet_unavailable() -> Refusal {
    Refusal::new("fleet_unavailable", "could not read the Fonso fleet")
}

#[derive(Deserialize)]
struct FleetIdentity {
    agents: Vec<OptionLabel>,
}

#[derive(Deserialize)]
struct OptionLabel {
    #[serde(rename(deserialize = "agentId"))]
    id: String,
    #[serde(rename(deserialize = "displayName"))]
    label: String,
    workspace: Option<FleetPlacement>,
    project: Option<FleetPlacement>,
}

#[derive(Deserialize)]
struct FleetPlacement {
    name: String,
}

fn decode_fleet(value: Value) -> Result<FleetIdentity, Refusal> {
    serde_json::from_value(value).map_err(|_| fleet_unavailable())
}

pub(crate) async fn picked_names(
    fleet: &impl Fleet,
    picks: &BTreeSet<String>,
) -> Result<Vec<String>, Refusal> {
    if picks.is_empty() {
        return Ok(Vec::new());
    }
    let agents: BTreeMap<_, _> = decode_fleet(fleet.identity().await?)?
        .agents
        .into_iter()
        .map(|agent| (agent.id, agent.label))
        .collect();
    picks
        .iter()
        .map(|id| {
            agents.get(id).cloned().ok_or_else(|| {
                Refusal::new("unknown_agent", "a Fonso in picks is not in the fleet")
            })
        })
        .collect()
}

pub(super) struct Offer {
    pub card_picks: Value,
    pub digest: String,
}

fn pick_label(label: &str) -> String {
    bounded_label(&super::card_label(label.trim()), MAX_CARD_LABEL_BYTES).to_owned()
}

fn bounded_label(label: &str, max_bytes: usize) -> &str {
    let mut end = label.len().min(max_bytes);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    label[..end].trim_end()
}

fn qualify_label(label: &str, suffix: &str) -> String {
    let suffix = super::card_label(suffix.trim());
    let budget = MAX_CARD_LABEL_BYTES - " ()".len();
    let first_char_bytes = label.chars().next().map_or(0, char::len_utf8);
    let suffix = bounded_label(&suffix, budget - first_char_bytes);
    let label = bounded_label(label, budget - suffix.len());
    format!("{label} ({suffix})")
}

fn duplicate_labels<'a>(labels: impl Iterator<Item = &'a str>) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::new();
    labels.filter(|label| !seen.insert(*label)).collect()
}

fn pick_options(agents: &[OptionLabel]) -> Vec<Value> {
    let labels: Vec<_> = agents
        .iter()
        .map(|agent| {
            let label = pick_label(&agent.label);
            if label.is_empty() {
                agent.id.clone()
            } else {
                label
            }
        })
        .collect();
    let duplicates = duplicate_labels(labels.iter().map(String::as_str));
    let mut options: Vec<_> = agents
        .iter()
        .zip(&labels)
        .map(|(agent, label)| {
            let label = if duplicates.contains(label.as_str()) {
                let suffix = agent
                    .workspace
                    .as_ref()
                    .or(agent.project.as_ref())
                    .map(|placement| placement.name.as_str())
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or(&agent.id);
                qualify_label(label, suffix)
            } else {
                label.clone()
            };
            (label, agent.id.as_str())
        })
        .collect();

    // A literal name can match a qualified label. Keep checking until the
    // remaining labels are distinct; labels ending in their agent IDs are unique.
    loop {
        let duplicates = duplicate_labels(options.iter().map(|(label, _)| label.as_str()));
        if duplicates.is_empty() {
            break;
        }
        let collisions: Vec<_> = options
            .iter()
            .enumerate()
            .filter_map(|(i, (label, _))| duplicates.contains(label.as_str()).then_some(i))
            .collect();
        for i in collisions {
            options[i].0 = qualify_label(&labels[i], options[i].1);
        }
    }
    options.sort_unstable();
    options
        .into_iter()
        .map(|(label, id)| json!({"id":id,"label":label}))
        .collect()
}

fn pick_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

/// A new or changed plugin on the card, with its present install.
pub(super) type Candidate<'a> = (&'a Package, ReviewedConnector, Option<&'a Install>);

/// The plugins that one question asks about, by title.
type Asked<'a> = Vec<(String, &'a Package)>;

/// The question with as many names as fit the label, so that a long list is
/// never cut in the middle of the sentence.
fn question_label(titles: &[&str], question: impl Fn(&str) -> String) -> String {
    (1..=titles.len().min(MAX_NAMED_PLUGINS))
        .rev()
        .map(|named| question(&names(titles, named)))
        .find(|label| super::card_label(label).len() <= MAX_CARD_LABEL_BYTES)
        .unwrap_or_else(|| question(&names(titles, 1)))
}

fn names(titles: &[&str], named: usize) -> String {
    let mut parts: Vec<_> = titles[..named]
        .iter()
        .map(|title| (*title).to_owned())
        .collect();
    if titles.len() > named {
        parts.push(format!("{} more", titles.len() - named));
    }
    let last = parts.pop().unwrap_or_default();
    if parts.is_empty() {
        last
    } else {
        format!("{} and {last}", parts.join(", "))
    }
}

/// The title that a question names. Familiar display names from two publishers
/// must not look like the same plugin.
fn title(package: &Package, connector: &ReviewedConnector) -> String {
    let title = &connector.capability.title;
    match super::body::package_name_parts(&package.name) {
        Some((scope, _)) if scope != "cortexkit" => format!("{title} (@{scope})"),
        _ => title.clone(),
    }
}

/// One question of the card, before its options are drawn.
struct Question<'a> {
    label: String,
    note: Option<&'static str>,
    ticked: BTreeSet<String>,
    packages: Vec<&'a Package>,
}

impl<'a> Question<'a> {
    fn new(
        asked: &[(String, &'a Package)],
        ticked: BTreeSet<String>,
        label: impl Fn(&str) -> String,
    ) -> Self {
        let titles: Vec<_> = asked.iter().map(|(title, _)| title.as_str()).collect();
        Self {
            label: question_label(&titles, label),
            note: None,
            ticked,
            packages: asked.iter().map(|(_, package)| *package).collect(),
        }
    }

    fn section(
        self,
        key: String,
        options: &[Value],
        name_packages: bool,
    ) -> (Value, PluginPickSection) {
        let option_ids = options
            .iter()
            .filter_map(|option| option["id"].as_str().map(str::to_owned))
            .collect();
        let mut section = json!({
            "key":key,"kind":"alfonso","label":pick_label(&self.label),
            "min":0,"max":options.len(),"options":options,
        });
        if let Some(note) = self.note {
            // The note is held to the label's text rules and length cap.
            section["note"] = json!(pick_label(note));
        }
        // In the order of the options, and only Fonsos that can still be picked.
        let preselected: Vec<_> = options
            .iter()
            .map(|option| &option["id"])
            .filter(|id| id.as_str().is_some_and(|id| self.ticked.contains(id)))
            .collect();
        if !preselected.is_empty() {
            section["preselected"] = json!(preselected);
        }
        if name_packages {
            if let [package] = self.packages[..] {
                section["package"] = json!(package.name);
                section["version"] = json!(package.version());
            } else {
                section["packages"] = self
                    .packages
                    .iter()
                    .map(|package| json!({"package":package.name,"version":package.version()}))
                    .collect();
            }
        }
        let stored = PluginPickSection {
            key,
            option_ids,
            packages: self
                .packages
                .into_iter()
                .map(|package| (package.name.clone(), package.manifest_sha256.clone()))
                .collect(),
        };
        (section, stored)
    }
}

/// The digest that Entorhinal computes for these sections and returns with the
/// answer. It leaves out the members that only say which packages a section is
/// about, so any other digest would never match an approval.
fn picks_digest(sections: &[Value]) -> Result<String, Refusal> {
    let mut sections = sections.to_vec();
    for section in sections.iter_mut().filter_map(Value::as_object_mut) {
        for member in ["package", "version", "packages"] {
            section.remove(member);
        }
    }
    canonicalize(&json!({"sections":sections}))
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|_| fleet_unavailable())
}

fn section_key(index: usize) -> String {
    if index == 0 {
        FIRST_PICK_SECTION.to_owned()
    } else {
        format!("{FIRST_PICK_SECTION}-{}", index + 1)
    }
}

/// Which Fonsos may use the plugins on the card: one question for all new
/// plugins together, then one for the updates that end access, for each set of
/// present holders. An update that keeps access asks only when it is alone,
/// because nobody loses anything without that answer.
///
/// Where each section has to name exactly one package, every plugin gets a
/// question of its own instead.
pub(super) async fn offer(
    candidates: &[Candidate<'_>],
    section_packages: SectionPackages,
    store: &PlexusStore,
    fleet: &impl Fleet,
    accepts: Accepts,
) -> Result<Option<Offer>, Refusal> {
    let mut candidates: Vec<_> = candidates.iter().collect();
    // Two sections can look the same when two plugins have the same title. A
    // fixed order keeps the same plugins under the same keys, so that an older
    // answer can't give one plugin the Fonsos of the other.
    candidates.sort_by(|(a, ..), (b, ..)| a.name.cmp(&b.name));
    let mut new = Asked::new();
    let mut ending = Vec::new();
    let mut keeping = None;
    // The pairs the store reports as granted and compares before and after
    // the update.
    let granted = if candidates.iter().any(|(_, _, prior)| prior.is_some()) {
        blocking_section(|| store.granted_catalog_plugin_pairs())
            .map_err(super::claims::store_read_failure)?
    } else {
        BTreeSet::new()
    };
    for &(package, connector, prior) in &candidates {
        let title = title(package, connector);
        let Some(prior) = prior else {
            new.push((title, *package));
            continue;
        };
        let old = blocking_section(|| store.cached_manifest(&prior.key))
            .map_err(super::claims::store_read_failure)?;
        let holders: BTreeSet<String> = granted
            .iter()
            .filter(|(package, _)| *package == prior.package)
            .map(|(_, agent)| agent.clone())
            .collect();
        if !preserves_plugin_authority(
            &old,
            &connector.manifest.manifest,
            prior.key_provider.as_deref(),
            connector.key_provider.as_deref(),
            &prior.scopes,
            &connector.scopes,
        ) {
            ending.push((title, *package, holders));
        } else if candidates.len() == 1 {
            keeping = Some((title, *package, holders));
        }
    }
    if new.is_empty() && ending.is_empty() && keeping.is_none() {
        return Ok(None);
    }

    let FleetIdentity { mut agents } = decode_fleet(fleet.identity().await?)?;
    if agents.is_empty() {
        return Ok(None);
    }
    if agents.len() > MAX_CARD_OPTIONS {
        return Err(Refusal::new(
            TOO_MANY_OPTIONS,
            "the Fonso fleet exceeds the 500-option limit for an install card",
        ));
    }
    let fleet_ids: BTreeSet<_> = agents.iter().map(|agent| agent.id.clone()).collect();
    if fleet_ids.len() != agents.len() || !fleet_ids.iter().all(|id| pick_id(id)) {
        return Err(fleet_unavailable());
    }

    let mut questions = Vec::new();
    // Without the shared form, each plugin is a group of its own.
    let shared = !matches!(section_packages, SectionPackages::One);
    let together = if shared { new.len().max(1) } else { 1 };
    questions.extend(new.chunks(together).map(|asked| {
        Question::new(asked, BTreeSet::new(), |names| {
            format!("Which Fonsos may use {names}?")
        })
    }));
    // Compare the holders that the card can show: a removed Fonso that still
    // has a grant must not split one question into two that look the same.
    let mut by_holders = Vec::<(BTreeSet<String>, Asked)>::new();
    for (title, package, holders) in ending {
        let holders = &holders & &fleet_ids;
        match by_holders
            .iter_mut()
            .find(|(same, _)| shared && *same == holders)
        {
            Some((_, asked)) => asked.push((title, package)),
            None => by_holders.push((holders, vec![(title, package)])),
        }
    }
    questions.extend(by_holders.into_iter().map(|(holders, asked)| {
        // The person picks again, starting from the Fonsos that have access.
        let ticked = if accepts.picks_preselected {
            holders
        } else {
            BTreeSet::new()
        };
        Question::new(&asked, ticked, |names| {
            format!("Which Fonsos may use {names} after this update? Access ends for anyone not picked.")
        })
    }));
    if let Some((title, package, holders)) = keeping {
        // This update keeps every current grant, so offer only the Fonsos
        // without access.
        agents.retain(|agent| !holders.contains(&agent.id));
        if agents.is_empty() {
            return Ok(None);
        }
        const KEEPS_ACCESS: &str = "Fonsos that already use it keep their access.";
        let question = format!("Give more Fonsos access to {title}?");
        // A build that reads section notes shows the reassurance under the
        // question; older builds get both sentences in the label.
        let (label, note) = if accepts.picks_note {
            (question, Some(KEEPS_ACCESS))
        } else {
            (format!("{question} {KEEPS_ACCESS}"), None)
        };
        questions.push(Question {
            label,
            note,
            ticked: BTreeSet::new(),
            packages: vec![package],
        });
    }

    let options = pick_options(&agents);
    let too_large = || Refusal::new(TOO_MANY_OPTIONS, "Update fewer plugins at once.");
    if questions.len() > MAX_CARD_SECTIONS || questions.len() * options.len() > MAX_CARD_OPTIONS {
        return Err(too_large());
    }
    let name_packages = !matches!(section_packages, SectionPackages::Unnamed);
    let (drawn, stored): (Vec<_>, Vec<_>) = questions
        .into_iter()
        .enumerate()
        .map(|(index, question)| question.section(section_key(index), &options, name_packages))
        .unzip();
    let digest = picks_digest(&drawn)?;
    let card_picks = json!({"sections":drawn});
    // Only very long names in several sections get here.
    if canonicalize(&card_picks)
        .map_err(|_| fleet_unavailable())?
        .len()
        > MAX_CARD_BYTES
    {
        return Err(too_large());
    }
    blocking_section(|| {
        store.save_catalog_plugin_pick_offer(&PluginPickOffer {
            picks_digest: digest.clone(),
            sections: stored,
            created_at_ms: now_ms(),
        })
    })
    .map_err(super::claims::store_read_failure)?;
    Ok(Some(Offer { card_picks, digest }))
}

pub(super) async fn read_status(
    card_id: Option<&str>,
    peer: &impl CatalogPeer,
) -> Result<Result<Value, &'static str>, Refusal> {
    let Some(card_id) = card_id.filter(|id| !id.is_empty()) else {
        return Ok(Err("no card_id"));
    };
    match peer.call(CARD_STATUS, json!({"card_id":card_id})).await {
        Ok(status) => {
            let invalid = || {
                Refusal::new(
                    "catalog_card_status_invalid",
                    "invalid install review status reply",
                )
            };
            let state = status["state"]
                .as_str()
                .filter(|state| !state.is_empty())
                .ok_or_else(invalid)?;
            if state == "approved" && status.get("picks_digest").is_some() {
                if status["picks_digest"].as_str().is_none() {
                    return Err(invalid());
                }
                selections(&status).ok_or_else(invalid)?;
            }
            Ok(Ok(status))
        }
        Err(error) if error.code == "card_not_found" => Ok(Err("card not found")),
        Err(error) => Err(error),
    }
}

/// The picked Fonsos under each section key.
fn selections(status: &Value) -> Option<BTreeMap<String, BTreeSet<String>>> {
    status["selections"]["plexus"]
        .as_object()?
        .iter()
        .map(|(key, ids)| {
            let ids = ids
                .as_array()?
                .iter()
                .map(|id| id.as_str().map(str::to_owned))
                .collect::<Option<_>>()?;
            Some((key.clone(), ids))
        })
        .collect()
}

/// What an approved answer gives.
#[derive(Default)]
pub(super) struct Approved {
    pub picks: BTreeMap<String, InstallPicks>,
    /// Offered plugins that get nothing from the answer, and why.
    pub ignored: Vec<(String, &'static str)>,
}

/// `activates` tells whether a plugin is being installed or updated to exactly
/// this manifest.
pub(super) fn approved(
    card_id: &str,
    status: Value,
    store: &PlexusStore,
    activates: impl Fn(&str, &str) -> bool,
) -> Result<Result<Approved, &'static str>, cortexkit_store::StoreError> {
    if status["state"] != "approved" {
        return Ok(Err("card not approved"));
    }
    let Some(digest) = status["picks_digest"].as_str() else {
        return Ok(Err("missing picks digest"));
    };
    // Several offers can share the question. Take one of them whole, the one
    // that fits these versions best: putting plugins from different offers
    // together would make a card that was never asked for. They come newest
    // first, and the newest wins a tie.
    let fits = |offer: &PluginPickOffer| {
        offer
            .sections
            .iter()
            .flat_map(|section| &section.packages)
            .filter(|(package, manifest)| activates(package, manifest))
            .count()
    };
    let mut best = None;
    for offer in store.catalog_plugin_pick_offers(digest)? {
        let count = fits(&offer);
        if best.as_ref().is_none_or(|(most, _)| count > *most) {
            best = Some((count, offer));
        }
    }
    let Some((count, offer)) = best else {
        return Ok(Err("unknown or expired picks digest"));
    };
    if count == 0 {
        return Ok(Err(
            "offered package is not changed to the offered manifest",
        ));
    }
    let Some(selections) = selections(&status) else {
        return Ok(Err("invalid Fonso selections"));
    };
    if offer.sections.iter().any(|section| {
        selections
            .get(&section.key)
            .is_some_and(|ids| !ids.is_subset(&section.option_ids))
    }) {
        return Ok(Err("Fonso selection was not offered"));
    }
    let mut approved = Approved::default();
    for section in offer.sections {
        let picked = selections.get(&section.key);
        for (package, manifest) in section.packages {
            if !activates(&package, &manifest) {
                approved.ignored.push((
                    package,
                    "offered package is not changed to the offered manifest",
                ));
            } else if let Some(agent_ids) = picked {
                approved.picks.insert(
                    package,
                    InstallPicks {
                        review_id: card_id.into(),
                        agent_ids: agent_ids.clone(),
                    },
                );
            } else {
                approved
                    .ignored
                    .push((package, "the answer has no selection for its section"));
            }
        }
    }
    Ok(Ok(approved))
}

#[cfg(test)]
mod question_tests {
    use super::*;

    #[test]
    fn a_question_names_three_plugins_and_counts_the_rest() {
        for (titles, expected) in [
            (&["A"][..], "Use A?"),
            (&["A", "B"], "Use A and B?"),
            (&["A", "B", "C"], "Use A, B and C?"),
            (&["A", "B", "C", "D"], "Use A, B, C and 1 more?"),
            (&["A", "B", "C", "D", "E"], "Use A, B, C and 2 more?"),
        ] {
            assert_eq!(
                question_label(titles, |names| format!("Use {names}?")),
                expected
            );
        }
    }

    #[test]
    fn a_question_names_fewer_plugins_rather_than_losing_its_end() {
        let long = ["A", "B", "C", "D"].map(|title| title.repeat(60));
        let long = long.each_ref().map(String::as_str);
        let warning = " after this update? Access ends for anyone not picked.";
        let label = question_label(&long, |names| {
            format!("Which Fonsos may use {names}{warning}")
        });
        assert_eq!(
            label,
            format!("Which Fonsos may use {} and 3 more{warning}", long[0])
        );
        assert_eq!(pick_label(&label), label);
    }

    /// Entorhinal's own digest of its recorded picks, and the same picks with
    /// the members it leaves out.
    #[test]
    fn the_digest_is_the_one_entorhinal_computes() {
        let find = |body: &str, case: &str| {
            let cases: Vec<Value> = serde_json::from_str(body).unwrap();
            cases
                .into_iter()
                .find(|entry| entry["case"] == case)
                .unwrap()
        };
        let review = find(
            include_str!("../../tests/fixtures/plugin-access-v1/entorhinal/reviews.json"),
            "review-changed",
        );
        let status = find(
            include_str!(
                "../../tests/fixtures/plugin-access-v1/entorhinal/install-target-reviews.json"
            ),
            "approved",
        );
        let status: Value = serde_json::from_str(status["reply_bytes"].as_str().unwrap()).unwrap();
        let mut sections = review["error"]["detail"]["picks"]["sections"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(
            status["result"]["picks_digest"],
            picks_digest(&sections).unwrap()
        );
        sections[0]["package"] = json!("@example/plugin-test");
        sections[0]["version"] = json!("1.0.0");
        sections[0]["packages"] = json!([]);
        assert_eq!(
            status["result"]["picks_digest"],
            picks_digest(&sections).unwrap()
        );
        sections[0]["note"] = json!("Anything else counts.");
        assert_ne!(
            status["result"]["picks_digest"],
            picks_digest(&sections).unwrap()
        );
    }

    #[test]
    fn section_keys_count_from_the_second_and_are_valid_ids() {
        let keys: Vec<_> = (0..MAX_CARD_SECTIONS).map(section_key).collect();
        assert_eq!(keys[..3], ["alfonsos", "alfonsos-2", "alfonsos-3"]);
        assert!(keys.iter().all(|key| pick_id(key)));
    }
}
