use super::{blobs::CatalogPeer, Accepts, Package, Refusal, ReviewedConnector, SectionPackages};
use crate::{blocking_section, fleet_guard::writing, ModuleState};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_causes::Text;
use plexus_core::card_words::{Names, Phrase, Say};
use plexus_core::fleet_guard::{new_record_id, offer_sections, PlaceForRecords, PluginDescription};
use plexus_core::jcs::{canonicalize, sha256_hex};
use plexus_core::storage::catalog_plugins::{
    preserves_plugin_authority, Install, InstallPicks, PluginPickOffer, PluginPickSection,
    FIRST_PICK_SECTION,
};
use plexus_core::storage::fleet_guard::SignedAnswer;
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

/// The Fonsos that a question can name, and where its answer can count.
pub(crate) trait Fleet: Sync {
    fn identity(&self) -> impl Future<Output = Result<Value, Refusal>> + Send;

    /// Whether answers for several computers are offered at all.
    fn writes_shared(&self) -> bool {
        false
    }

    /// Whether the person has other computers, also if the answer can't count on them.
    fn has_other_computers(&self) -> bool {
        false
    }

    /// The computers for which the person can sign the answer now. `None` when it can only
    /// count on this one.
    fn place_for_records(&self) -> Option<PlaceForRecords> {
        None
    }

    fn new_record_id(&self) -> String {
        new_record_id()
    }

    fn now_ms(&self) -> i64 {
        now_ms()
    }

    fn display_name(&self, agent_id: &str) -> impl Future<Output = Result<String, Refusal>> + Send {
        async move {
            let FleetIdentity { agents } = decode_fleet(self.identity().await?)?;
            agents
                .into_iter()
                .find(|agent| agent.id == agent_id)
                .map(|agent| agent.label)
                .ok_or_else(|| {
                    Refusal::new("unknown_agent", "the Fonso is not in the fleet")
                        .with_why(fonso_gone(agent_id))
                })
        }
    }
}

/// What the running module knows for a check.
pub(super) struct ModuleFleet<'a>(pub(super) &'a ModuleState);

impl Fleet for ModuleFleet<'_> {
    async fn identity(&self) -> Result<Value, Refusal> {
        #[cfg(test)]
        if let Some(fleet) = self.0.runtime.plugin_access_fleet.as_ref() {
            return fleet.identity().await;
        }
        let connection_file = self.0.runtime.catalog_consumer_connection_file.as_deref();
        EntorhinalFleet(connection_file).identity().await
    }

    fn writes_shared(&self) -> bool {
        self.0.runtime.fleet_guard.writes()
    }

    fn has_other_computers(&self) -> bool {
        self.0.runtime.fleet_guard.has_other_computers()
    }

    fn place_for_records(&self) -> Option<PlaceForRecords> {
        writing::place(self.0)
    }

    fn new_record_id(&self) -> String {
        self.0.runtime.fleet_guard.new_record_id()
    }

    fn now_ms(&self) -> i64 {
        self.0.runtime.fleet_guard.now_ms()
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
                .map_err(|error| fleet_unavailable().with_upstream(&error))?;
            crate::role_lease::role_reply(reply)
                .map_err(|error| fleet_unavailable().with_upstream(&error))
        })
        .await
        .map_err(|_| fleet_unavailable())?
    }
}

/// The names of these Fonsos, from one read of the whole fleet. It must not
/// delay a card or a list for long, so without an answer there are no names.
/// Missing names are left absent for Plexus core to render consistently.
pub(crate) async fn card_fleet_labels(
    fleet: &impl Fleet,
    agents: &[&str],
) -> BTreeMap<String, String> {
    if agents.is_empty() {
        return BTreeMap::new();
    }
    let identity = tokio::time::timeout(Duration::from_secs(2), fleet.identity()).await;
    let Ok(Ok(FleetIdentity { agents: known })) =
        identity.map(|reply| reply.and_then(decode_fleet))
    else {
        return BTreeMap::new();
    };
    known
        .into_iter()
        .filter(|agent| agents.contains(&agent.id.as_str()))
        .map(|agent| (agent.id, agent.label))
        .collect()
}

#[cfg(test)]
mod card_fleet_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    enum Directory {
        Lists(usize),
        Fails,
        Silent,
    }

    struct Counting(Directory, AtomicUsize);

    impl Counting {
        fn new(directory: Directory) -> Self {
            Self(directory, AtomicUsize::new(0))
        }

        fn reads(&self) -> usize {
            self.1.load(Ordering::SeqCst)
        }
    }

    impl Fleet for Counting {
        async fn identity(&self) -> Result<Value, Refusal> {
            self.1.fetch_add(1, Ordering::SeqCst);
            match self.0 {
                Directory::Lists(count) => {
                    let agents: Vec<_> = (0..count)
                        .map(|i| json!({"agentId":format!("a{i}"),"displayName":format!("Fonso {i}")}))
                        .collect();
                    Ok(json!({"agents": agents}))
                }
                Directory::Fails => Err(fleet_unavailable()),
                Directory::Silent => std::future::pending().await,
            }
        }
    }

    #[tokio::test]
    async fn any_number_of_names_takes_one_read_of_the_fleet() {
        let fleet = Counting::new(Directory::Lists(20));
        let ids: Vec<_> = (0..10).map(|i| format!("a{i}")).collect();
        let mut asked: Vec<_> = ids.iter().map(String::as_str).collect();
        asked.extend(["a3", "gone", "a3"]);
        let names = card_fleet_labels(&fleet, &asked).await;
        let expected: BTreeMap<_, _> = (0..10)
            .map(|i| (format!("a{i}"), format!("Fonso {i}")))
            .collect();
        assert_eq!(names, expected);
        assert_eq!(fleet.reads(), 1);

        assert_eq!(card_fleet_labels(&fleet, &[]).await, BTreeMap::new());
        assert_eq!(fleet.reads(), 1, "nobody to name");
    }

    #[tokio::test(start_paused = true)]
    async fn a_fleet_that_does_not_answer_delays_two_seconds_and_names_nobody() {
        for (directory, waited) in [(Directory::Fails, 0), (Directory::Silent, 2)] {
            let fleet = Counting::new(directory);
            let start = tokio::time::Instant::now();
            assert_eq!(card_fleet_labels(&fleet, &["a1"]).await, BTreeMap::new());
            assert_eq!(start.elapsed(), Duration::from_secs(waited));
            assert_eq!(fleet.reads(), 1);
        }
    }
}

pub(crate) fn fleet_unavailable() -> Refusal {
    Refusal::new("fleet_unavailable", "could not read the Fonso fleet")
        .with_why(plexus_core::causes::Why::FonsosUnavailable)
}

fn fonso_gone(id: &str) -> plexus_core::causes::Why {
    plexus_core::causes::Why::FonsoGone {
        fonso: Some(plexus_core::causes::Thing {
            id: id.into(),
            name: None,
        }),
    }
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
                    .with_why(fonso_gone(id))
            })
        })
        .collect()
}

pub(super) struct Offer {
    pub card_picks: Value,
    pub digest: String,
    pub words: Option<Vec<Text>>,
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
fn question_label(titles: &[&str], question: impl Fn(Names) -> Phrase) -> Say {
    let say = |named| {
        Say::from(question(Names {
            shown: titles[..named]
                .iter()
                .map(|title| super::card_label(title))
                .collect(),
            total: titles.len() as u64,
        }))
    };
    (1..=titles.len().min(MAX_NAMED_PLUGINS))
        .rev()
        .map(say)
        .find(|label| label.english.len() <= MAX_CARD_LABEL_BYTES)
        .unwrap_or_else(|| say(1))
}

/// The title that a question names. Familiar display names from two publishers
/// must not look like the same plugin.
fn title(package: &Package, connector: &ReviewedConnector) -> String {
    qualified_title(&package.name, &connector.capability.title)
}

fn qualified_title(package: &str, title: &str) -> String {
    match super::body::package_name_parts(package) {
        Some((scope, _)) if scope != "cortexkit" => format!("{title} (@{scope})"),
        _ => title.to_owned(),
    }
}

/// The name of a plugin beside a permission to sign, the same on a card and on
/// the plugin's page.
pub(crate) fn plugin_title(package: &str, title: &str) -> String {
    pick_label(&qualified_title(package, title))
}

/// One question of the card, before its options are drawn.
struct Question<'a> {
    label: Say,
    note: Option<String>,
    ticked: BTreeSet<String>,
    packages: Vec<&'a Package>,
}

impl<'a> Question<'a> {
    fn new(
        asked: &[(String, &'a Package)],
        ticked: BTreeSet<String>,
        label: impl Fn(Names) -> Phrase,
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
    ) -> ((Value, Option<Text>), PluginPickSection) {
        let option_ids = options
            .iter()
            .filter_map(|option| option["id"].as_str().map(str::to_owned))
            .collect();
        let label = pick_label(&self.label.english);
        let words = self.label.words.filter(|_| label == self.label.english);
        let mut section = json!({
            "key":key,"kind":"alfonso","label":label,
            "min":0,"max":options.len(),"options":options,
        });
        if let Some(note) = self.note {
            // The note is held to the label's text rules and length cap.
            section["note"] = json!(pick_label(&note));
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
        ((section, words), stored)
    }
}

/// The digest that Entorhinal computes for these sections and returns with the
/// answer. It leaves out the members that only say which packages a section is
/// about, and the permissions to sign, whose ids and times differ at each check.
/// Any other digest would never match an approval.
fn picks_digest(sections: &[Value]) -> Result<String, Refusal> {
    let mut sections = sections.to_vec();
    for section in sections.iter_mut().filter_map(Value::as_object_mut) {
        for member in ["package", "version", "packages", "grant", "words"] {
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

/// Plugins with the Fonsos that are ticked in advance for them, by title.
type Ticked<'a> = Vec<(String, &'a Package, BTreeSet<String>)>;

/// One question for each set of Fonsos that are ticked in advance, or one for
/// each plugin where a section has to name exactly one.
fn by_ticked(plugins: Ticked<'_>, shared: bool) -> Vec<(BTreeSet<String>, Asked<'_>)> {
    let mut groups = Vec::<(BTreeSet<String>, Asked)>::new();
    for (title, package, ticked) in plugins {
        match groups
            .iter_mut()
            .find(|(same, _)| shared && *same == ticked)
        {
            Some((_, asked)) => asked.push((title, package)),
            None => groups.push((ticked, vec![(title, package)])),
        }
    }
    groups
}

/// What the person can sign with each question, or `None` when the answer can
/// only count on this computer.
fn offered_grants(
    store: &PlexusStore,
    questions: &[Question<'_>],
    options: &[Value],
    described: &BTreeMap<&str, PluginDescription>,
    place: &PlaceForRecords,
    fleet: &impl Fleet,
) -> Result<Option<Vec<Value>>, Refusal> {
    let agents: Vec<_> = options
        .iter()
        .filter_map(|option| option["id"].as_str())
        .collect();
    let Some(questions) = questions
        .iter()
        .map(|question| {
            let plugins = question
                .packages
                .iter()
                .map(|package| described.get(package.name.as_str()))
                .collect::<Option<Vec<_>>>()?;
            Some((plugins, agents.clone()))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(None);
    };
    blocking_section(|| {
        offer_sections(store, place, &questions, fleet.now_ms(), &mut || {
            fleet.new_record_id()
        })
    })
    .map_err(super::claims::store_read_failure)
}

/// Take the permissions to sign out of a card's sections again. The answer then
/// counts on this computer only, which is better than no answer at all.
pub(super) fn without_grants(sections: &mut Value) {
    for section in sections.as_array_mut().into_iter().flatten() {
        if let Some(section) = section.as_object_mut() {
            section.remove("grant");
        }
    }
}

/// Say under each question that the answer counts on this computer only. The card
/// lists the Fonsos of all computers, so nobody could tell.
fn note_counts_here_only(sections: &mut [Value]) {
    const NOTE: &str = "Counts on this computer only. \
                        Your other computers have their own switch on the plugin's page.";
    for section in sections {
        let note = match section["note"].as_str() {
            Some(note) => format!("{note} {NOTE}"),
            None => NOTE.to_owned(),
        };
        section["note"] = json!(pick_label(&note));
    }
}

/// Which Fonsos may use the plugins on the card: one question for all new
/// plugins together, then one for the updates that end access, for each set of
/// Fonsos that are ticked in advance. An update that keeps access asks only when it is alone,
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
    place: Option<PlaceForRecords>,
) -> Result<Option<Offer>, Refusal> {
    let mut candidates: Vec<_> = candidates.iter().collect();
    // Two sections can look the same when two plugins have the same title. A
    // fixed order keeps the same plugins under the same keys, so that an older
    // answer can't give one plugin the Fonsos of the other.
    candidates.sort_by(|(a, ..), (b, ..)| a.name.cmp(&b.name));
    let mut new = Ticked::new();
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
    let mut described = BTreeMap::new();
    if fleet.writes_shared() {
        for (package, connector, _) in &candidates {
            let description = PluginDescription::new(
                &package.name,
                &plugin_title(&package.name, &connector.capability.title),
                &connector.manifest.manifest,
                connector.key_provider.as_deref(),
                &connector.scopes,
            );
            described.extend(description.map(|plugin| (package.name.as_str(), plugin)));
        }
    }
    // A permission signed on another computer can already speak about exactly
    // this version. It counts as soon as the version is installed here, so the
    // person has to see it, and can take it away for this computer.
    let mut shared_holders = if described.is_empty() {
        BTreeMap::new()
    } else {
        let plugins: Vec<_> = described.values().collect();
        blocking_section(|| store.fleet_holders_of(&plugins, fleet.now_ms()))
            .map_err(super::claims::store_read_failure)?
    };
    for &(package, connector, prior) in &candidates {
        let title = title(package, connector);
        let shared_here = shared_holders.remove(&package.name).unwrap_or_default();
        let Some(prior) = prior else {
            new.push((title, *package, shared_here));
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
            ending.push((title, *package, &holders | &shared_here));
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
        )
        .with_why(plexus_core::causes::Why::TooManyFonsos));
    }
    let fleet_ids: BTreeSet<_> = agents.iter().map(|agent| agent.id.clone()).collect();
    if fleet_ids.len() != agents.len() || !fleet_ids.iter().all(|id| pick_id(id)) {
        return Err(fleet_unavailable());
    }

    // Compare only the Fonsos that the card can show: a removed one that still
    // has a grant must not split one question into two that look the same.
    for (.., ticked) in new.iter_mut().chain(&mut ending) {
        *ticked = &*ticked & &fleet_ids;
    }
    if !accepts.picks_preselected {
        // Questions about new plugins would look the same without their ticks.
        for (.., ticked) in &mut new {
            ticked.clear();
        }
    }
    // Without the shared form, each plugin is a group of its own.
    let shared = !matches!(section_packages, SectionPackages::One);
    let ending = by_ticked(ending, shared);
    let too_many = |sections: usize| {
        sections > MAX_CARD_SECTIONS || sections * agents.len() > MAX_CARD_OPTIONS
    };
    let mut new = by_ticked(new, shared);
    if shared && new.len() > 1 && too_many(new.len() + ending.len()) {
        // One question again, with those ticked who may use all of the plugins.
        let everywhere = new.iter().map(|(ticked, _)| ticked.clone());
        let ticked = everywhere.reduce(|a, b| &a & &b).unwrap_or_default();
        let mut asked: Asked = new.into_iter().flat_map(|(_, asked)| asked).collect();
        asked.sort_by(|(_, a), (_, b)| a.name.cmp(&b.name));
        new = vec![(ticked, asked)];
    }
    let mut questions: Vec<_> = new
        .into_iter()
        .map(|(ticked, asked)| {
            Question::new(&asked, ticked, |plugins| Phrase::WhichFonsosMayUse {
                plugins,
            })
        })
        .collect();
    questions.extend(ending.into_iter().map(|(ticked, asked)| {
        // The person picks again, starting from the Fonsos that have access.
        let ticked = if accepts.picks_preselected {
            ticked
        } else {
            BTreeSet::new()
        };
        Question::new(&asked, ticked, |plugins| Phrase::WhichFonsosAfterUpdate {
            plugins,
        })
    }));
    if let Some((title, package, holders)) = keeping {
        // This update keeps every current grant, so offer only the Fonsos
        // without access.
        agents.retain(|agent| !holders.contains(&agent.id));
        if agents.is_empty() {
            return Ok(None);
        }
        let question = Say::from(Phrase::MoreFonsosMayUse {
            plugin: super::card_label(&title),
        });
        // A build that reads section notes shows the reassurance under the
        // question; older builds get both sentences in the label.
        let (label, note) = if accepts.picks_note {
            (question, Some(Phrase::KeepTheirAccess.english()))
        } else {
            (
                Say::sentences([question, Phrase::KeepTheirAccess.into()]),
                None,
            )
        };
        questions.push(Question {
            label,
            note,
            ticked: BTreeSet::new(),
            packages: vec![package],
        });
    }

    let options = pick_options(&agents);
    let too_large = || {
        Refusal::new(TOO_MANY_OPTIONS, "Choose fewer plugins at once.")
            .with_why(plexus_core::causes::Why::TooManyPlugins)
    };
    if questions.len() > MAX_CARD_SECTIONS || questions.len() * options.len() > MAX_CARD_OPTIONS {
        return Err(too_large());
    }
    let name_packages = !matches!(section_packages, SectionPackages::Unnamed);
    let grants = match place {
        Some(place) => offered_grants(store, &questions, &options, &described, &place, fleet)?,
        None => None,
    };
    let (drawn, stored): (Vec<_>, Vec<_>) = questions
        .into_iter()
        .enumerate()
        .map(|(index, question)| question.section(section_key(index), &options, name_packages))
        .unzip();
    let (mut drawn, words): (Vec<_>, Vec<_>) = drawn.into_iter().unzip();
    if grants.is_none() && accepts.picks_note && fleet.has_other_computers() {
        note_counts_here_only(&mut drawn);
    }
    let digest = picks_digest(&drawn)?;
    for (section, grant) in drawn.iter_mut().zip(grants.into_iter().flatten()) {
        section["grant"] = grant;
    }
    let mut card_picks = json!({"sections":drawn});
    let fits = |picks: &Value| {
        canonicalize(picks)
            .map(|bytes| bytes.len() <= MAX_CARD_BYTES)
            .map_err(|_| fleet_unavailable())
    };
    if !fits(&card_picks)? {
        without_grants(&mut card_picks["sections"]);
        // Only very long names in several sections get here.
        if !fits(&card_picks)? {
            return Err(too_large());
        }
    }
    blocking_section(|| {
        store.save_catalog_plugin_pick_offer(&PluginPickOffer {
            picks_digest: digest.clone(),
            sections: stored,
            created_at_ms: now_ms(),
        })
    })
    .map_err(super::claims::store_read_failure)?;
    let words = if accepts.card_words {
        words.into_iter().collect()
    } else {
        None
    };
    Ok(Some(Offer {
        card_picks,
        digest,
        words,
    }))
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
    /// What the person signed for several computers.
    pub signed: Vec<SignedAnswer>,
    /// Every Fonso that could be ticked for a plugin.
    pub offered: BTreeMap<String, BTreeSet<String>>,
    pub asked_at_ms: i64,
}

/// The signed permissions of an answer. Only their content says what they are:
/// the ids can be those of an earlier check of the same card.
fn signed_answers(
    status: &Value,
    activated: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<SignedAnswer> {
    let entries = status["grant_containers"].as_array().into_iter().flatten();
    entries
        .filter_map(|entry| {
            let signed = entry["section"]
                .as_str()
                .and_then(|section| activated.get(section))
                .zip(entry["container_b64url"].as_str())
                .and_then(|(packages, container)| {
                    Some(SignedAnswer {
                        container: URL_SAFE_NO_PAD.decode(container).ok()?,
                        packages: packages.clone(),
                    })
                });
            if signed.is_none() {
                tracing::warn!(
                    target: "catalog",
                    "a signed permission of an install card belongs to no plugin that is installed now; it is ignored"
                );
            }
            signed
        })
        .collect()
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
    let mut approved = Approved {
        asked_at_ms: offer.created_at_ms,
        ..Approved::default()
    };
    let mut activated = BTreeMap::<_, BTreeSet<_>>::new();
    for section in offer.sections {
        let picked = selections.get(&section.key);
        for (package, manifest) in section.packages {
            if !activates(&package, &manifest) {
                approved.ignored.push((
                    package,
                    "offered package is not changed to the offered manifest",
                ));
            } else if let Some(agent_ids) = picked {
                activated
                    .entry(section.key.clone())
                    .or_default()
                    .insert(package.clone());
                approved
                    .offered
                    .insert(package.clone(), section.option_ids.clone());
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
    approved.signed = signed_answers(&status, &activated);
    Ok(Ok(approved))
}

#[cfg(test)]
mod question_tests {
    use super::*;

    #[test]
    fn a_question_names_three_plugins_and_counts_the_rest() {
        for (titles, expected) in [
            (&["A"][..], "Which Fonsos may use A?"),
            (&["A", "B"], "Which Fonsos may use A and B?"),
            (&["A", "B", "C"], "Which Fonsos may use A, B and C?"),
            (
                &["A", "B", "C", "D"],
                "Which Fonsos may use A, B, C and 1 more?",
            ),
            (
                &["A", "B", "C", "D", "E"],
                "Which Fonsos may use A, B, C and 2 more?",
            ),
        ] {
            assert_eq!(
                question_label(titles, |plugins| Phrase::WhichFonsosMayUse { plugins }).english,
                expected
            );
        }
    }

    #[test]
    fn a_question_names_fewer_plugins_rather_than_losing_its_end() {
        let long = ["A", "B", "C", "D"].map(|title| title.repeat(60));
        let long = long.each_ref().map(String::as_str);
        let warning = " after this update? Access ends for anyone not picked.";
        let label =
            question_label(&long, |plugins| Phrase::WhichFonsosAfterUpdate { plugins }).english;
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
        sections[0]["grant"] = json!({"issuer": "plexus"});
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
