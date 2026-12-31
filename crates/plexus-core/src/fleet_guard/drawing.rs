//! Draws up the permissions that a person can sign for several computers.
//!
//! Nothing here counts or is stored. A permission counts once a device has signed exactly these
//! bytes and the guard has taken them in, like any other record. The words, the actions and the
//! digest come from the same list with which [`super::PluginRules`] reads a permission back.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::cingulate_grant::{
    self, permission_lines, render, Action, Decision, GrantPayload, Holder, Name, Names,
    PickedGrant, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_guard::{Draft, Env, Guard, Prepared, Refusal};
use cortexkit_store::StoreError;
use serde_json::{json, Value};

use super::{
    plugin_actions, reach_digest, unasked_tools, AnyRow, InstalledPlugin, Unasked, ISSUER,
};
use crate::jcs::sha256_hex;
use crate::manifest::AppManifest;
use crate::storage::catalog_plugins::{is_from_another_publisher, is_local_plugin};
use crate::PlexusStore;

/// What one record can hold: rows, so Fonsos times plugins.
const MAX_ROWS: usize = 64;
/// How many records the ticks of one installation can sign, over all sections of a card. Every
/// public version of the apps and of Approvals takes as many as the records allow.
const MAX_PICKED_RECORDS: usize = cortexkit_fleet_guard::cortexkit_fleet_records::MAX_DIGESTS;
/// How many records a card can have that asks about all of them at once. Alfonso up to 0.4.0
/// shows a longer one as unreadable, so that a person could only say no.
pub(crate) const MAX_KEPT_RECORDS: usize = 32;
/// How long a signed permission may take to reach the computers that it names.
pub(crate) const DELIVER_WITHIN_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// The group that a new permission belongs to, and the computers on which it counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceForRecords {
    pub fleet_id: String,
    /// This computer and those that are paired with it now, by machine id.
    pub computers: BTreeSet<String>,
}

/// A plugin at one version, as a permission describes it.
#[derive(Debug, Clone)]
pub struct PluginDescription {
    package: String,
    title: String,
    digest: String,
    unasked: Vec<String>,
}

impl PluginDescription {
    /// `None` for a server that the person added, because the same name can be another program
    /// on another computer, and for a manifest whose reach has no digest.
    pub fn new(
        package: &str,
        title: &str,
        manifest: &AppManifest,
        key_provider: Option<&str>,
        scopes: &BTreeSet<String>,
    ) -> Option<Self> {
        if is_local_plugin(package) {
            return None;
        }
        Some(Self {
            package: package.to_owned(),
            title: title.to_owned(),
            digest: reach_digest(manifest, key_provider, scopes)?,
            unasked: if is_from_another_publisher(package) {
                Vec::new()
            } else {
                unasked_tools(manifest)
            },
        })
    }

    pub fn package(&self) -> &str {
        &self.package
    }

    /// The plugin as if it were installed at exactly this version.
    pub(crate) fn as_installed(&self) -> InstalledPlugin {
        InstalledPlugin {
            accepted: BTreeSet::from([self.digest.clone()]),
            own: Some(self.digest.clone()),
            unasked: self.unasked.clone(),
            // Its tools aren't known before it's installed, so no "Always allow" counts yet.
            tools: BTreeMap::new(),
            never_unasked: BTreeSet::new(),
            email: None,
        }
    }

    fn subject(&self) -> Subject {
        Subject {
            kind: SubjectKind::Package,
            id: self.package.clone(),
            destination: None,
        }
    }

    fn actions(&self) -> Vec<Action> {
        plugin_actions(&self.unasked)
            .into_iter()
            .map(|action| Action {
                id: action.id.into(),
                label: action.words,
                effect: action.effect,
                definition_digest: self.digest.clone(),
            })
            .collect()
    }

    fn access(&self) -> Value {
        json!({"subject": self.subject(), "actions": self.actions()})
    }
}

/// A picked grant uses each ticked holder with every entry in `access`.
fn picked_draft(place: &PlaceForRecords, plugins: &[&PluginDescription], agents: &[&str]) -> Draft {
    let rows = agents.iter().flat_map(|agent| {
        plugins.iter().map(|plugin| RowInput {
            holder: agent_holder(agent),
            subject: plugin.subject(),
            actions: plugin.actions(),
            resource: None,
            groups: Vec::new(),
            methods: None,
        })
    });
    draft(place, rows.collect())
}

fn agent_holder(agent_id: &str) -> Holder {
    Holder::Agent {
        agent_id: agent_id.into(),
        workers: None,
    }
}

/// The offer for one question: these Fonsos may each use all of these plugins.
fn offer(
    place: &PlaceForRecords,
    plugins: &[&PluginDescription],
    agents: &[&str],
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<(Value, PickedGrant)> {
    // Cut so that a record fits even when the person ticks every Fonso in it.
    let fonsos_in_one = MAX_ROWS / plugins.len().max(1);
    if fonsos_in_one == 0 {
        return None;
    }
    let records: Vec<_> = agents
        .chunks(fonsos_in_one)
        .map(|agents| {
            let holders: serde_json::Map<_, _> = agents
                .iter()
                .map(|agent| {
                    let holder = json!({"holder": agent_holder(agent)});
                    ((*agent).to_owned(), holder)
                })
                .collect();
            json!({"grant_id": new_id(), "holders": holders})
        })
        .collect();
    let subject_names: BTreeMap<_, _> = plugins
        .iter()
        .map(|plugin| (plugin.package.as_str(), plugin.title.as_str()))
        .collect();
    let access: Vec<_> = plugins.iter().map(|plugin| plugin.access()).collect();
    let grant = json!({
        "issuer": ISSUER,
        "fleet_id": place.fleet_id,
        "computers": place.computers,
        "issued_at_ms": now_ms,
        "deliver_until_ms": now_ms + DELIVER_WITHIN_MS,
        "expires_at_ms": null,
        "access": access,
        "records": records,
        "subject_names": subject_names,
    });
    // The same check that Approvals makes. It builds every record with all of its Fonsos.
    match PickedGrant::decode(&grant) {
        Ok(checked) => Some((grant, checked)),
        Err(refusal) => {
            tracing::warn!(
                target: "governance",
                refusal_code = refusal.code,
                field = %refusal.field,
                "a permission for several computers can't be drawn up; it counts on this one only"
            );
            None
        }
    }
}

/// What each question of a card lets a person sign, in the order of `questions`. Each one is
/// the plugins it asks about and the ids of the Fonsos that can be ticked.
///
/// `None` when one of them can't be signed: a card either counts everywhere or only here.
pub fn offer_sections(
    store: &PlexusStore,
    place: &PlaceForRecords,
    questions: &[(Vec<&PluginDescription>, Vec<&str>)],
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Result<Option<Vec<Value>>, StoreError> {
    let mut records = 0;
    let mut grants = Vec::new();
    for (plugins, agents) in questions {
        if plugins.is_empty() || plugins.len() > MAX_ROWS {
            return Ok(None);
        }
        let draft = picked_draft(place, plugins, agents);
        let counts_from = store.fleet_counts_from(&draft, now_ms)?;
        // The Fonso can still be ticked, but the pick signs nothing if even one plugin must wait.
        let signable: Vec<_> = agents
            .iter()
            .copied()
            .zip(counts_from.chunks(plugins.len()))
            .filter_map(|(agent, rows)| rows.iter().all(Option::is_none).then_some(agent))
            .collect();
        if signable.is_empty() {
            return Ok(None);
        }
        let Some((grant, checked)) = offer(place, plugins, &signable, now_ms, new_id) else {
            return Ok(None);
        };
        records += checked.options().count();
        if records > MAX_PICKED_RECORDS {
            return Ok(None);
        }
        grants.push(grant);
    }
    Ok(Some(grants))
}

/// One permission for a page of an app, not signed yet.
#[derive(Debug)]
pub struct PreparedRecord {
    pub record: Vec<u8>,
    pub payload: Vec<u8>,
    pub card: Value,
    /// One sentence for each row.
    pub lines: Vec<String>,
    /// `{machine id: {name?, name_source}}` for every computer that the permission names. One
    /// without a known name has none here, and the app says "another computer".
    pub computers: Value,
}

pub enum Preparation {
    Ready(PreparedRecord),
    StaysHere(u64),
    Unavailable,
}

/// The names that a person reads on a page beside a permission.
pub struct PageNames<'a> {
    pub agent_id: &'a str,
    /// `None` when nobody knows it. The sentences then show the id.
    pub agent: Option<&'a str>,
    /// By machine id, as far as they're known.
    pub computers: &'a BTreeMap<String, String>,
}

/// Put the bytes of a permission into words. Everything the person reads is taken out of the
/// payload that they sign, never out of what the app asked for.
fn in_words(
    grant_id: &str,
    record: Vec<u8>,
    payload: Vec<u8>,
    place: &PlaceForRecords,
    now_ms: i64,
    names: &PageNames<'_>,
    subjects: &BTreeMap<String, String>,
) -> Option<PreparedRecord> {
    let computers: Vec<_> = place.computers.iter().cloned().collect();
    let read = GrantPayload::decode(
        &payload,
        cingulate_grant::RecordFacts {
            id: grant_id,
            computers: &computers,
            payload_digest: &sha256_hex(&payload),
            issued_at_ms: now_ms,
        },
    )
    .ok()?;
    let named = |(id, name): (&str, &str), source: &str| {
        let (name, source) = (name.to_owned(), source.to_owned());
        (id.to_owned(), Name { name, source })
    };
    let all = |names: &BTreeMap<String, String>, source| {
        names
            .iter()
            .map(|(id, name)| named((id, name), source))
            .collect()
    };
    let agent = names.agent.map(|name| (names.agent_id, name));
    let known = Names {
        agents: agent
            .map(|agent| named(agent, "directory"))
            .into_iter()
            .collect(),
        subjects: all(subjects, "guard"),
        computers: all(names.computers, "paired"),
        ..Names::default()
    };
    let card = render(&read, &known);
    let computers = card
        .computers
        .iter()
        .map(|computer| {
            let id = computer.machine_id.clone();
            let mut name = json!({"name_source": computer.name_source});
            // The library puts a short id in the place of an unknown name.
            if names.computers.contains_key(&id) {
                name["name"] = json!(computer.name);
            }
            (id, name)
        })
        .collect();
    Some(PreparedRecord {
        lines: permission_lines(&read, &known),
        card: serde_json::to_value(card).ok()?,
        computers: Value::Object(computers),
        record,
        payload,
    })
}

/// Draw up "‹agent› may use ‹plugin›" for all computers of `place`.
pub fn prepare_switch(
    store: &PlexusStore,
    place: &PlaceForRecords,
    plugin: &PluginDescription,
    names: &PageNames<'_>,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Result<Preparation, StoreError> {
    let agent = [names.agent_id];
    let draft = picked_draft(place, &[plugin], &agent);
    if let Some(from_ms) = counts_from(store, &draft, now_ms)? {
        return Ok(Preparation::StaysHere(from_ms));
    }
    let Some((_, checked)) = offer(place, &[plugin], &agent, now_ms, new_id) else {
        return Ok(Preparation::Unavailable);
    };
    let Some(picked) = checked
        .records(&agent)
        .ok()
        .and_then(|mut records| records.pop())
    else {
        return Ok(Preparation::Unavailable);
    };
    let subjects = BTreeMap::from([(plugin.package.clone(), plugin.title.clone())]);
    Ok(in_words(
        &picked.grant_id,
        picked.record,
        picked.payload,
        place,
        now_ms,
        names,
        &subjects,
    )
    .map_or(Preparation::Unavailable, Preparation::Ready))
}

/// An "Always allow" from a page that a person can sign, as things are on this computer now.
pub struct AllowToSign {
    pub(crate) unasked: Unasked,
    /// Whether the tool only reads.
    pub(crate) reads: bool,
    /// The name of its plugin.
    pub subject_names: BTreeMap<String, String>,
}

/// Draw it up for all computers of `place`, if it can count now.
pub fn prepare_always_allow(
    store: &PlexusStore,
    place: &PlaceForRecords,
    allow: &AllowToSign,
    names: &PageNames<'_>,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Result<Preparation, StoreError> {
    let Some(row) = allow.unasked.row(allow.reads) else {
        return Ok(Preparation::Unavailable);
    };
    let draft = draft(place, vec![row]);
    if let Some(from_ms) = counts_from(store, &draft, now_ms)? {
        return Ok(Preparation::StaysHere(from_ms));
    }
    let Some(drawn) = draw(place, draft, now_ms, new_id) else {
        return Ok(Preparation::Unavailable);
    };
    Ok(in_words(
        &drawn.id,
        drawn.record,
        drawn.payload,
        place,
        now_ms,
        names,
        &allow.subject_names,
    )
    .map_or(Preparation::Unavailable, Preparation::Ready))
}

/// An "Always allow" that isn't signed yet, as a card carries it.
pub(crate) struct DrawnAllow {
    pub record_b64url: String,
    pub payload_b64url: String,
}

/// Draw up an "Always allow" for all computers of `place`. `reads` says that the tool only reads.
///
/// `None` when it can only count on this computer, either because the record can't hold it or a
/// removal still takes it away.
pub(crate) fn draw_always_allow(
    store: &PlexusStore,
    place: &PlaceForRecords,
    unasked: &Unasked,
    reads: bool,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<DrawnAllow> {
    let draft = draft(place, vec![unasked.row(reads)?]);
    if counts_from(store, &draft, now_ms).ok()?.is_some() {
        return None;
    }
    let drawn = draw(place, draft, now_ms, new_id)?;
    Some(DrawnAllow {
        record_b64url: URL_SAFE_NO_PAD.encode(drawn.record),
        payload_b64url: URL_SAFE_NO_PAD.encode(drawn.payload),
    })
}

/// One permission of this computer, as the person can keep it on all computers of `place`.
/// `replaces` names what they signed for the same permission before.
pub(crate) fn draft_to_keep(
    place: &PlaceForRecords,
    row: RowInput,
    replaces: Vec<String>,
) -> Draft {
    let mut draft = draft(place, vec![row]);
    draft.replaces = replaces;
    draft.decision = Decision::KeepExisting;
    draft
}

/// Draw it up. `None` for what a record can't hold.
pub(crate) fn draw_to_keep(
    place: &PlaceForRecords,
    draft: Draft,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<Prepared> {
    prepare(place, draft, now_ms, new_id)?.ok()
}

fn draft(place: &PlaceForRecords, rows: Vec<RowInput>) -> Draft {
    Draft::new(rows, place.computers.iter().cloned().collect(), Vec::new())
}

fn counts_from(store: &PlexusStore, draft: &Draft, now_ms: i64) -> Result<Option<u64>, StoreError> {
    Ok(store
        .fleet_counts_from(draft, now_ms)?
        .into_iter()
        .flatten()
        .max())
}

fn draw(
    place: &PlaceForRecords,
    draft: Draft,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<Prepared> {
    prepare(place, draft, now_ms, new_id)?
        .inspect_err(|refusal| {
            tracing::info!(
                target: "governance",
                refusal_code = refusal.code(),
                "an \"Always allow\" for several computers can't be drawn up; it counts on this one only"
            );
        })
        .ok()
}

fn prepare(
    place: &PlaceForRecords,
    draft: Draft,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<Result<Prepared, Refusal>> {
    let env = Env::new(
        Some(&place.fleet_id),
        // Nothing is looked up in the records here, so it doesn't matter which computer this is.
        "",
        None,
        u64::try_from(now_ms).ok()?,
    );
    Some(Guard::new(AnyRow).prepare(draft, &env, &mut |bytes| {
        let id = hex::decode(new_id()).expect("an id is hexadecimal");
        bytes.copy_from_slice(&id);
    }))
}
