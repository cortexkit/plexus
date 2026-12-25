//! Draws up the permissions that a person can sign for several computers.
//!
//! Nothing here counts or is stored. A permission counts once a device has signed exactly these
//! bytes and the guard has taken them in, like any other record. The words, the actions and the
//! digest come from the same list with which [`super::PluginRules`] reads a permission back.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::cingulate_grant::{
    self, permission_lines, render, Decision, GrantPayload, Name, Names, PickedGrant, RowInput,
};
use cortexkit_fleet_guard::{Draft, Env, Guard, Prepared, Refusal};
use serde_json::{json, Value};

use super::{
    plugin_actions, reach_digest, unasked_tools, AnyRow, InstalledPlugin, Unasked, ISSUER,
};
use crate::jcs::sha256_hex;
use crate::manifest::AppManifest;

/// What one record can hold: rows, so Fonsos times plugins.
const MAX_ROWS: usize = 64;
/// How many records one answer can sign, over all sections of a card. The records themselves allow
/// 64 (`cortexkit_fleet_records::MAX_DIGESTS`), but an app that can only sign 32 would show such a
/// card as unreadable, and Approvals wouldn't hold the card back. So this limit may rise only once
/// the desktop app and both phone apps that people run can sign 64.
pub(crate) const MAX_CARD_RECORDS: usize = 32;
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
        if crate::storage::catalog_plugins::is_local_plugin(package) {
            return None;
        }
        Some(Self {
            package: package.to_owned(),
            title: title.to_owned(),
            digest: reach_digest(manifest, key_provider, scopes)?,
            unasked: unasked_tools(manifest),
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

    fn access(&self) -> Value {
        let actions: Vec<_> = plugin_actions(&self.unasked)
            .into_iter()
            .map(|action| {
                json!({"id": action.id, "label": action.words,
                       "effect": action.effect.as_str(), "definition_digest": self.digest})
            })
            .collect();
        json!({"subject": {"kind": "package", "id": self.package}, "actions": actions})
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
                    let holder = json!({"holder": {"kind": "agent", "agent_id": agent}});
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
    place: &PlaceForRecords,
    questions: &[(Vec<&PluginDescription>, Vec<&str>)],
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<Vec<Value>> {
    let mut records = 0;
    questions
        .iter()
        .map(|(plugins, agents)| {
            let (grant, checked) = offer(place, plugins, agents, now_ms, new_id)?;
            records += checked.options().count();
            (records <= MAX_CARD_RECORDS).then_some(grant)
        })
        .collect()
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
    place: &PlaceForRecords,
    plugin: &PluginDescription,
    names: &PageNames<'_>,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<PreparedRecord> {
    let agent = [names.agent_id];
    let (_, checked) = offer(place, &[plugin], &agent, now_ms, new_id)?;
    let picked = checked.records(&agent).ok()?.pop()?;
    let subjects = BTreeMap::from([(plugin.package.clone(), plugin.title.clone())]);
    in_words(
        &picked.grant_id,
        picked.record,
        picked.payload,
        place,
        now_ms,
        names,
        &subjects,
    )
}

/// An "Always allow" from a page that a person can sign, as things are on this computer now.
pub struct AllowToSign {
    /// One for each row, and whether the tool only reads.
    pub(crate) rows: Vec<(Unasked, bool)>,
    /// The names of the plugins or accounts in it.
    pub subject_names: BTreeMap<String, String>,
}

/// Draw it up as one record for all computers of `place`. `None` for what a record can't hold.
pub fn prepare_always_allow(
    place: &PlaceForRecords,
    allow: &AllowToSign,
    names: &PageNames<'_>,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<PreparedRecord> {
    let rows = allow
        .rows
        .iter()
        .map(|(unasked, reads)| unasked.row(*reads));
    let drawn = draw(place, rows.collect::<Option<_>>()?, now_ms, new_id)?;
    in_words(
        &drawn.id,
        drawn.record,
        drawn.payload,
        place,
        now_ms,
        names,
        &allow.subject_names,
    )
}

/// An "Always allow" that isn't signed yet, as a card carries it.
pub(crate) struct DrawnAllow {
    pub record_b64url: String,
    pub payload_b64url: String,
}

/// Draw up an "Always allow" for all computers of `place`. `reads` says that the tool only reads.
///
/// `None` for what a record can't hold, such as an address that the library has no form for or a
/// very long name. It then counts on this computer only.
pub(crate) fn draw_always_allow(
    place: &PlaceForRecords,
    unasked: &Unasked,
    reads: bool,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<DrawnAllow> {
    let drawn = draw(place, vec![unasked.row(reads)?], now_ms, new_id)?;
    Some(DrawnAllow {
        record_b64url: URL_SAFE_NO_PAD.encode(drawn.record),
        payload_b64url: URL_SAFE_NO_PAD.encode(drawn.payload),
    })
}

/// Draw up one permission of this computer so that the person can keep it on all computers of
/// `place`. `replaces` names what they signed for the same permission before. `None` for what a
/// record can't hold.
pub(crate) fn draw_to_keep(
    place: &PlaceForRecords,
    row: RowInput,
    replaces: Vec<String>,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<Prepared> {
    let computers = place.computers.iter().cloned().collect();
    let mut draft = Draft::new(vec![row], computers, replaces);
    draft.decision = Decision::KeepExisting;
    prepare(place, draft, now_ms, new_id)?.ok()
}

fn draw(
    place: &PlaceForRecords,
    rows: Vec<RowInput>,
    now_ms: i64,
    new_id: &mut dyn FnMut() -> String,
) -> Option<Prepared> {
    let computers = place.computers.iter().cloned().collect();
    let draft = Draft::new(rows, computers, Vec::new());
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
