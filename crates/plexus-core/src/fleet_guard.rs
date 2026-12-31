//! What Plexus says about a permission that a person signed for several computers.
//!
//! `cortexkit-fleet-guard` checks the signed records and works out which of them count. It
//! asks the [`Rules`] here whether a record makes sense on this computer: whether it speaks
//! about a plugin that is installed, in Plexus's own words, and about what that plugin can
//! do today. The store applies the outcome in `store/fleet_guard.rs`, and `drawing.rs` draws up
//! the permissions that Plexus offers a person to sign.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::cingulate_grant::{
    Action, Effect, GrantPayload, Holder, RecordFacts, Row, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_guard::cortexkit_fleet_records::{Computers, Record};
use cortexkit_fleet_guard::{Draft, Grant, Review, Rules};
use serde::Serialize;
use serde_json::Value;

use crate::manifest::{ActionBaseline, AppManifest, AuthMode, Risk, TargetDeclaration, Tools};

mod drawing;
pub(crate) mod unasked;
pub(crate) use drawing::{
    draft_to_keep, draw_always_allow, draw_to_keep, DELIVER_WITHIN_MS, MAX_KEPT_RECORDS,
};
pub use drawing::{
    offer_sections, prepare_always_allow, prepare_switch, AllowToSign, PageNames, PlaceForRecords,
    PluginDescription, Preparation, PreparedRecord,
};
use unasked::{is_unasked, ListedTool, Unasked, What};

/// The name under which Plexus issues and enforces signed records.
pub const ISSUER: &str = "plexus";

pub const READ: &str = "plugin.read";
pub const CHANGE: &str = "plugin.change";
pub const CHANGE_UNASKED: &str = "plugin.change_unasked";

/// Whether these actions let a Fonso use a plugin at all. An "Always allow" for one tool of the
/// plugin has the same row key, because the key doesn't hold the action.
pub(crate) fn is_access(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|action| action.id.starts_with("plugin."))
}

/// Every wording these two actions ever had. Plexus writes the first one. A person signs the
/// words they saw, so a wording must stay here for as long as a signed record can carry it. A
/// computer that doesn't know a wording refuses the record for good, so add a new one at the
/// end, and move it to the front a version later.
const READ_WORDS: &[&str] = &["Read"];
const CHANGE_WORDS: &[&str] = &["Change things after asking you"];
const USE: &str = "Use ";
const UNASKED_TAIL: &str = " without asking you";

/// One of the things that a permission for a plugin lets a Fonso do.
struct PluginAction {
    id: &'static str,
    /// What the person reads. The current wording: an older one still counts when it comes back.
    words: String,
    effect: Effect,
}

/// Everything that a plugin with these unasked tools can do. A permission is drawn up from
/// this list, and one that comes back is compared with it. Sorted by id, as in a signed row.
fn plugin_actions(unasked: &[String]) -> Vec<PluginAction> {
    let mut actions = vec![PluginAction {
        id: CHANGE,
        words: CHANGE_WORDS[0].to_owned(),
        effect: Effect::Change,
    }];
    if !unasked.is_empty() {
        actions.push(PluginAction {
            id: CHANGE_UNASKED,
            words: unasked_words(unasked),
            effect: Effect::Change,
        });
    }
    actions.push(PluginAction {
        id: READ,
        words: READ_WORDS[0].to_owned(),
        effect: Effect::Read,
    });
    actions
}

fn unasked_words(tools: &[String]) -> String {
    let tools = tool_words(&crate::permissions::joined(tools));
    format!("{tools}{UNASKED_TAIL}")
}

/// What a signed "Don't allow" calls the use of this tool.
pub(crate) fn tool_words(tool: &str) -> String {
    format!("{USE}{tool}")
}

/// Whether Plexus could have written these words for some sorted list of tools.
fn is_unasked_words(label: &str) -> bool {
    let Some(names) = label
        .strip_prefix(USE)
        .and_then(|rest| rest.strip_suffix(UNASKED_TAIL))
    else {
        return false;
    };
    // Tool names hold no spaces and no commas, so the list can be taken apart again.
    let tools: BTreeSet<String> = names
        .split(", ")
        .flat_map(|part| part.split(" and "))
        .map(str::to_owned)
        .collect();
    let named = |tool: &String| {
        !tool.is_empty()
            && tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    tools.iter().all(named) && unasked_words(&tools.into_iter().collect::<Vec<_>>()) == label
}

/// Changed only together with the form below, because then every digest changes: each
/// permission signed until then stops counting unless its digest is still stored as accepted.
const REACH_VERSION: u32 = 1;

/// What a plugin can do, in a form of its own.
///
/// A signed permission holds the digest of this form, so it has to stay the same for the same
/// signed package. `AppManifest` can't serve for that: it gains members from time to time. A
/// member that isn't set is left out here, so that a later one changes only the digests of
/// packages that use it.
#[derive(Serialize)]
struct Reach<'a> {
    version: u32,
    server: &'a str,
    sign_in: SignIn<'a>,
    scopes: &'a BTreeSet<String>,
    tools: Vec<ReviewedTool<'a>>,
}

#[derive(Serialize)]
struct SignIn<'a> {
    kind: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_provider: Option<&'a str>,
}

/// A tool that the package reviewed, and what the review allows or forbids.
#[derive(Serialize)]
struct ReviewedTool<'a> {
    name: &'a str,
    /// Missing when the server's own mark for the tool counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    risk: Option<Risk>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ask_first: Option<bool>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    returns_credentials: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    args_allowed: Option<BTreeSet<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    args_fixed: Option<&'a BTreeMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_send: Option<bool>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    unavailable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    targets: Option<Vec<&'a TargetDeclaration>>,
}

impl<'a> ReviewedTool<'a> {
    fn new(action: &'a ActionBaseline) -> Self {
        // Every member is named, so that a new one has to be sorted in here: either it says
        // what the tool may do, or it goes to those that don't count.
        let ActionBaseline {
            name,
            risk,
            use_server_risk,
            returns_credentials,
            ask_first,
            args_allowed,
            args_fixed,
            email_send,
            unavailable,
            targets,
            // Words, and what no package can set for a tool that its server lists.
            words: _,
            transient_preview: _,
            facade_only: _,
            input_schema: _,
            reconciliation: _,
            idempotency: _,
            poll: _,
            http: _,
            error_signals: _,
            usage: _,
        } = action;
        Self {
            name,
            risk: (!use_server_risk).then_some(*risk),
            ask_first: *ask_first,
            returns_credentials: *returns_credentials,
            args_allowed: args_allowed
                .as_ref()
                .map(|args| args.iter().map(String::as_str).collect()),
            args_fixed: args_fixed.as_ref(),
            email_send: *email_send,
            unavailable: unavailable.is_some(),
            targets: targets.as_ref().map(|targets| {
                let mut targets: Vec<_> = targets.iter().collect();
                targets.sort_by(|a, b| a.pointer.cmp(&b.pointer));
                targets
            }),
        }
    }
}

/// The digest of what a plugin can do, 64 lowercase hex characters.
///
/// `None` for a manifest that lists its tools itself instead of taking them from its server.
/// No signed package builds one any more, so no shared permission speaks about it.
pub fn reach_digest(
    manifest: &AppManifest,
    key_provider: Option<&str>,
    scopes: &BTreeSet<String>,
) -> Option<String> {
    if manifest.tools != Some(Tools::FromServer) {
        return None;
    }
    let mut tools: Vec<_> = manifest
        .actions_baseline
        .iter()
        .map(ReviewedTool::new)
        .collect();
    tools.sort_by(|a, b| a.name.cmp(b.name));
    let reach = serde_json::to_value(Reach {
        version: REACH_VERSION,
        server: &manifest.transport.url,
        sign_in: SignIn {
            kind: manifest.auth.mode,
            provider: manifest
                .auth
                .oauth
                .as_ref()
                .map(|oauth| oauth.profile_id.as_str()),
            resource: manifest.mcp_oauth_resource(),
            key_provider,
        },
        scopes,
        tools,
    })
    .ok()?;
    let hash = crate::jcs::jcs_sha256(&reach).ok()?;
    hash.strip_prefix("sha256:").map(str::to_owned)
}

/// The tools that change things without asking, sorted.
fn unasked_tools(manifest: &AppManifest) -> Vec<String> {
    let mut unasked: Vec<_> = manifest
        .actions_baseline
        .iter()
        .filter(|action| action.permits_unprompted_server_write())
        .map(|action| action.name.clone())
        .collect();
    unasked.sort();
    unasked
}

/// An installed plugin as a signed permission has to describe it.
pub(crate) struct InstalledPlugin {
    /// The digests that count here: the plugin's own, and those from before updates that
    /// asked for the same or less.
    accepted: BTreeSet<String>,
    /// The one of the version that is installed. `None` when it has none.
    own: Option<String>,
    /// The tools that change things without asking, sorted.
    unasked: Vec<String>,
    /// The tools that its server lists now.
    tools: BTreeMap<String, ListedTool>,
    /// Tools that no permission for a single tool covers.
    never_unasked: BTreeSet<String>,
    /// The digest of the tools that send email.
    email: Option<String>,
}

impl InstalledPlugin {
    pub(crate) fn new(manifest: &AppManifest, accepted: BTreeSet<String>) -> Self {
        Self {
            accepted,
            own: None,
            unasked: unasked_tools(manifest),
            tools: BTreeMap::new(),
            never_unasked: unasked::never_unasked(manifest),
            email: unasked::email_digest(manifest),
        }
    }

    pub(crate) fn with_own_digest(mut self, own: Option<String>) -> Self {
        self.own = own;
        self
    }

    /// What a person signs now so that this Fonso may use the plugin.
    pub(crate) fn access_row(&self, package: &str, agent_id: &str) -> Option<RowInput> {
        let digest = self.own.as_ref()?;
        let actions = plugin_actions(&self.unasked);
        Some(RowInput {
            holder: Holder::Agent {
                agent_id: agent_id.to_owned(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Package,
                id: package.to_owned(),
                destination: None,
            },
            resource: None,
            actions: actions
                .into_iter()
                .map(|action| Action {
                    id: action.id.to_owned(),
                    definition_digest: digest.clone(),
                    label: action.words,
                    effect: action.effect,
                })
                .collect(),
            groups: Vec::new(),
            methods: None,
        })
    }

    /// For a plugin of another publisher: what its package says about tools that act without
    /// asking has no effect, so a permission mustn't name them.
    pub(crate) fn asking_for_every_change(mut self) -> Self {
        self.unasked.clear();
        self
    }

    pub(crate) fn with_tools(mut self, tools: BTreeMap<String, ListedTool>) -> Self {
        self.tools = tools;
        self
    }

    /// What a new "Always allow" for this has to name, and whether it only reads. `None` when
    /// it can't be given for several computers.
    pub(crate) fn definition(&self, what: &What) -> Option<(&str, bool)> {
        match what {
            What::Tool(name) => self
                .tools
                .get(name)
                .filter(|_| !self.is_never_unasked(name))
                .map(|tool| (tool.digest(), tool.reads())),
            What::Email { .. } => self.email.as_deref().map(|digest| (digest, false)),
        }
    }

    fn is_never_unasked(&self, tool: &str) -> bool {
        self.never_unasked.contains(tool) || crate::manifest::credential_returning_tool(tool)
    }

    /// Whether an "Always allow" counts for this plugin as it is now. `only_reads` is what the
    /// person read about the tool.
    fn review_unasked(&self, unasked: &Unasked, only_reads: bool) -> Review {
        if matches!(&unasked.what, What::Tool(name) if self.is_never_unasked(name)) {
            return Review::NotYet("row_unsupported");
        }
        match self.definition(&unasked.what) {
            Some((digest, reads))
                if digest == unasked.definition_digest && (reads || !only_reads) =>
            {
                Review::Known
            }
            _ => Review::NotYet("definition_unknown"),
        }
    }

    /// The same for a permission that was reviewed before. The tool can have changed since.
    pub(crate) fn still_fits(&self, unasked: &Unasked) -> bool {
        self.review_unasked(unasked, false) == Review::Known
    }

    pub(crate) fn reach(&self) -> Option<&str> {
        self.own.as_deref()
    }

    pub(crate) fn accepts_reach(&self, digest: &str) -> bool {
        self.accepted.contains(digest)
    }

    /// The ids of all actions of this plugin, sorted like those of a signed row.
    pub(crate) fn action_ids(&self) -> BTreeSet<&'static str> {
        plugin_actions(&self.unasked)
            .iter()
            .map(|action| action.id)
            .collect()
    }

    /// Whether these are all actions of the plugin, with a digest that counts here. The caller
    /// has checked that each is in words that Plexus used at some time.
    fn describes(&self, actions: &[Action]) -> bool {
        let Some(first) = actions.first() else {
            return false;
        };
        let ours = plugin_actions(&self.unasked);
        self.accepted.contains(&first.definition_digest)
            && actions.len() == ours.len()
            && ours.iter().all(|ours| {
                actions.iter().any(|action| {
                    action.id == ours.id
                        && action.effect == ours.effect
                        && action.definition_digest == first.definition_digest
                        // Only these words name the tools.
                        && (ours.id != CHANGE_UNASKED || action.label == ours.words)
                })
            })
    }
}

/// What a grant says beside its rows, and which of its rows count here now.
#[derive(Clone)]
pub(crate) struct SeenGrant {
    /// One record can answer a question about several plugins. It counts as soon as one of
    /// them is installed here, and the rows of the others wait for theirs.
    rows_here: BTreeSet<String>,
    pub(crate) computers: Vec<String>,
    pub(crate) issued_at_ms: u64,
}

/// Plexus's answer to "does this grant make sense here?".
pub(crate) struct PluginRules {
    pub(crate) installed: BTreeMap<String, InstalledPlugin>,
    /// Facts of the grants that were asked about. The guard gives out the rows in effect
    /// without them, and it asks about every grant that a row in effect comes from.
    seen: RefCell<BTreeMap<String, SeenGrant>>,
}

impl PluginRules {
    pub(crate) fn new(installed: BTreeMap<String, InstalledPlugin>) -> Self {
        Self {
            installed,
            seen: RefCell::default(),
        }
    }

    /// Whether this grant gives a Fonso something of a plugin as it's installed here.
    pub(crate) fn counts_here(&self, grant_id: &str, row_key: &str) -> bool {
        self.seen
            .borrow()
            .get(grant_id)
            .is_some_and(|grant| grant.rows_here.contains(row_key))
    }

    /// The plugin of this name, if a signed record can speak about it. An added server has the
    /// same name on every computer, but it can be another program.
    fn catalog_plugin(&self, package: &str) -> Option<&InstalledPlugin> {
        self.installed
            .get(package)
            .filter(|_| !crate::storage::catalog_plugins::is_local_plugin(package))
    }

    fn review_unasked(&self, row: &Row) -> Review {
        if row.methods().is_some() || !row.groups().is_empty() {
            return Review::NotYet("row_unsupported");
        }
        match Unasked::read(row.holder(), row.subject(), row.resource(), row.actions()) {
            Err(review) => review,
            Ok((unasked, only_reads)) => match self.catalog_plugin(&unasked.package) {
                None => Review::NotYet("plugin_not_installed"),
                Some(plugin) => plugin.review_unasked(&unasked, only_reads),
            },
        }
    }

    fn review_row(&self, row: &Row) -> Review {
        if row.actions().iter().any(|action| is_unasked(&action.id)) {
            return self.review_unasked(row);
        }
        if !matches!(row.holder(), Holder::Agent { .. })
            || row.subject().kind != SubjectKind::Package
            || row.resource().is_some()
            || row.methods().is_some()
            || !row
                .actions()
                .iter()
                .all(|action| matches!(action.id.as_str(), READ | CHANGE | CHANGE_UNASKED))
        {
            // A later version may know this kind of row. A final refusal would still lose the
            // person's permission here after the update.
            return Review::NotYet("row_unsupported");
        }
        if !row.actions().iter().all(in_our_words) {
            return Review::Never("display_mismatch");
        }
        match self.catalog_plugin(&row.subject().id) {
            None => Review::NotYet("plugin_not_installed"),
            Some(plugin) if plugin.describes(row.actions()) => Review::Known,
            Some(_) => Review::NotYet("definition_unknown"),
        }
    }

    pub(crate) fn seen(&self, grant_id: &str) -> Option<SeenGrant> {
        self.seen.borrow().get(grant_id).cloned()
    }
}

impl Rules for PluginRules {
    const ISSUER: &'static str = ISSUER;

    fn review(&self, grant: &Grant) -> Review {
        let payload = grant.payload();
        let reviews: Vec<_> = payload
            .rows()
            .iter()
            .map(|row| (row, self.review_row(row)))
            .collect();
        self.seen.borrow_mut().insert(
            grant.id().to_owned(),
            SeenGrant {
                rows_here: reviews
                    .iter()
                    .filter(|(_, review)| *review == Review::Known)
                    .map(|(row, _)| row.row_key().to_owned())
                    .collect(),
                computers: payload.computers().to_vec(),
                issued_at_ms: grant.issued_at_ms(),
            },
        );
        if payload.expires_at_ms().is_some() {
            return Review::NotYet("row_unsupported");
        }
        // One row that can never count refuses the whole grant: the person signed all of
        // them together. One that counts here is enough for the others to wait.
        let first =
            |wanted: fn(&Review) -> bool| reviews.iter().map(|(_, review)| *review).find(wanted);
        first(|review| matches!(review, Review::Never(_)))
            .or_else(|| first(|review| *review == Review::Known))
            .or_else(|| first(|_| true))
            .unwrap_or(Review::NotYet("row_unsupported"))
    }
}

/// Whether the person saw words that Plexus has used for this action. What a permission does
/// to things outside is shown to them too, so it has to match as well.
fn in_our_words(action: &Action) -> bool {
    let label = action.label.as_str();
    match action.id.as_str() {
        READ => READ_WORDS.contains(&label) && action.effect == Effect::Read,
        CHANGE => CHANGE_WORDS.contains(&label) && action.effect == Effect::Change,
        CHANGE_UNASKED => is_unasked_words(label) && action.effect == Effect::Change,
        _ => false,
    }
}

/// A fresh id for a record, 32 lowercase hex characters.
pub fn new_record_id() -> String {
    let mut bytes = [0; 16];
    // Someone who can guess an id could make a record under it first.
    getrandom::fill(&mut bytes).expect("the system random source can't be read");
    hex::encode(bytes)
}

/// The draft behind a permission that is offered for signing, and when it was drawn up. `None`
/// when these aren't the bytes of a permission.
pub(crate) fn draft_of(record: &[u8], payload: &[u8]) -> Option<(Draft, i64)> {
    let Ok(Record::Grant(record)) = Record::decode(record) else {
        return None;
    };
    let Computers::Listed(computers) = record.computers else {
        return None;
    };
    let issued_at_ms = i64::try_from(record.issued_at_ms).ok()?;
    let payload = GrantPayload::decode(
        payload,
        RecordFacts {
            id: &record.id,
            computers: &computers,
            payload_digest: &record.payload_digest,
            issued_at_ms,
        },
    )
    .ok()?;
    let rows = payload
        .rows()
        .iter()
        .map(|row| RowInput {
            holder: row.holder().clone(),
            subject: row.subject().clone(),
            resource: row.resource().cloned(),
            actions: row.actions().to_vec(),
            groups: row.groups().to_vec(),
            methods: row.methods().map(<[String]>::to_vec),
        })
        .collect();
    let mut draft = Draft::new(rows, computers, payload.replaces().to_vec());
    draft.decision = payload.decision();
    Some((draft, issued_at_ms))
}

/// A signed permission, read without checking its signature. Only the guard says whether it
/// counts; this says what it's about.
pub(crate) struct SignedGrant {
    pub(crate) id: String,
    pub(crate) fleet_id: String,
    pub(crate) computers: Vec<String>,
    /// The Fonso and the plugin of each row that lets the one use the other.
    pub(crate) pairs: Vec<(String, String)>,
    /// Whether some row is about something else.
    pub(crate) others: bool,
    /// What each row always allows. `None` when some row, or the record as a whole, is anything
    /// else than an "Always allow" in the form in which Plexus draws one up.
    pub(crate) always: Option<Vec<Unasked>>,
    /// What each row is about: a plugin, or an account that is signed in with one.
    pub(crate) subjects: Vec<String>,
}

impl SignedGrant {
    pub(crate) fn read(container: &[u8]) -> Option<Self> {
        let container: Value = serde_json::from_slice(container).ok()?;
        // The guard refuses a record that isn't in its canonical form, so nothing is lost here.
        let record = crate::jcs::canonicalize(&container["record"]).ok()?;
        let Ok(Record::Grant(record)) = Record::decode(&record) else {
            return None;
        };
        let Computers::Listed(computers) = record.computers else {
            return None;
        };
        let payload = URL_SAFE_NO_PAD
            .decode(container["payload"].as_str()?)
            .ok()?;
        let payload = GrantPayload::decode(
            &payload,
            RecordFacts {
                id: &record.id,
                computers: &computers,
                payload_digest: &record.payload_digest,
                issued_at_ms: i64::try_from(record.issued_at_ms).ok()?,
            },
        )
        .ok()?;
        if record.issuer != ISSUER || payload.issuer() != ISSUER {
            return None;
        }
        let pairs: Vec<_> = payload
            .rows()
            .iter()
            .filter_map(|row| match row.holder() {
                Holder::Agent { agent_id, .. }
                    if row.subject().kind == SubjectKind::Package && is_access(row.actions()) =>
                {
                    Some((agent_id.clone(), row.subject().id.clone()))
                }
                _ => None,
            })
            .collect();
        let plain = payload.expires_at_ms().is_none() && payload.replaces().is_empty();
        let always = payload
            .rows()
            .iter()
            .map(|row| {
                if !plain || row.methods().is_some() || !row.groups().is_empty() {
                    return None;
                }
                Unasked::read(row.holder(), row.subject(), row.resource(), row.actions())
                    .ok()
                    .map(|(unasked, _)| unasked)
            })
            .collect();
        Some(Self {
            always,
            others: pairs.len() != payload.rows().len(),
            pairs,
            subjects: payload
                .rows()
                .iter()
                .map(|row| row.subject().id.clone())
                .collect(),
            id: record.id,
            fleet_id: record.fleet_id,
            computers,
        })
    }
}

/// Lets every row count that the guard would ask about.
///
/// A person who takes a plugin away from a Fonso means all computers. A grant that says
/// nothing here, for example because this computer has another version of the plugin, can
/// still count on another one, and its removal has to name it.
pub(crate) struct AnyRow;

impl Rules for AnyRow {
    const ISSUER: &'static str = ISSUER;

    fn review(&self, _: &Grant) -> Review {
        Review::Known
    }
}

#[cfg(test)]
#[path = "fleet_guard_tests.rs"]
mod tests;
