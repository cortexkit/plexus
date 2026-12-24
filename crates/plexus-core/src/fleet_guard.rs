//! What Plexus says about a permission that a person signed for several computers.
//!
//! `cortexkit-fleet-guard` checks the signed records and works out which of them count. It
//! asks the [`Rules`] here whether a record makes sense on this computer: whether it speaks
//! about a plugin that is installed, in Plexus's own words, and about what that plugin can
//! do today. The store applies the outcome in `store/fleet_guard.rs`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_guard::cingulate_grant::{Action, Effect, Holder, Row, SubjectKind};
use cortexkit_fleet_guard::{Grant, Review, Rules};
use serde::Serialize;
use serde_json::Value;

use crate::manifest::{ActionBaseline, AppManifest, AuthMode, Risk, TargetDeclaration, Tools};

/// The name under which Plexus issues and enforces signed records.
pub const ISSUER: &str = "plexus";

pub const READ: &str = "plugin.read";
pub const CHANGE: &str = "plugin.change";
pub const CHANGE_UNASKED: &str = "plugin.change_unasked";

/// Every wording these two actions ever had, the current one first. A person signs the words
/// they saw, so a wording must stay here for as long as a signed record can carry it. A computer
/// that doesn't know a wording refuses the record for good, so add a new one a version before
/// anything writes it.
const READ_WORDS: &[&str] = &["Read"];
const CHANGE_WORDS: &[&str] = &["Change things after asking you"];
const UNASKED_HEAD: &str = "Use ";
const UNASKED_TAIL: &str = " without asking you";

fn unasked_words(tools: &[String]) -> String {
    let tools = crate::permissions::joined(tools);
    format!("{UNASKED_HEAD}{tools}{UNASKED_TAIL}")
}

/// Whether Plexus could have written these words for some sorted list of tools.
fn is_unasked_words(label: &str) -> bool {
    let Some(names) = label
        .strip_prefix(UNASKED_HEAD)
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

/// An installed plugin as a signed permission has to describe it.
pub(crate) struct InstalledPlugin {
    /// The digests that count here: the plugin's own, and those from before updates that
    /// asked for the same or less.
    accepted: BTreeSet<String>,
    /// The tools that change things without asking, sorted.
    unasked: Vec<String>,
}

impl InstalledPlugin {
    pub(crate) fn new(manifest: &AppManifest, accepted: BTreeSet<String>) -> Self {
        let mut unasked: Vec<_> = manifest
            .actions_baseline
            .iter()
            .filter(|action| action.permits_unprompted_server_write())
            .map(|action| action.name.clone())
            .collect();
        unasked.sort();
        Self { accepted, unasked }
    }

    /// The ids of all actions of this plugin, sorted like those of a signed row.
    pub(crate) fn action_ids(&self) -> BTreeSet<&'static str> {
        let mut ids = BTreeSet::from([READ, CHANGE]);
        if !self.unasked.is_empty() {
            ids.insert(CHANGE_UNASKED);
        }
        ids
    }

    /// Whether these are all actions of the plugin, with a digest that counts here.
    fn describes(&self, actions: &[Action]) -> bool {
        let Some(first) = actions.first() else {
            return false;
        };
        let ids: BTreeSet<_> = actions.iter().map(|action| action.id.as_str()).collect();
        ids == self.action_ids()
            && self.accepted.contains(&first.definition_digest)
            && actions
                .iter()
                .all(|action| action.definition_digest == first.definition_digest)
            && actions
                .iter()
                .filter(|action| action.id == CHANGE_UNASKED)
                .all(|action| action.label == unasked_words(&self.unasked))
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

    fn review_row(&self, row: &Row) -> Review {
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
        let package = row.subject().id.as_str();
        // An added server has the same name on every computer, but it can be another program.
        match self
            .installed
            .get(package)
            .filter(|_| !crate::storage::catalog_plugins::is_local_plugin(package))
        {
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
