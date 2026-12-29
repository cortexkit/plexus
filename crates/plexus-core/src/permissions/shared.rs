//! Shared rows of the pages: what a person doesn't allow and what they always allow on several
//! computers, and the signed record behind each.
//!
//! The rows come from the same tables that the check of a call reads. Plexus can show a "Don't
//! allow" but not remove it: that takes a lift, which is a record of its own that one of the
//! person's devices signs.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_guard::cingulate_grant::{
    render_deny, DenyComputers, DenyHolder, DenyRow, Name, Names, Resource, ResourceKind,
    SubjectKind,
};
use cortexkit_store::StoreError;
use rusqlite::Connection;
use serde_json::{json, Value};

use super::{
    joined, uppercase_first, write_row_words, ListedRow, NeedsCheck, RowKind, MODULE,
    RULE_ALL_TOOLS,
};
use crate::card_words::{Phrase, Say};
use crate::fleet_guard::unasked::What;
use crate::fleet_guard::SignedGrant;
use crate::manifest::TargetKind;
use crate::storage::catalog_plugins::{
    installed_manifest, installs_on_conn, is_local_plugin, Install,
};
use crate::storage::fleet_allows::{self, SharedAllow};
use crate::storage::fleet_denies::{self, SharedDeny};
use crate::storage::fleet_guard::catching_up::{catching_up_on_conn, waiting_on_conn};
use crate::storage::fleet_guard::FleetRow;
use crate::storage::target_rules::{
    stopped_while_paused_on_conn, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    TargetRule,
};
use crate::storage::PlexusStore;
use crate::targets::TargetScope;

/// Why nothing on this computer takes a shared "Don't allow" back.
pub const LIFT_REQUIRED: &str = "lift_required";
/// The sentence for a person whose app asked for it anyway.
pub const LIFT_REQUIRED_MESSAGE: &str = "This \"Don't allow\" also counts on your other \
     computers, so take it back on the Permissions page, where you verify it's you.";

/// One row of a shared "Don't allow".
pub struct SharedDenyRow {
    deny: SharedDeny,
    /// Its place among the rows of the record.
    index: usize,
    /// The plugin's name for a person, or its package when it isn't installed here.
    subject: String,
    signed_at_ms: Option<i64>,
}

impl SharedDenyRow {
    fn row(&self) -> &DenyRow {
        &self.deny.payload.rows()[self.index]
    }

    pub fn id(&self) -> String {
        self.deny.row_id(self.row())
    }

    pub fn agent_id(&self) -> Option<&str> {
        match self.row().holder() {
            DenyHolder::Agent { agent_id } => Some(agent_id),
            _ => None,
        }
    }

    /// The name of the one Fonso that it's about.
    fn agent_label(&self, fleet_label: Option<&str>) -> Option<String> {
        RuleHolder::Agent(self.agent_id()?.to_owned()).local_label(fleet_label)
    }

    /// The whole row as a sentence, such as "No Fonso may send email with Gmail to
    /// press@example.com", without a full stop like the other rules.
    pub fn sentence(&self, fleet_label: Option<&str>) -> String {
        let name = |name: String| Name {
            name,
            source: "plexus".into(),
        };
        let mut names = Names::default();
        if let Some((id, label)) = self.agent_id().zip(self.agent_label(fleet_label)) {
            names
                .agents
                .insert(id.to_owned(), name(uppercase_first(&label)));
        }
        names
            .subjects
            .insert(self.row().subject().id.clone(), name(self.subject.clone()));
        let card = render_deny(&self.deny.payload, &names);
        let line = card
            .rows
            .into_iter()
            .find(|row| row.row_key == self.row().row_key())
            .map(|row| row.line)
            .unwrap_or_default();
        crate::text::shorten_label(line.trim_end_matches('.'), 200)
    }

    /// What it forbids, in the words that were signed.
    pub fn action_label(&self) -> String {
        match self.row().actions() {
            None => uppercase_first(RULE_ALL_TOOLS),
            Some(actions) => {
                let labels: Vec<_> = actions.iter().map(|action| action.label.clone()).collect();
                joined(&labels)
            }
        }
    }

    /// The one action it names: a tool by its name, or `email.send`. `*` when it names all of
    /// them or several.
    pub fn action(&self) -> &str {
        match self.row().actions() {
            Some([action]) => action.id.strip_prefix("tool:").unwrap_or(&action.id),
            _ => "*",
        }
    }

    /// The address, host or domain it's about, in the form of a rule of this computer.
    pub fn target(&self) -> Option<(TargetKind, TargetScope, String)> {
        let Resource { kind, key, .. } = self.row().resource()?;
        let kind = match kind {
            ResourceKind::Email => TargetKind::Email,
            ResourceKind::Website => TargetKind::WebHost,
            _ => return None,
        };
        if let Some(domain) = key.strip_prefix("domain:") {
            return Some((kind, TargetScope::Domain, domain.to_owned()));
        }
        let exact = match kind {
            TargetKind::Email => key.strip_prefix("exact:")?.to_owned(),
            // It counts for every scheme and port of the host.
            TargetKind::WebHost => kind.normalize(key.strip_prefix("site:")?)?,
        };
        Some((kind, TargetScope::Exact, exact))
    }

    /// The row as `permissions.list` sends it.
    pub fn to_wire(&self, fleet_label: Option<&str>) -> Value {
        let row = self.row();
        let holder = match row.holder() {
            DenyHolder::EveryAgent => json!({"kind": "every_agent", "label": "Every Fonso"}),
            DenyHolder::Agent { agent_id } => json!({
                "kind": "agent", "agent_id": agent_id, "label": self.agent_label(fleet_label),
            }),
            DenyHolder::Project { project_root } => json!({
                "kind": "project", "project_root": project_root,
                "label": format!("Every Fonso in {project_root}"),
            }),
        };
        let computers = match self.deny.payload.computers() {
            DenyComputers::Fleet => json!("fleet"),
            DenyComputers::Listed(ids) => json!(ids),
        };
        let mut wire = json!({
            "id": self.id(),
            "module": MODULE,
            "holder": holder,
            "subject_label": format!("{}: {}", self.subject, self.action_label()),
            "scope": if row.resource().is_some() { "target_rule" } else { "action_rule" },
            "scope_label": self.sentence(fleet_label),
            "effect": "deny",
            "fleet": {
                "deny_id": self.deny.deny_id,
                "record_digest": self.deny.record_digest,
                "row_key": row.row_key(),
                "computers": computers,
            },
        });
        if let Some(agent_id) = self.agent_id() {
            wire["agent_id"] = json!(agent_id);
        }
        if let Some(signed_at_ms) = self.signed_at_ms {
            wire["granted_at_ms"] = json!(signed_at_ms);
        }
        if row.subject().kind == SubjectKind::Package {
            name_plugin(&mut wire, &row.subject().id, &self.subject);
        }
        wire
    }
}

/// Every row of the shared "Don't allow" that count here. With a Fonso, only those that stop it;
/// with a connection, only those about its plugin.
pub fn list_shared_denies(
    store: &PlexusStore,
    agent_id: Option<&str>,
    connection: Option<&str>,
    now: i64,
) -> Result<Vec<SharedDenyRow>, StoreError> {
    store.read_permission_rows(|conn| shared_denies_on_conn(store, conn, agent_id, connection, now))
}

pub(super) fn shared_denies_on_conn(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    connection: Option<&str>,
    now: i64,
) -> rusqlite::Result<Vec<SharedDenyRow>> {
    let mut package = None;
    if let Some(connection) = connection {
        package = fleet_denies::packages_on_conn(conn, super::RULE_OWNER, Some(connection))?
            .remove(connection);
        if package.is_none() {
            return Ok(Vec::new());
        }
    }
    let denies = fleet_denies::read_on_conn(conn, package.as_deref())?;
    if denies.is_empty() {
        return Ok(Vec::new());
    }
    let titles = plugin_titles_on_conn(conn)?;
    let times = store.fleet_deny_times_on_conn(conn, &denies, now);
    let mut rows = Vec::new();
    for deny in denies {
        for (index, row) in deny.payload.rows().iter().enumerate() {
            let about_plugin = package.as_ref().is_none_or(|package| {
                row.subject().kind == SubjectKind::Package && row.subject().id == *package
            });
            let stops_agent = match (row.holder(), agent_id) {
                (DenyHolder::Agent { agent_id }, Some(wanted)) => agent_id == wanted,
                // One for a project stops every Fonso here, because Plexus can't tell in
                // which project a call is made.
                _ => true,
            };
            if about_plugin && stops_agent {
                let subject = &row.subject().id;
                rows.push(SharedDenyRow {
                    index,
                    subject: titles.get(subject).unwrap_or(subject).clone(),
                    signed_at_ms: times.get(&deny.deny_id).copied(),
                    deny: deny.clone(),
                });
            }
        }
    }
    Ok(rows)
}

/// Why a shared permission on the page doesn't count yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeldBack {
    /// A removal could be missing here until this computer has caught up with the others.
    CatchingUp,
    /// It was given with a tap, and this computer asks for "Verify it's you".
    NeedsCheck,
}

impl HeldBack {
    /// A check is app state. Catching up also has text the person reads.
    pub(super) fn mark(self, row: &mut Value) -> Option<Say> {
        match self {
            Self::CatchingUp => Some(Phrase::RowCatchingUp.into()),
            Self::NeedsCheck => {
                row["waiting"] = json!({"reason": "needs_check"});
                None
            }
        }
    }
}

/// Each "Always allow" that counts here, with its record and the time when it was signed.
fn shared_allows_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<Vec<AllowRow>> {
    let allows = fleet_allows::permissions_on_conn(conn)?;
    if allows.is_empty() {
        return Ok(Vec::new());
    }
    let seen = store.seen_grants_on_conn(conn, now)?;
    let rows = allows.into_iter().map(|allow| {
        let grant = seen.get(&allow.grant_id);
        let fleet = FleetRow {
            grant_id: allow.grant_id.clone(),
            record_digest: allow.record_digest.clone(),
            row_key: allow.row_key.clone(),
            computers: grant.map_or_else(Vec::new, |grant| grant.computers.clone()),
        };
        let signed_at_ms = grant.map_or(0, |grant| {
            i64::try_from(grant.issued_at_ms).unwrap_or(i64::MAX)
        });
        (allow, fleet, signed_at_ms)
    });
    Ok(rows.collect())
}

type AllowRow = (SharedAllow, FleetRow, i64);

/// The same for those that are paused, and which "Don't allow" stops one all the same.
fn paused_allows_on_conn(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<(Vec<AllowRow>, BTreeMap<String, String>)> {
    let paused = catching_up_on_conn(conn, now)?.allows;
    let allows = paused.iter().map(|(allow, ..)| allow);
    let stopped = stopped_while_paused_on_conn(conn, super::RULE_OWNER, allows)?;
    Ok((paused, stopped))
}

/// The part of a rule's row that only a shared permission has.
pub(super) struct SharedRule {
    pub fleet: FleetRow,
    pub held_back: Option<HeldBack>,
    /// Known here only for one that is catching up.
    pub stopped_by: Option<String>,
}

/// The shared permissions for one tool in the form of rules of this computer, so that the pages
/// say the same words about both. The page of one connection has no place for a permission that
/// doesn't count yet, so those come only without a connection.
pub(super) fn tool_rules(
    store: &PlexusStore,
    connection: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
) -> Result<Vec<(TargetRule, SharedRule)>, StoreError> {
    store.read_permission_rows(|conn| {
        let connections = fleet_allows::connections_on_conn(conn)?;
        let allows = shared_allows_on_conn(store, conn, now)?;
        let awaits_book =
            !allows.is_empty() && crate::storage::fleet_guard::awaits_book_on_conn(conn)?;
        let (paused, mut stopped) = match connection {
            Some(_) => Default::default(),
            None => paused_allows_on_conn(conn, now)?,
        };
        let mut waiting = match needs_check {
            NeedsCheck::Listed => waiting_on_conn(conn, now)?.allows,
            NeedsCheck::LeftOut => Vec::new(),
        };
        // Another record can give the same already. There's nothing to confirm then.
        waiting.retain(|(allow, ..)| {
            let listed = allows.iter().chain(&paused);
            !listed
                .into_iter()
                .any(|(other, ..)| other.unasked.same_permission(&allow.unasked))
        });
        let paused = paused
            .into_iter()
            .map(|allow| (allow, Some(HeldBack::CatchingUp)));
        let waiting = waiting
            .into_iter()
            .map(|allow| (allow, Some(HeldBack::NeedsCheck)));
        Ok(allows
            .into_iter()
            .map(|allow| (allow, awaits_book.then_some(HeldBack::CatchingUp)))
            .chain(paused)
            .chain(waiting)
            .filter_map(|((allow, fleet, signed_at_ms), held_back)| {
                let What::Tool(tool) = &allow.unasked.what else {
                    return None;
                };
                let here = connections.get(&allow.unasked.package)?;
                if connection.is_some_and(|wanted| wanted != here) {
                    return None;
                }
                let rule = TargetRule {
                    rule_id: allow.id(),
                    connection_id: here.clone(),
                    rule: NewTargetRule {
                        holder: RuleHolder::Agent(allow.unasked.agent_id.clone()),
                        action: tool.clone(),
                        target: RuleTarget::Action,
                        effect: RuleEffect::Allow,
                        made_by: RuleOrigin::App,
                    },
                    created_at_ms: signed_at_ms,
                };
                let shared = SharedRule {
                    stopped_by: stopped.remove(&rule.rule_id),
                    fleet,
                    held_back,
                };
                Some((rule, shared))
            })
            .collect())
    })
}

/// A permission to send email from one account to one address or domain without asking.
pub struct SharedEmailRow {
    allow: SharedAllow,
    fleet: FleetRow,
    signed_at_ms: i64,
    /// The plugin's name for a person.
    subject: String,
    stopped_by: Option<String>,
    /// It doesn't count until this computer has caught up with the others.
    catching_up: bool,
}

impl SharedEmailRow {
    pub fn id(&self) -> String {
        self.allow.id()
    }

    pub fn agent_id(&self) -> &str {
        &self.allow.unasked.agent_id
    }

    /// The same sentence as for an email rule of this computer.
    pub fn scope_label(&self, fleet_label: Option<&str>) -> String {
        self.scope(fleet_label).english
    }

    fn scope(&self, fleet_label: Option<&str>) -> Say {
        let (account, to) =
            fleet_allows::email_parts(&self.allow).expect("only permissions for email are here");
        super::words::email_scope(self.agent_id(), fleet_label, account, to, RuleEffect::Allow)
    }

    /// The row as `permissions.list` sends it. It names no sign-in of this computer.
    pub fn to_wire(&self, fleet_label: Option<&str>) -> Value {
        let agent_id = self.agent_id();
        let holder = RuleHolder::Agent(agent_id.to_owned())
            .local_label(fleet_label)
            .expect("a Fonso of this computer has a label");
        let mut row = json!({
            "id": self.id(),
            "module": MODULE,
            "agent_id": agent_id,
            "holder": {"kind": "agent", "agent_id": agent_id, "label": holder},
            "scope": "email_send",
            "granted_at_ms": self.signed_at_ms,
            "fleet": self.fleet,
        });
        if let Some(id) = &self.stopped_by {
            row["stopped_by"] = json!(id);
        }
        let problem = self
            .catching_up
            .then(|| HeldBack::CatchingUp.mark(&mut row))
            .flatten();
        write_row_words(
            &mut row,
            Say::as_written(&self.subject),
            self.scope(fleet_label),
            problem,
        );
        name_plugin(&mut row, &self.allow.unasked.package, &self.subject);
        row
    }
}

/// The shared permissions to send email that count here or will once this computer has caught
/// up, or those of one Fonso.
pub fn list_shared_email(
    store: &PlexusStore,
    agent_id: Option<&str>,
    now: i64,
) -> Result<Vec<SharedEmailRow>, StoreError> {
    let mut stopped = store.stopped_email_rules(super::RULE_OWNER)?;
    store.read_permission_rows(|conn| {
        let allows = shared_allows_on_conn(store, conn, now)?;
        let awaits_book =
            !allows.is_empty() && crate::storage::fleet_guard::awaits_book_on_conn(conn)?;
        let (paused, stopped_too) = paused_allows_on_conn(conn, now)?;
        stopped.extend(stopped_too);
        let titles = plugin_titles_on_conn(conn)?;
        Ok(allows
            .into_iter()
            .map(|allow| (allow, awaits_book))
            .chain(paused.into_iter().map(|allow| (allow, true)))
            .filter(|((allow, ..), _)| {
                fleet_allows::email_parts(allow).is_some()
                    && agent_id.is_none_or(|wanted| allow.unasked.agent_id == wanted)
            })
            .map(|((allow, fleet, signed_at_ms), catching_up)| {
                let package = &allow.unasked.package;
                SharedEmailRow {
                    subject: titles.get(package).unwrap_or(package).clone(),
                    stopped_by: stopped.remove(&allow.id()),
                    allow,
                    fleet,
                    signed_at_ms,
                    catching_up,
                }
            })
            .collect())
    })
}

/// What a person reads for the account of a plugin.
pub(crate) fn account_name(plugin: &str, account: &str) -> String {
    format!("{plugin} ({account})")
}

/// The names of what signed rows are about: plugins, and accounts that are signed in with one.
fn names_of(
    subjects: BTreeSet<String>,
    titles: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    subjects
        .into_iter()
        .filter_map(|subject| {
            let name = match titles.get(&subject) {
                Some(title) => title.clone(),
                None => {
                    let (package, account) = subject.split_once(':')?;
                    account_name(titles.get(package)?, account)
                }
            };
            Some((subject, name))
        })
        .collect()
}

/// The same with the names of the plugins that are installed now.
pub(crate) fn subject_names_on_conn(
    conn: &Connection,
    subjects: BTreeSet<String>,
) -> rusqlite::Result<BTreeMap<String, String>> {
    Ok(names_of(subjects, &plugin_titles_on_conn(conn)?))
}

/// The names of the installed plugins that a signed record can speak about, by package.
pub(crate) fn plugin_titles_on_conn(
    conn: &Connection,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let plugins = catalog_plugins_on_conn(conn)?;
    Ok(plugins
        .into_iter()
        .map(|(install, title)| (install.package, title))
        .collect())
}

/// The plugins from the Catalog that are installed, each with its name for a person.
fn catalog_plugins_on_conn(conn: &Connection) -> rusqlite::Result<Vec<(Install, String)>> {
    let mut plugins = Vec::new();
    for install in installs_on_conn(conn)? {
        if is_local_plugin(&install.package) {
            continue;
        }
        let title = match &install.capability_title {
            Some(title) => Some(title.clone()),
            None => installed_manifest(conn, &install)
                .ok()
                .map(|manifest| manifest.name),
        };
        plugins.extend(title.map(|title| (install, title)));
    }
    Ok(plugins)
}

/// Say which plugin a row is about, so that an app can show its logo. `package` is the full name
/// from the Catalog: another publisher's plugin may be called the same, and must not come with a
/// known service's logo. A server that somebody added by hand has no logo in the Catalog.
pub(super) fn name_plugin(row: &mut Value, package: &str, name: &str) {
    if !is_local_plugin(package) {
        row["plugin"] = json!({"id": package, "name": name});
    }
}

/// The plugin behind each connection, for the rows of this computer's rules.
pub struct ConnectionPlugins(BTreeMap<String, (String, String)>);

impl ConnectionPlugins {
    pub fn read(store: &PlexusStore) -> Result<Self, StoreError> {
        store.read_permission_rows(|conn| {
            let plugins = catalog_plugins_on_conn(conn)?.into_iter();
            Ok(Self(
                plugins
                    .map(|(install, name)| (install.connection_id, (install.package, name)))
                    .collect(),
            ))
        })
    }

    pub fn name_on(&self, row: &mut Value, connection_id: &str) {
        if let Some((package, name)) = self.0.get(connection_id) {
            name_plugin(row, package, name);
        }
    }
}

/// The signed record behind a shared row, with names for the plugins and accounts in it.
pub struct SignedRow {
    /// Byte for byte as it was delivered.
    pub container: Vec<u8>,
    pub subject_names: BTreeMap<String, String>,
}

/// What a device needs in order to sign the same permission again, or to lift a "Don't allow".
/// `None` for an unknown row, a row without a record, and a record that nobody could check yet.
///
/// One that waits for the person's check has it, too: to confirm it, the device signs the same
/// permission once more, as a new record that takes its place.
pub fn signed_row(
    store: &PlexusStore,
    id: &str,
    now: i64,
) -> Result<Option<SignedRow>, StoreError> {
    let (record_id, denied) = match RowKind::of(id) {
        RowKind::SharedDeny => {
            let rows = list_shared_denies(store, None, None, now)?;
            let Some(row) = rows.into_iter().find(|row| row.id() == id) else {
                return Ok(None);
            };
            (row.deny.deny_id.clone(), Some(row.deny))
        }
        RowKind::SharedAllow => {
            let allow = store.read_permission_rows(|conn| {
                let mut not_yet = catching_up_on_conn(conn, now)?.allows;
                not_yet.extend(waiting_on_conn(conn, now)?.allows);
                Ok(fleet_allows::read_on_conn(conn)?
                    .into_iter()
                    .chain(not_yet.into_iter().map(|(allow, ..)| allow))
                    .find(|allow| allow.id() == id))
            })?;
            let Some(allow) = allow else {
                return Ok(None);
            };
            (allow.grant_id, None)
        }
        RowKind::Grants => {
            let fleet = super::list_with(store, None, NeedsCheck::Listed, now)?
                .into_iter()
                .find(|row| row.id() == id)
                .and_then(|row| match row {
                    ListedRow::PluginAccess(row) => row.fleet,
                    _ => None,
                });
            let Some(fleet) = fleet else {
                return Ok(None);
            };
            (fleet.grant_id, None)
        }
        RowKind::Rule(_) | RowKind::Paired | RowKind::Unknown => return Ok(None),
    };
    store.read_permission_rows(|conn| {
        let Some(container) = store.fleet_container_on_conn(conn, &record_id, now)? else {
            return Ok(None);
        };
        let subjects: BTreeSet<String> = match denied {
            Some(deny) => deny
                .payload
                .rows()
                .iter()
                .map(|row| row.subject().id.clone())
                .collect(),
            None => SignedGrant::read(&container)
                .into_iter()
                .flat_map(|grant| grant.subjects)
                .collect(),
        };
        Ok(Some(SignedRow {
            container,
            subject_names: subject_names_on_conn(conn, subjects)?,
        }))
    })
}
