//! Shared "Don't allow" rows of the pages, and the signed record behind a shared row.
//!
//! The rows come from the same table that the check of a call reads. Plexus can show one but not
//! remove it: only a lift that one of the person's devices signs ends it.

use std::collections::BTreeMap;

use cortexkit_fleet_guard::cingulate_grant::{
    render_deny, DenyComputers, DenyHolder, DenyRow, Name, Names, Resource, ResourceKind,
    SubjectKind,
};
use cortexkit_store::StoreError;
use rusqlite::Connection;
use serde_json::{json, Value};

use super::{joined, uppercase_first, ListedRow, MODULE, RULE_ALL_ACTIONS};
use crate::fleet_guard::SignedGrant;
use crate::manifest::TargetKind;
use crate::storage::catalog_plugins::{installed_manifest, installs_on_conn, is_local_plugin};
use crate::storage::fleet_denies::{self, is_shared_deny, SharedDeny};
use crate::storage::target_rules::RuleHolder;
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
            None => uppercase_first(RULE_ALL_ACTIONS),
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
    store.read_permission_rows(|conn| {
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
    })
}

/// The names of the installed plugins that a signed record can speak about, by package.
fn plugin_titles_on_conn(conn: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut titles = BTreeMap::new();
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
        titles.extend(title.map(|title| (install.package, title)));
    }
    Ok(titles)
}

/// The signed record behind a shared row, with names for the plugins in it.
pub struct SignedRow {
    /// Byte for byte as it was delivered.
    pub container: Vec<u8>,
    pub subject_names: BTreeMap<String, String>,
}

/// What a device needs in order to sign the same permission again, or to lift a "Don't allow".
/// `None` for an unknown row, a row without a record, and a record that nobody could check yet.
pub fn signed_row(
    store: &PlexusStore,
    id: &str,
    now: i64,
) -> Result<Option<SignedRow>, StoreError> {
    let (record_id, denied) = if is_shared_deny(id) {
        let rows = list_shared_denies(store, None, None, now)?;
        let Some(row) = rows.into_iter().find(|row| row.id() == id) else {
            return Ok(None);
        };
        (row.deny.deny_id.clone(), Some(row.deny))
    } else {
        let fleet = super::list(store, None, now)?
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
    };
    store.read_permission_rows(|conn| {
        let Some(container) = store.fleet_container_on_conn(conn, &record_id, now)? else {
            return Ok(None);
        };
        let packages: Vec<String> = match denied {
            Some(deny) => deny
                .payload
                .rows()
                .iter()
                .map(|row| row.subject().id.clone())
                .collect(),
            None => SignedGrant::read(&container)
                .into_iter()
                .flat_map(|grant| grant.pairs)
                .map(|(_, package)| package)
                .collect(),
        };
        let mut subject_names = plugin_titles_on_conn(conn)?;
        subject_names.retain(|package, _| packages.contains(package));
        Ok(Some(SignedRow {
            container,
            subject_names,
        }))
    })
}
