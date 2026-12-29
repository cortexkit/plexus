//! `permissions/v1`: revocable grants and standing rules, shaped as rows on
//! the operator's permissions page.
//!
//! Module rows cover only web and code search. GitHub bot carrier grants
//! stay off the page: revoking one would break bot access for every agent,
//! whose own grants are listed separately. Other module grants, grants to the
//! local operator's `direct` route or the wildcard `*` principal, and policies
//! (allow, ask_first, block) are not listed.
//!
//! The page shows capabilities, not grant rows. An agent's grants on one bot
//! connection fold into at most three rows, the same for every bot and
//! independent of when each grant was minted:
//!
//! | `scope` token | Grants in the row |
//! |---|---|
//! | `github_bot_speak` | every selector except `create_issue` and `create_pull_request`: comment, edit comment, review, react, edit, close, reopen, assignees, labels, and the reads they depend on |
//! | `github_bot_open_issues` | `create_issue` |
//! | `github_bot_open_pull_requests` | `create_pull_request` |
//! | `plugin_access` | Basal invoke grants for one agent on an installed plugin connection with a live Basal module invoke grant |
//!
//! Module search grants fold across connections into one `web_search` and
//! one `code_search` row per module. A bot selector plexus does not know yet
//! lands in the speak row. A row exists only while at least one of its grants
//! is live.
//!
//! A grant whose selectors span more than one row (`*`, or a list naming
//! `create_issue` beside a comment action) is in every row it touches.
//! Revoking any of those rows removes the whole grant: one grant row cannot
//! be split, and leaving it live would keep authority the operator asked to
//! end.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use cortexkit_store::StoreError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use cortexkit_fleet_guard::Scope;

use crate::card_words::{Names, Phrase, Say, Thing};
use crate::storage::catalog_plugins::{
    Install, PluginPairChange, OWNER as PLUGIN_OWNER, PLUGIN_CARRIER,
};
use crate::storage::fleet_guard::catching_up::{catching_up_on_conn, waiting_on_conn};
use crate::storage::fleet_guard::{FleetRevokeRef, FleetRow};
use crate::storage::permissions_store::{LiveAgentGrant, LiveModuleGrant};
use crate::storage::target_rules::{
    RevokeRuleOutcome, RuleEffect, RuleHolder, RuleOrigin, RuleTarget, TargetRule,
};
use crate::storage::{AuditActor, AuditRecord, PlexusStore, CATALOG_PRINCIPAL};
use crate::text::bounded_label;

mod history;
mod row_kind;
mod shared;
#[cfg(any(test, feature = "test-support"))]
pub mod word_samples;
mod words;
pub(crate) use history::{
    added_rule_row, added_shared_deny_row, connection_removal_rows, grant_removal_rows,
    plugin_grant_removal_rows, ListedBefore,
};
pub use history::{email_rule_row, email_rule_scope_label};
pub use row_kind::{LocalRule, RowKind};
pub(crate) use shared::{account_name, plugin_titles_on_conn, subject_names_on_conn};
pub use shared::{
    list_shared_denies, list_shared_email, signed_row, ConnectionPlugins, SharedDenyRow,
    SharedEmailRow, SignedRow, LIFT_REQUIRED, LIFT_REQUIRED_MESSAGE,
};
use shared::{name_plugin, HeldBack, SharedRule};
pub use words::limit_list_words;
use words::without_words_if;
pub(crate) use words::write_row_words;
pub(crate) use words::{paired_search_words, paired_service_words};

/// The capability a module declares to serve `permissions.list` and
/// `permissions.revoke`.
pub const CAPABILITY: &str = "permissions/v1";
pub const LIST_METHOD: &str = "permissions.list";
pub const REVOKE_METHOD: &str = "permissions.revoke";
/// Reads the signed record behind a shared row.
pub const RECORD_METHOD: &str = "permissions.record";
/// What Approvals declares when its apps can show a shared "Don't allow" and have it lifted, and
/// can have a permission confirmed that was given with a tap.
pub const SIGNING_CAPABILITY: &str = "permissions-sign/v1";
/// The module id rows carry, so the page can address a revoke back here.
const MODULE: &str = "plexus";
// Cingulate serves the same operator inventory as the local direct route.
pub(crate) const RULE_OWNER: &str = "direct";

/// The selectors with a row of their own. Every other selector is speech.
const CREATE_ISSUE: &str = "create_issue";
const CREATE_PULL_REQUEST: &str = "create_pull_request";
const PLUGIN_ACCESS_SCOPE: &str = "plugin_access";
/// Names the service on a row that isn't about a plugin, so that an app can show its logo.
const GITHUB_SERVICE: &str = "github";

/// One of the three rows a bot connection can have for an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    Speak,
    OpenIssues,
    OpenPullRequests,
}

impl Capability {
    pub const ALL: [Capability; 3] = [
        Capability::Speak,
        Capability::OpenIssues,
        Capability::OpenPullRequests,
    ];

    /// The row's `scope` token.
    pub fn scope(self) -> &'static str {
        match self {
            Capability::Speak => "github_bot_speak",
            Capability::OpenIssues => "github_bot_open_issues",
            Capability::OpenPullRequests => "github_bot_open_pull_requests",
        }
    }

    /// The rows one selector puts its grant in. `*` names every action, so
    /// it is in all three.
    fn of_selector(selector: &str) -> &'static [Capability] {
        match selector {
            "*" => &Capability::ALL,
            CREATE_ISSUE => &[Capability::OpenIssues],
            CREATE_PULL_REQUEST => &[Capability::OpenPullRequests],
            _ => &[Capability::Speak],
        }
    }

    /// The rows a grant is in. A grant with no selectors authorizes nothing,
    /// but it is still live authority on record, so it is shown (and can be
    /// revoked) with speech rather than hidden.
    fn of_grant(selectors: &[String]) -> Vec<Capability> {
        let mut rows: Vec<Capability> = selectors
            .iter()
            .flat_map(|selector| Capability::of_selector(selector).iter().copied())
            .collect();
        if rows.is_empty() {
            rows.push(Capability::Speak);
        }
        rows.sort();
        rows.dedup();
        rows
    }
}

/// The opaque row id: a hash of the agent, the connection and the
/// capability. It is derived, not stored, so the same row has the same id on
/// every list for as long as any of its grants is live, however many of its
/// grants come and go.
pub fn row_id(agent_id: &str, connection_id: &str, capability: Capability) -> String {
    agent_row_id(agent_id, connection_id, capability.scope())
}

fn agent_row_id(agent_id: &str, connection_id: &str, scope: &str) -> String {
    hashed_row_id(&[CAPABILITY, agent_id, connection_id, scope])
}

fn hashed_row_id(parts: &[&str]) -> String {
    // Not `jcs::sha256_hex`: the parts are hashed length-prefixed as a stream,
    // and the id keeps only the first 24 hex characters.
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    format!("plx_{}", &hex::encode(hasher.finalize())[..24])
}

/// A grant held by a row, as the store keys it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HeldGrant {
    pub principal: String,
    pub grant_id: String,
    pub connection_id: String,
}

const GITHUB_BOT_DEFAULT_SCOPE: &str = "github_bot_default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubBotDefaultRow {
    id: String,
    login: String,
    created_at_ms: i64,
    grant: HeldGrant,
}

/// One row on the permissions page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRow {
    pub id: String,
    pub agent_id: String,
    pub connection_id: String,
    pub capability: Capability,
    pub bot_login: Option<String>,
    pub repositories: Vec<String>,
    /// The newest `created_at_ms` among the row's grants.
    pub granted_at_ms: i64,
    /// The last expiry among the row's grants; `None` if any never expires.
    pub expires_at_ms: Option<i64>,
    pub grants: Vec<HeldGrant>,
}

/// Fold live agent grants into page rows, sorted by agent, connection and
/// capability so the list is byte-stable between reads.
pub fn rows(grants: &[LiveAgentGrant]) -> Vec<PermissionRow> {
    let mut rows: BTreeMap<(String, String, Capability), PermissionRow> = BTreeMap::new();
    for grant in grants {
        for capability in Capability::of_grant(&grant.action_selectors) {
            let key = (
                grant.agent_id.clone(),
                grant.connection_id.clone(),
                capability,
            );
            let row = rows.entry(key).or_insert_with(|| PermissionRow {
                id: row_id(&grant.agent_id, &grant.connection_id, capability),
                agent_id: grant.agent_id.clone(),
                connection_id: grant.connection_id.clone(),
                capability,
                bot_login: None,
                repositories: Vec::new(),
                granted_at_ms: grant.created_at_ms,
                expires_at_ms: grant.expires_at,
                grants: Vec::new(),
            });
            if row.bot_login.is_none() {
                row.bot_login.clone_from(&grant.bot_login);
                row.repositories.clone_from(&grant.repositories);
            }
            row.granted_at_ms = row.granted_at_ms.max(grant.created_at_ms);
            row.expires_at_ms = match (row.expires_at_ms, grant.expires_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                _ => None,
            };
            row.grants.push(HeldGrant {
                principal: grant.principal.clone(),
                grant_id: grant.grant_id.clone(),
                connection_id: grant.connection_id.clone(),
            });
        }
    }
    rows.into_values().collect()
}

/// Search capabilities are folded across all providers a module can invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SearchCapability {
    Web,
    Code,
}

impl SearchCapability {
    fn scope(self) -> &'static str {
        match self {
            Self::Web => "web_search",
            Self::Code => "code_search",
        }
    }

    fn for_connection(grant: &LiveModuleGrant) -> Option<Self> {
        if !crate::web_search::connection_status_can_search(&grant.status) {
            return None;
        }
        if crate::web_search::providers::PROVIDER_NAMES
            .iter()
            .any(|provider| provider.app_key == grant.app_key)
        {
            Some(Self::Web)
        } else if grant.app_key == crate::code_search::BACKEND {
            Some(Self::Code)
        } else {
            None
        }
    }
}

/// Module ids use their own hash domain, independent of provider connections
/// and disjoint from the four-part agent row identity.
pub fn module_row_id(module_id: &str, capability: SearchCapability) -> String {
    hashed_row_id(&[CAPABILITY, "module", module_id, capability.scope(), "v1"])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSearchRow {
    pub id: String,
    pub module_id: String,
    pub capability: SearchCapability,
    pub granted_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub grants: Vec<HeldGrant>,
}

fn module_rows(grants: &[LiveModuleGrant]) -> Vec<ModuleSearchRow> {
    let mut rows = BTreeMap::new();
    for grant in grants {
        let Some(capability) = SearchCapability::for_connection(grant) else {
            continue;
        };
        let row = rows
            .entry((grant.module_id.clone(), capability))
            .or_insert_with(|| ModuleSearchRow {
                id: module_row_id(&grant.module_id, capability),
                module_id: grant.module_id.clone(),
                capability,
                granted_at_ms: grant.created_at_ms,
                expires_at_ms: grant.expires_at,
                grants: Vec::new(),
            });
        row.granted_at_ms = row.granted_at_ms.max(grant.created_at_ms);
        row.expires_at_ms = match (row.expires_at_ms, grant.expires_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        row.grants.push(HeldGrant {
            principal: grant.principal.clone(),
            grant_id: grant.grant_id.clone(),
            connection_id: grant.connection_id.clone(),
        });
    }
    rows.into_values().collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginAccessRow {
    id: String,
    agent_id: String,
    package: String,
    connection_id: String,
    title: String,
    granted_at_ms: i64,
    expires_at_ms: Option<i64>,
    /// The permission for several computers that this row comes from.
    fleet: Option<FleetRow>,
    /// Why it doesn't count yet. No grant stands for it then.
    held_back: Option<HeldBack>,
}

impl PluginAccessRow {
    fn to_wire(&self) -> Value {
        let mut wire = json!({
            "id": self.id,
            "agent_id": self.agent_id,
            "holder": {"kind": "agent", "agent_id": self.agent_id},
            "module": MODULE,
            "scope": PLUGIN_ACCESS_SCOPE,
            "granted_at_ms": self.granted_at_ms,
        });
        if let Some(expires_at_ms) = self.expires_at_ms {
            wire["expires_at_ms"] = json!(expires_at_ms);
        }
        if let Some(fleet) = &self.fleet {
            wire["fleet"] = json!(fleet);
        }
        let problem = self
            .held_back
            .and_then(|held_back| held_back.mark(&mut wire));
        write_row_words(
            &mut wire,
            Say::as_written(&self.title),
            Phrase::RowCanUsePlugin {
                plugin: Thing::new(&self.package, &self.title),
            }
            .into(),
            problem,
        );
        name_plugin(&mut wire, &self.package, &self.title);
        wire
    }
}

fn plugin_rows(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent_grants: Vec<LiveAgentGrant>,
    module_grants: &[LiveModuleGrant],
    installs: &BTreeMap<String, Install>,
) -> rusqlite::Result<Vec<PluginAccessRow>> {
    let carriers: BTreeSet<_> = module_grants
        .iter()
        .filter(|grant| {
            grant.principal == PLUGIN_OWNER
                && PLUGIN_CARRIER.strip_prefix("reserved:") == Some(grant.module_id.as_str())
        })
        .map(|grant| grant.connection_id.as_str())
        .collect();
    let mut titles = BTreeMap::new();
    let mut rows = BTreeMap::new();
    for grant in agent_grants {
        if !carriers.contains(grant.connection_id.as_str())
            || store.catalog_plugin_awaiting_recovery(&grant.connection_id)
        {
            continue;
        }
        // The legacy agent view does not carry the authority kind or grantee.
        if !PlexusStore::grant_by_id_on(
            conn,
            &grant.principal,
            &grant.grant_id,
            crate::storage::now_ms(),
        )?
        .is_some_and(|record| {
            record.connection_id == grant.connection_id
                && record.grantee_principal == PLUGIN_CARRIER
                && record.authority_kind == "invoke"
        }) {
            continue;
        }
        let install = &installs[&grant.connection_id];
        let title = match titles.entry(install.connection_id.as_str()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let title = match &install.capability_title {
                    Some(title) => title.clone(),
                    None => {
                        crate::storage::catalog_plugins::installed_manifest(conn, install)?.name
                    }
                };
                entry.insert(title)
            }
        };
        let row = rows
            .entry((grant.agent_id.clone(), grant.connection_id.clone()))
            .or_insert_with(|| PluginAccessRow {
                id: agent_row_id(&grant.agent_id, &grant.connection_id, PLUGIN_ACCESS_SCOPE),
                agent_id: grant.agent_id,
                package: install.package.clone(),
                connection_id: grant.connection_id,
                title: title.clone(),
                granted_at_ms: grant.created_at_ms,
                expires_at_ms: grant.expires_at,
                fleet: None,
                held_back: None,
            });
        row.granted_at_ms = row.granted_at_ms.max(grant.created_at_ms);
        row.expires_at_ms = match (row.expires_at_ms, grant.expires_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
    }
    Ok(rows
        .into_values()
        .filter(|row| !store.catalog_plugin_awaiting_recovery(&row.connection_id))
        .collect())
}

/// A page row held by an agent or a module; only agent rows name an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListedRow {
    Agent(PermissionRow),
    PluginAccess(PluginAccessRow),
    Module(ModuleSearchRow),
    Label(String, crate::storage::labels::LabelGrant),
    GithubBotDefault(GithubBotDefaultRow),
}

impl ListedRow {
    pub(crate) fn granted_at_ms(&self) -> i64 {
        match self {
            Self::Agent(row) => row.granted_at_ms,
            Self::PluginAccess(row) => row.granted_at_ms,
            Self::Module(row) => row.granted_at_ms,
            Self::Label(_, row) => row.created_at_ms,
            Self::GithubBotDefault(row) => row.created_at_ms,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Agent(row) => &row.id,
            Self::PluginAccess(row) => &row.id,
            Self::Module(row) => &row.id,
            Self::Label(id, _) => id,
            Self::GithubBotDefault(row) => &row.id,
        }
    }

    fn grants(&self) -> &[HeldGrant] {
        match self {
            Self::Agent(row) => &row.grants,
            Self::Module(row) => &row.grants,
            Self::GithubBotDefault(row) => std::slice::from_ref(&row.grant),
            Self::PluginAccess(_) | Self::Label(..) => &[],
        }
    }

    fn agent_sort_key(&self) -> Option<(&str, &str)> {
        match self {
            Self::Agent(row) => Some((&row.agent_id, &row.connection_id)),
            Self::PluginAccess(row) => Some((&row.agent_id, &row.connection_id)),
            Self::Module(_) | Self::Label(..) | Self::GithubBotDefault(_) => None,
        }
    }

    pub fn to_wire(&self) -> Value {
        let row = match self {
            Self::Agent(row) => return row.to_wire(),
            Self::PluginAccess(row) => return row.to_wire(),
            Self::Module(row) => row,
            Self::GithubBotDefault(row) => {
                let mut wire = json!({
                    "id": row.id,
                    "holder": {"kind": "module", "module_id": "basal"},
                    "module": MODULE,
                    "scope": GITHUB_BOT_DEFAULT_SCOPE,
                    "service": GITHUB_SERVICE,
                    "granted_at_ms": row.created_at_ms,
                });
                write_row_words(
                    &mut wire,
                    Say::as_written(&row.login),
                    Phrase::RowBotDefault {
                        bot: row.login.clone(),
                    }
                    .into(),
                    None,
                );
                return wire;
            }
            Self::Label(id, grant) => {
                let actions = grant.action_selectors.len() as u64;
                let connections = grant.connection_count as u64;
                let scope = match grant.authority_kind.as_str() {
                    "invoke" => Phrase::RowLabelUse {
                        actions,
                        connections,
                    },
                    "poll" => Phrase::RowLabelCheck { connections },
                    "events_consume" => Phrase::RowLabelEvents { connections },
                    _ => unreachable!("label grants have a checked authority kind"),
                };
                let mut wire = json!({
                    "id": id,
                    "holder": {"kind":"module", "module_id":grant.module_id()},
                    "module": MODULE,
                    "scope": format!("label_{}", grant.authority_kind),
                    "granted_at_ms": grant.created_at_ms,
                });
                if let Some(expires_at) = grant.expires_at {
                    wire["expires_at_ms"] = json!(expires_at);
                }
                write_row_words(
                    &mut wire,
                    Phrase::RowConnections {
                        label: grant.label.clone(),
                    }
                    .into(),
                    scope.into(),
                    None,
                );
                return wire;
            }
        };
        let (subject, scope) = match row.capability {
            SearchCapability::Web => (Phrase::RowWebSearch, Phrase::RowCanSearchWeb),
            SearchCapability::Code => (Phrase::RowCodeSearch, Phrase::RowCanSearchCode),
        };
        let mut wire = json!({
            "id": row.id,
            "holder": {"kind": "module", "module_id": row.module_id},
            "module": MODULE,
            "scope": row.capability.scope(),
            "granted_at_ms": row.granted_at_ms,
        });
        if let Some(expires_at_ms) = row.expires_at_ms {
            wire["expires_at_ms"] = json!(expires_at_ms);
        }
        write_row_words(&mut wire, subject.into(), scope.into(), None);
        wire
    }
}

/// "a", "a and b", "a, b and c".
pub(crate) fn joined(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

impl PermissionRow {
    fn phrases(&self) -> (Phrase, Phrase) {
        // Agent grants are minted only on GitHub App handle connections. A
        // handle removed while its grants stay live has no login left to show.
        let bot = self
            .bot_login
            .clone()
            .unwrap_or_else(|| "an unknown GitHub bot".into());
        let repositories = Names::all(self.repositories.clone());
        let heading_bot = bot.clone();
        match (self.capability, self.repositories.is_empty()) {
            (Capability::Speak, true) => (
                Phrase::RowBotSpeakHeading { bot: heading_bot },
                Phrase::RowBotSpeak { bot },
            ),
            (Capability::Speak, false) => (
                Phrase::RowBotSpeakOnHeading {
                    bot: heading_bot,
                    repositories: repositories.clone(),
                },
                Phrase::RowBotSpeakOn { bot, repositories },
            ),
            (Capability::OpenIssues, true) => (
                Phrase::RowBotIssuesHeading { bot: heading_bot },
                Phrase::RowBotIssues { bot },
            ),
            (Capability::OpenIssues, false) => (
                Phrase::RowBotIssuesHeading { bot: heading_bot },
                Phrase::RowBotIssuesOn { bot, repositories },
            ),
            (Capability::OpenPullRequests, true) => (
                Phrase::RowBotPullRequestsHeading { bot: heading_bot },
                Phrase::RowBotPullRequests { bot },
            ),
            (Capability::OpenPullRequests, false) => (
                Phrase::RowBotPullRequestsHeading { bot: heading_bot },
                Phrase::RowBotPullRequestsOn { bot, repositories },
            ),
        }
    }

    /// The row as `permissions.list` sends it.
    pub fn to_wire(&self) -> Value {
        let mut row = json!({
            "id": self.id,
            "agent_id": self.agent_id,
            "holder": {"kind": "agent", "agent_id": self.agent_id},
            "module": MODULE,
            "scope": self.capability.scope(),
            "service": GITHUB_SERVICE,
            "granted_at_ms": self.granted_at_ms,
        });
        if let Some(expires_at_ms) = self.expires_at_ms {
            row["expires_at_ms"] = json!(expires_at_ms);
        }
        let (subject, scope) = self.phrases();
        write_row_words(
            &mut row,
            subject.into(),
            without_words_if(scope.into(), self.bot_login.is_none()),
            None,
        );
        row
    }
}

/// The permissions-page rows built from grants that are live at `now`, and
/// access that a signed permission gives again once this computer has caught
/// up with the person's other computers.
/// An agent filter excludes module rows. A live grant is one still in
/// `grants` (not revoked) whose expiry, if it has one, is after `now`.
pub fn list(
    store: &PlexusStore,
    agent_id: Option<&str>,
    now: i64,
) -> Result<Vec<ListedRow>, StoreError> {
    list_with(store, agent_id, NeedsCheck::LeftOut, now)
}

/// What a list does with permissions that were given with a tap and wait for the person's check
/// on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeedsCheck {
    Listed,
    LeftOut,
}

/// The same as [`list`], with a say about those.
pub fn list_with(
    store: &PlexusStore,
    agent_id: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
) -> Result<Vec<ListedRow>, StoreError> {
    store.read_permission_rows(|conn| list_with_on_conn(store, conn, agent_id, needs_check, now))
}

pub(crate) fn list_with_on_conn(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
) -> rusqlite::Result<Vec<ListedRow>> {
    let mut rows = list_on_conn(store, conn, agent_id, now)?;
    add_access_held_back_on_conn(store, conn, agent_id, needs_check, now, &mut rows)?;
    if !rows
        .iter()
        .any(|row| matches!(row, ListedRow::PluginAccess(_)))
    {
        return Ok(rows);
    }
    let mut shared = store.fleet_rows_on_conn(conn, now)?;
    let awaits_book = !shared.is_empty() && crate::storage::fleet_guard::awaits_book_on_conn(conn)?;
    for row in &mut rows {
        if let ListedRow::PluginAccess(row) = row {
            if row.held_back.is_some() {
                continue;
            }
            row.fleet = shared.remove(&(row.agent_id.clone(), row.package.clone()));
            if awaits_book && row.fleet.is_some() {
                row.held_back = Some(HeldBack::CatchingUp);
            }
        }
    }
    Ok(rows)
}

pub(crate) fn plugin_off_row_on_conn(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent: &str,
    install: &Install,
    now: i64,
) -> rusqlite::Result<Option<(Value, bool)>> {
    let signed_at = store.plugin_access_signed_at_on_conn(conn, agent, &install.package, now)?;
    let id = agent_row_id(agent, &install.connection_id, PLUGIN_ACCESS_SCOPE);
    let matching = list_with_on_conn(store, conn, Some(agent), NeedsCheck::Listed, now)?
        .into_iter()
        .find(|row| row.id() == id);
    if let Some(row) = matching {
        return Ok(Some((row.to_wire(), signed_at.is_some())));
    }
    let Some(granted_at_ms) = signed_at else {
        return Ok(None);
    };
    let row = plugin_access_row_on_conn(conn, agent, install, granted_at_ms)?;
    Ok(Some((row, true)))
}

/// The row of access that a person gave on this computer, without an end. It is
/// made here and not read from the list, because the list leaves a plugin out
/// while its grants are being written.
pub(crate) fn plugin_access_row_on_conn(
    conn: &rusqlite::Connection,
    agent: &str,
    install: &Install,
    granted_at_ms: i64,
) -> rusqlite::Result<Value> {
    let title = match &install.capability_title {
        Some(title) => title.clone(),
        None => crate::storage::catalog_plugins::installed_manifest(conn, install)?.name,
    };
    Ok(PluginAccessRow {
        id: agent_row_id(agent, &install.connection_id, PLUGIN_ACCESS_SCOPE),
        agent_id: agent.to_owned(),
        package: install.package.clone(),
        connection_id: install.connection_id.clone(),
        title,
        granted_at_ms,
        expires_at_ms: None,
        fleet: None,
        held_back: None,
    }
    .to_wire())
}

/// Add the access that doesn't count until this computer has caught up with the others, or until
/// the person has confirmed it here, each at the place that it has once it counts. A Fonso that
/// has the plugin all the same, for example because a person gave it here meanwhile, keeps the
/// row for that.
fn add_access_held_back_on_conn(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
    rows: &mut Vec<ListedRow>,
) -> rusqlite::Result<()> {
    let paused = catching_up_on_conn(conn, now)?.access;
    let waiting = match needs_check {
        NeedsCheck::Listed => waiting_on_conn(conn, now)?.access,
        NeedsCheck::LeftOut => Vec::new(),
    };
    if paused.is_empty() && waiting.is_empty() {
        return Ok(());
    }
    let paused = paused.into_iter().map(|row| (row, HeldBack::CatchingUp));
    let waiting = waiting.into_iter().map(|row| (row, HeldBack::NeedsCheck));
    let connections = crate::storage::fleet_allows::connections_on_conn(conn)?;
    let titles = plugin_titles_on_conn(conn)?;
    let of_modules = rows
        .iter()
        .position(|row| row.agent_sort_key().is_none())
        .unwrap_or(rows.len());
    let modules = rows.split_off(of_modules);
    for (access, held_back) in paused.chain(waiting) {
        let Some((connection, title)) = connections
            .get(&access.package)
            .zip(titles.get(&access.package))
        else {
            continue;
        };
        let id = agent_row_id(&access.agent_id, connection, PLUGIN_ACCESS_SCOPE);
        if agent_id.is_some_and(|wanted| wanted != access.agent_id)
            || store.catalog_plugin_awaiting_recovery(connection)
            || rows.iter().any(|row| row.id() == id)
        {
            continue;
        }
        rows.push(ListedRow::PluginAccess(PluginAccessRow {
            id,
            agent_id: access.agent_id,
            package: access.package,
            connection_id: connection.clone(),
            title: title.clone(),
            granted_at_ms: access.granted_at_ms,
            expires_at_ms: None,
            fleet: Some(access.fleet),
            held_back: Some(held_back),
        }));
    }
    rows.sort_by(|a, b| a.agent_sort_key().cmp(&b.agent_sort_key()));
    rows.extend(modules);
    Ok(())
}

/// The revocable plugin row ids for one agent, keyed by connection id.
pub(crate) fn plugin_permission_ids_on_conn(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent_id: &str,
    now: i64,
) -> rusqlite::Result<BTreeMap<String, String>> {
    Ok(list_on_conn(store, conn, Some(agent_id), now)?
        .into_iter()
        .filter_map(|row| match row {
            ListedRow::PluginAccess(row) => Some((row.connection_id, row.id)),
            _ => None,
        })
        .collect())
}

pub(crate) fn list_on_conn(
    store: &PlexusStore,
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    now: i64,
) -> rusqlite::Result<Vec<ListedRow>> {
    let agent_grants = PlexusStore::live_agent_grants_on(conn, agent_id, now)?;
    let installs: BTreeMap<_, _> = crate::storage::catalog_plugins::installs_on_conn(conn)?
        .into_iter()
        .map(|install| (install.connection_id.clone(), install))
        .collect();
    let (plugin, legacy): (Vec<_>, Vec<_>) = agent_grants.into_iter().partition(|grant| {
        grant.principal == PLUGIN_OWNER && installs.contains_key(&grant.connection_id)
    });
    let module_grants = if agent_id.is_none() || !plugin.is_empty() {
        PlexusStore::live_module_grants_on(conn, now)?
    } else {
        Vec::new()
    };
    // The vault lists what a Fonso's GitHub bot may do itself, one row per
    // repository. The grants kept here only follow it, and a second row for the
    // same thing would mislead.
    let mut listed: Vec<_> = if crate::storage::github_bot_grants::view_was_seen(conn)? {
        Vec::new()
    } else {
        rows(&legacy).into_iter().map(ListedRow::Agent).collect()
    };
    if !plugin.is_empty() {
        listed.extend(
            plugin_rows(store, conn, plugin, &module_grants, &installs)?
                .into_iter()
                .map(ListedRow::PluginAccess),
        );
        listed.sort_by(|a, b| a.agent_sort_key().cmp(&b.agent_sort_key()));
    }
    if agent_id.is_none() {
        let module_grants = module_grants
            .into_iter()
            .filter(|grant| {
                (grant.principal != PLUGIN_OWNER || !installs.contains_key(&grant.connection_id))
                    && !crate::storage::extends_default_search(&grant.principal, &grant.grant_id)
            })
            .collect::<Vec<_>>();
        listed.extend(
            module_rows(&module_grants)
                .into_iter()
                .map(ListedRow::Module),
        );
        listed.extend(
            PlexusStore::label_grants_on(conn, None, Some(now))?
                .into_iter()
                .map(|grant| {
                    let id = hashed_row_id(&[
                        CAPABILITY,
                        "label",
                        &grant.principal,
                        &grant.grant_id,
                        "v1",
                    ]);
                    ListedRow::Label(id, grant)
                }),
        );
        listed.extend(
            PlexusStore::github_bot_defaults_on(conn)?
                .into_iter()
                .map(|grant| {
                    let id = hashed_row_id(&[
                        CAPABILITY,
                        GITHUB_BOT_DEFAULT_SCOPE,
                        &grant.principal,
                        &grant.grant_id,
                    ]);
                    let login = crate::github::credential::bot_login(&grant.credential_reference)
                        .unwrap_or_else(|| grant.connection_id.clone());
                    ListedRow::GithubBotDefault(GithubBotDefaultRow {
                        id,
                        login,
                        created_at_ms: grant.created_at_ms,
                        grant: HeldGrant {
                            principal: grant.principal,
                            grant_id: grant.grant_id,
                            connection_id: grant.connection_id,
                        },
                    })
                }),
        );
    }
    Ok(listed)
}

/// A list is unavailable as a whole when any pairing's liveness is unknown.
/// Store failures remain distinct so the route keeps its existing envelope.
#[derive(Debug)]
pub enum ListError {
    Store(StoreError),
    LivenessUnavailable,
}

impl From<StoreError> for ListError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Operator listing, including federated rows after a fresh base-scope check.
/// The local-only `list` remains the lookup for local revocation: revoking a
/// grant must not depend on any pairing's availability.
pub fn list_with_scope_reader(
    store: &PlexusStore,
    reader: Option<&dyn crate::scope::ScopeReader>,
    agent_id: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
) -> Result<Vec<Value>, ListError> {
    let mut listed: Vec<_> = list_with(store, agent_id, needs_check, now)?
        .iter()
        .map(ListedRow::to_wire)
        .collect();
    if agent_id.is_none() {
        listed.extend(store.list_federated_permissions(reader, now)?);
    }
    Ok(listed)
}

/// A live rule and the reviewed words the permissions page can show for it.
pub struct RuleRow {
    rule: TargetRule,
    /// The signed permission behind it, when it counts on several computers.
    shared: Option<SharedRule>,
    stopped_by: Option<String>,
    heading: Thing,
    heading_tool: String,
    plugin: Thing,
    tool: String,
    reviewed_action: Option<String>,
    heading_cut: bool,
    tool_cut: bool,
    reviewed_cut: bool,
}

const ACTIONS_WITHOUT_SETTING: &str = "actions without their own setting";

/// The short per-action title the operator apps show beside `action_label`.
/// It's the capitalised verb phrase from the Permissions `subject_label`,
/// without the connection prefix: the manifest wording without its trailing
/// " to", or the catalog title or name, or the wildcard label.
pub fn action_short_title(action: &str, title: &str, words_to: Option<&str>) -> String {
    if action == "*" {
        uppercase_first(ACTIONS_WITHOUT_SETTING)
    } else if let Some(words) = words_to {
        uppercase_first(without_destination(words))
    } else {
        uppercase_first(title)
    }
}

/// A verb phrase from the manifest's wording without its destination, or a
/// connection and title when the manifest supplies no wording for the action.
/// A `*` policy only applies where no action-specific setting exists, hence
/// the longer wildcard wording below.
pub fn action_verb_phrase(
    connection: &str,
    action: &str,
    title: &str,
    words_to: Option<&str>,
) -> String {
    if action == "*" {
        format!("use {connection} for {ACTIONS_WITHOUT_SETTING}")
    } else if let Some(words) = words_to {
        without_destination(words).to_owned()
    } else {
        format!(
            "use {connection} for {}",
            action_short_title(action, title, None)
        )
    }
}

/// A `*` rule covers every action of its connection, including actions that
/// have their own setting, so for rules the wildcard reads as all tools.
const RULE_ALL_TOOLS: &str = "all tools";

/// The short per-action title for a standing rule row. A `*` policy keeps
/// [`action_short_title`]; a `*` rule covers every action, so it is "All
/// tools".
pub fn rule_short_title(action: &str, title: &str, words_to: Option<&str>) -> String {
    if action == "*" {
        uppercase_first(RULE_ALL_TOOLS)
    } else {
        action_short_title(action, title, words_to)
    }
}

/// The verb phrase for a standing rule's confirmation text. A `*` policy
/// keeps [`action_verb_phrase`]; a `*` rule covers every action.
pub fn rule_verb_phrase(
    connection: &str,
    action: &str,
    title: &str,
    words_to: Option<&str>,
) -> String {
    if action == "*" {
        format!("use {RULE_ALL_TOOLS} in {connection}")
    } else {
        action_verb_phrase(connection, action, title, words_to)
    }
}

fn without_destination(words: &str) -> &str {
    let words = words.trim();
    words.strip_suffix(" to").unwrap_or(words)
}

fn uppercase_first(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .chain(chars)
        .collect()
}

/// Read the operator's rules separately from the grant inventory: a rule is
/// never folded into a capability row, and keeps its stored id on the wire.
pub fn list_rules(
    store: &PlexusStore,
    agent_id: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
) -> Result<Vec<RuleRow>, StoreError> {
    display_rules(store, agent_id, None, needs_check, now)
}

/// Read the operator's live rules for a single connection, using Permissions wording.
pub fn list_connection_rules(
    store: &PlexusStore,
    connection: &str,
    now: i64,
) -> Result<Vec<RuleRow>, StoreError> {
    display_rules(store, None, Some(connection), NeedsCheck::LeftOut, now)
}

fn display_rules(
    store: &PlexusStore,
    agent_id: Option<&str>,
    connection: Option<&str>,
    needs_check: NeedsCheck,
    now: i64,
) -> Result<Vec<RuleRow>, StoreError> {
    let mut connections = BTreeMap::new();
    let mut rows = Vec::new();
    let rules = store.list_target_rules(RULE_OWNER, connection)?;
    let stopped_by = store.stopped_rules(RULE_OWNER, connection)?;
    let shared = shared::tool_rules(store, connection, needs_check, now)?;
    let rules = rules.into_iter().map(|rule| (rule, None)).chain(
        shared
            .into_iter()
            .map(|(rule, shared)| (rule, Some(shared))),
    );
    for (rule, mut shared) in rules {
        if let Some(agent_id) = agent_id {
            let matches = match &rule.rule.holder {
                RuleHolder::Agent(id) => id == agent_id,
                RuleHolder::AnyLocal => true,
                RuleHolder::Module | RuleHolder::Paired { .. } => false,
            };
            if !matches {
                continue;
            }
        }
        use std::collections::btree_map::Entry;
        let (manifest, display_name) = match connections.entry(rule.connection_id.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                entry.insert(match store.connection(RULE_OWNER, &rule.connection_id)? {
                    Some(connection) => {
                        let manifest = store
                            .parsed_manifest(CATALOG_PRINCIPAL, &connection.app_key)?
                            .and_then(Result::ok);
                        let display_name = store.connection_name_with_account(
                            &connection,
                            manifest.as_ref().map(|manifest| manifest.name.as_str()),
                        )?;
                        (manifest, display_name)
                    }
                    None => (None, "Unknown connection".into()),
                })
            }
        };
        let catalog_action = if rule.rule.action == "*" {
            None
        } else {
            store.catalog_action(RULE_OWNER, &rule.connection_id, &rule.rule.action)?
        };
        let stopped = stopped_by
            .get(&rule.rule_id)
            .cloned()
            .or_else(|| shared.as_mut()?.stopped_by.take());
        rows.push(display_rule(
            rule,
            manifest.as_deref(),
            display_name,
            catalog_action.as_ref(),
            shared,
            stopped,
        ));
    }
    Ok(rows)
}

fn display_rule(
    rule: TargetRule,
    manifest: Option<&crate::manifest::AppManifest>,
    display_name: &str,
    catalog_action: Option<&crate::storage::CatalogAction>,
    shared: Option<SharedRule>,
    stopped_by: Option<String>,
) -> RuleRow {
    // Keep stale rules visible and revocable even if their catalog entry
    // no longer has display text.
    let name = manifest
        .as_ref()
        .map_or(rule.connection_id.as_str(), |manifest| &manifest.name);
    let (plugin_name, plugin_cut) = words::limited_name(name, 36, "connection");
    let plugin = Thing::new(&rule.connection_id, plugin_name);
    let heading = Thing::new(&rule.connection_id, display_name);
    let (tool, heading_tool, reviewed_action, heading_cut, tool_cut, reviewed_cut) =
        if rule.rule.action == "*" {
            (String::new(), String::new(), None, false, plugin_cut, false)
        } else {
            let name = &rule.rule.action;
            let label = catalog_action.map_or_else(
                || Cow::Borrowed(name.as_str()),
                |action| crate::governance::action_label(action, name),
            );
            let words = manifest.as_ref().and_then(|manifest| {
                manifest
                    .actions_baseline
                    .iter()
                    .find(|action| &action.name == name)?
                    .words
                    .as_ref()
            });
            let (title, title_cut) = words::limited_name(&label, 200, "the action");
            let heading_words =
                words.and_then(|words| crate::text::bounded_label_with_cut(&words.to, 200));
            let heading_cut = heading_words.as_ref().map_or(title_cut, |(_, cut)| *cut);
            let heading_tool = action_short_title(
                &rule.rule.action,
                &title,
                heading_words.as_ref().map(|(label, _)| label.as_str()),
            );
            let (tool, tool_cut) = words::limited_name(&label, 36, "the action");
            let reviewed =
                words.and_then(|words| crate::text::bounded_label_with_cut(&words.to, 70));
            let (reviewed_action, reviewed_cut) =
                reviewed.map_or((None, false), |(label, cut)| (Some(label), cut));
            (
                tool.replace('“', "‘").replace('”', "’"),
                heading_tool,
                reviewed_action,
                heading_cut,
                plugin_cut || tool_cut,
                reviewed_cut,
            )
        };
    RuleRow {
        stopped_by,
        rule,
        shared,
        heading,
        heading_tool,
        plugin,
        tool,
        reviewed_action,
        heading_cut,
        tool_cut,
        reviewed_cut,
    }
}

impl RuleRow {
    pub fn rule(&self) -> &TargetRule {
        &self.rule
    }

    pub fn stopped_by(&self) -> Option<&str> {
        self.stopped_by.as_deref()
    }

    /// Whether it counts on several of the person's computers.
    pub fn is_shared(&self) -> bool {
        self.shared.is_some()
    }

    pub fn catching_up(&self) -> bool {
        self.shared
            .as_ref()
            .is_some_and(|shared| matches!(shared.held_back, Some(HeldBack::CatchingUp)))
    }

    pub fn agent_id(&self) -> Option<&str> {
        match &self.rule.rule.holder {
            RuleHolder::Agent(id) => Some(id),
            _ => None,
        }
    }

    pub fn pairing_key(&self) -> Option<(&str, &str)> {
        match &self.rule.rule.holder {
            RuleHolder::Paired { caller, .. } => {
                Some((&caller.peer_fingerprint, &caller.pairing_id))
            }
            _ => None,
        }
    }

    pub fn to_wire(&self, fleet_label: Option<&str>, peer_name: Option<&str>) -> Value {
        let rule = &self.rule.rule;
        let name = self.holder_label(fleet_label, peer_name);
        let holder = match &rule.holder {
            RuleHolder::Agent(id) => json!({"kind":"agent", "agent_id":id, "label":name}),
            RuleHolder::Module => json!({"kind":"module", "label":name}),
            RuleHolder::AnyLocal => json!({"kind":"any", "label":name}),
            RuleHolder::Paired { caller, selector } => json!({
                "kind":"federated", "label":name, "peer_fingerprint":caller.peer_fingerprint,
                "pairing_id":caller.pairing_id, "peer_class":caller.peer_class, "selector":selector,
            }),
        };
        let card_ref = match &rule.made_by {
            RuleOrigin::Card(card_ref) => Some(card_ref),
            RuleOrigin::App | RuleOrigin::Migration => None,
        };
        let scope = match &rule.target {
            RuleTarget::Action => "action_rule",
            RuleTarget::Target { .. } => "target_rule",
        };
        let mut row = json!({
            "id": self.rule.rule_id,
            "module": MODULE,
            "holder": holder,
            "scope": scope,
            "granted_at_ms": self.rule.created_at_ms,
        });
        // Permissions v1 treats an omitted effect as a grant.
        if rule.effect == RuleEffect::Deny {
            row["effect"] = json!("deny");
        }
        if let Some(id) = self.agent_id() {
            row["agent_id"] = json!(id);
        }
        if let Some(card_ref) = card_ref {
            row["card_ref"] = json!(card_ref);
        }
        if let Some(id) = self.stopped_by() {
            row["stopped_by"] = json!(id);
        }
        let problem = if let Some(shared) = &self.shared {
            row["fleet"] = json!(shared.fleet);
            shared
                .held_back
                .and_then(|held_back| held_back.mark(&mut row))
        } else {
            None
        };
        write_row_words(
            &mut row,
            self.subject(),
            self.scope(fleet_label, peer_name),
            problem,
        );
        row
    }

    pub fn holder_label(&self, fleet_label: Option<&str>, peer_name: Option<&str>) -> String {
        self.rule
            .rule
            .holder
            .local_label(fleet_label)
            .unwrap_or_else(|| {
                peer_name
                    .and_then(|name| bounded_label(name, 200))
                    .unwrap_or_else(|| "a paired computer".into())
            })
    }

    pub fn scope_label(&self, fleet_label: Option<&str>, peer_name: Option<&str>) -> String {
        self.scope(fleet_label, peer_name).english
    }
}

/// What `permissions.revoke` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// The row is gone. These of its grants were live and were revoked; access that didn't
    /// count yet has none.
    Revoked(Vec<HeldGrant>),
    LabelRevoked,
    /// The federated row was deleted and outstanding consent requests for
    /// its caller identity, subject and scope were retired.
    FederatedRevoked,
    /// The standing rule is revoked, including when a previous call revoked it.
    RuleRevoked,
    /// The row is a shared "Don't allow", which only one of the person's devices can lift.
    LiftRequired,
    /// No matching row exists in this id namespace.
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableRevokeOutcome {
    Revoked,
    KeptRegranted,
    NotFound,
    /// The row is a standing denial and the revoke event did not say that the
    /// person passed the device check, so the denial stays in place.
    CheckRequired,
    /// The row is a shared "Don't allow", which only one of the person's devices can lift.
    LiftRequired,
}

/// Holds back standing allows that came from a person's card answer until the
/// current bus session has applied every revoke waiting in Plexus's durable
/// revoke queue (`m_plexus_revokes`), so a revoke sent while Plexus was down
/// takes effect before the grant is used again. Governance runs synchronously
/// on blocking workers, so requests can wait here without holding a store
/// transaction or an async executor thread.
#[derive(Default)]
pub struct GrantRevokeGate {
    state: std::sync::Mutex<(u64, bool)>,
    changed: std::sync::Condvar,
}

impl GrantRevokeGate {
    pub fn begin(self: &std::sync::Arc<Self>) -> GrantRevokeDrain {
        let mut state = self.state.lock().expect("grant revoke gate");
        state.0 += 1;
        state.1 = false;
        GrantRevokeDrain {
            gate: self.clone(),
            session: state.0,
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.state.lock().expect("grant revoke gate").1
    }

    pub(crate) fn wait(&self) -> bool {
        let state = self.state.lock().expect("grant revoke gate");
        self.changed
            .wait_timeout_while(state, std::time::Duration::from_secs(2), |state| !state.1)
            .expect("grant revoke gate")
            .0
             .1
    }
}

pub struct GrantRevokeDrain {
    gate: std::sync::Arc<GrantRevokeGate>,
    session: u64,
}

impl GrantRevokeDrain {
    pub fn completion(&self) -> impl Fn() + Send + 'static {
        let gate = self.gate.clone();
        let session = self.session;
        move || {
            let mut state = gate.state.lock().expect("grant revoke gate");
            if state.0 == session {
                state.1 = true;
                gate.changed.notify_all();
            }
        }
    }
}

impl Drop for GrantRevokeDrain {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().expect("grant revoke gate");
        if state.0 == self.session {
            state.0 += 1;
            state.1 = false;
        }
    }
}

/// When a person asked for a removal that Plexus applies later, for example
/// because it wasn't running.
#[derive(Clone, Copy)]
pub(crate) struct WaitingRemoval {
    pub requested_at: i64,
    /// The time while it's applied.
    pub now: i64,
}

impl WaitingRemoval {
    /// How far apart the times of a permission and a removal must be before
    /// they say which came first. A computer's own clock drifts by a few
    /// seconds a day, so this covers what the time service corrects at once,
    /// also after a day or two without a network. Too long a bound costs little:
    /// it only matters to a person who takes a permission away and gives it
    /// again within it while the removal still waits, and Plexus then asks once
    /// more. Too short a one leaves a permission that was taken away.
    pub(crate) const UNSURE_MS: i64 = 10_000;

    /// Whether the permission was given again after the person asked for the
    /// removal, so that it stays. If the times leave a doubt, it doesn't.
    ///
    /// A time later than now was written while the clock was fast, and says
    /// nothing about the order. `now` was read before the store was free to
    /// write, so a permission given meanwhile can be a little later.
    pub(crate) fn given_again_since(self, granted_at: i64) -> bool {
        granted_at > self.requested_at.saturating_add(Self::UNSURE_MS)
            && granted_at <= self.now.saturating_add(Self::UNSURE_MS)
    }
}

/// Apply a revoke accepted by Cingulate. The page's direct call answers at
/// once and retains its per-grant commits on partial failure. A queued revoke
/// must compare the live row's time and remove it under one writer fence, so
/// a concurrent grant change cannot turn an old revoke into a new one.
///
/// `device_checked` says the revoke event carried `check: "device"`: the
/// person passed the device check before Cingulate accepted it. Removing a
/// standing denial can widen access, so a denial is removed only then;
/// otherwise it stays and the outcome is `CheckRequired`. Allows are applied
/// the same way either way.
pub fn apply_durable_revoke(
    store: &PlexusStore,
    id: &str,
    requested_at: i64,
    now: i64,
    device_checked: bool,
    mut on_plugin_changes: impl FnMut(Vec<PluginPairChange>, bool),
) -> Result<DurableRevokeOutcome, StoreError> {
    use DurableRevokeOutcome as Outcome;
    const CALLER: &str = "reserved:cingulate";
    let asked = WaitingRemoval { requested_at, now };
    if store.needs_lift(id)? {
        return Ok(Outcome::LiftRequired);
    }
    match RowKind::of(id) {
        RowKind::Rule(rule) => {
            return store.apply_rule_revoke(
                RULE_OWNER,
                rule,
                id,
                rule_revoke_actor(CALLER),
                asked,
                device_checked,
            );
        }
        RowKind::Paired => {
            return store.apply_federated_revoke(id, CALLER, asked, device_checked);
        }
        RowKind::SharedAllow => {
            return remove_shared_allow(
                store,
                CALLER,
                id,
                Some(asked),
                now,
                &mut on_plugin_changes,
            );
        }
        RowKind::SharedDeny => return Ok(Outcome::LiftRequired),
        RowKind::Unknown => return Ok(Outcome::NotFound),
        // These list only allows, so there is no denial to check for.
        RowKind::Grants => {}
    }

    if let Some(recovered) = store.recover_pending_catalog_plugin_grants()? {
        on_plugin_changes(recovered, true);
    }
    let result = store.write_permission_rows(|conn| {
        let Some(row) = list_on_conn(store, conn, None, now)?
            .into_iter()
            .find(|row| row.id() == id)
        else {
            // A permission that is paused or waits for the person's check
            // isn't listed, but it can count later. A removal that waited
            // must reach it.
            let is_row = |agent: &str, connection: &str| {
                agent_row_id(agent, connection, PLUGIN_ACCESS_SCOPE) == id
            };
            let Some(pair) = store.pair_without_grant_on_conn(conn, now, is_row)? else {
                return Ok((Outcome::NotFound, Vec::new(), Vec::new()));
            };
            if asked.given_again_since(pair.granted_at_ms) {
                return Ok((Outcome::KeptRegranted, Vec::new(), Vec::new()));
            }
            let changes = store
                .revoke_catalog_plugin_access_on(
                    conn,
                    &pair.agent_id,
                    &pair.package,
                    None,
                    CALLER,
                    Scope::ThisComputer,
                )?
                .map_or_else(Vec::new, |result| result.pair_changes);
            return Ok((Outcome::Revoked, Vec::new(), changes));
        };
        if asked.given_again_since(row.granted_at_ms()) {
            return Ok((Outcome::KeptRegranted, Vec::new(), Vec::new()));
        }
        if let ListedRow::Label(_, grant) = &row {
            let applied = store.revoke_label_grant_on_conn(
                conn,
                &grant.principal,
                &grant.grant_id,
                &label_revoke_audit(CALLER, id, grant),
            )?;
            return Ok((
                if applied {
                    Outcome::Revoked
                } else {
                    Outcome::NotFound
                },
                Vec::new(),
                Vec::new(),
            ));
        }
        if let ListedRow::PluginAccess(row) = &row {
            let Some(result) = store.revoke_catalog_plugin_access_on(
                conn,
                &row.agent_id,
                &row.package,
                Some(&row.connection_id),
                CALLER,
                Scope::ThisComputer,
            )?
            else {
                return Ok((Outcome::NotFound, Vec::new(), Vec::new()));
            };
            let revoked: Vec<_> = result
                .revoked_grants
                .into_iter()
                .map(|(grant_id, agent)| {
                    (
                        HeldGrant {
                            principal: PLUGIN_OWNER.into(),
                            grant_id,
                            connection_id: row.connection_id.clone(),
                        },
                        agent,
                    )
                })
                .collect();
            return Ok((
                if revoked.is_empty() {
                    Outcome::NotFound
                } else {
                    Outcome::Revoked
                },
                revoked,
                result.pair_changes,
            ));
        }
        let agent = match &row {
            ListedRow::Agent(row) => Some(row.agent_id.clone()),
            _ => None,
        };
        let mut revoked = Vec::new();
        for grant in row.grants() {
            if store.revoke_grant_on_conn(conn, &grant.principal, &grant.grant_id, CALLER, None)? {
                revoked.push((grant.clone(), agent.clone()));
            }
        }
        Ok((
            if revoked.is_empty() {
                Outcome::NotFound
            } else {
                Outcome::Revoked
            },
            revoked,
            Vec::new(),
        ))
    });
    let (outcome, revoked, changes) = match result {
        Ok(result) => result,
        Err(error) => {
            recover_plugin_revoke(store, &mut on_plugin_changes);
            return Err(error);
        }
    };
    if !changes.is_empty() {
        on_plugin_changes(changes, false);
    }
    for (grant, agent) in revoked {
        audit_grant_revocation(store, CALLER, &grant, agent.as_deref(), id);
    }
    Ok(outcome)
}

/// Apply a removal on all computers that a person asked for on the Permissions page, which
/// the Cingulate module serves. It names one exact signed permission, which is never given
/// twice, so it's not compared with the time of a row.
pub fn apply_durable_fleet_revoke(
    store: &PlexusStore,
    request: &FleetRevokeRequest<'_>,
    now: i64,
    mut on_plugin_changes: impl FnMut(Vec<PluginPairChange>, bool),
) -> Result<(DurableRevokeOutcome, Option<FleetRevokeRef>), StoreError> {
    if let Some(recovered) = store.recover_pending_catalog_plugin_grants()? {
        on_plugin_changes(recovered, true);
    }
    let applied = match store.apply_fleet_revoke(
        request.revoke_id,
        request.fleet_grant_id,
        request.row_key,
        now,
    ) {
        Ok(applied) => applied,
        Err(error) => {
            recover_plugin_revoke(store, &mut on_plugin_changes);
            return Err(error);
        }
    };
    if !applied.pair_changes.is_empty() {
        on_plugin_changes(applied.pair_changes, false);
    }
    for (grant, connection_id, agent) in applied.revoked_grants {
        let grant = HeldGrant {
            principal: PLUGIN_OWNER.into(),
            grant_id: grant,
            connection_id,
        };
        audit_grant_revocation(
            store,
            "reserved:cingulate",
            &grant,
            agent.as_deref(),
            request.row_id,
        );
    }
    Ok((applied.outcome, applied.record))
}

/// A removal on all computers, as it comes from the Permissions page.
pub struct FleetRevokeRequest<'a> {
    pub revoke_id: &'a str,
    /// The row of the Permissions page.
    pub row_id: &'a str,
    pub fleet_grant_id: &'a str,
    pub row_key: &'a str,
}

fn rule_revoke_actor(caller: &str) -> AuditActor<'_> {
    AuditActor {
        kind: if caller == "direct" {
            "direct"
        } else {
            "cingulate"
        },
        principal: caller,
    }
}

fn label_revoke_audit(
    caller: &str,
    id: &str,
    grant: &crate::storage::labels::LabelGrant,
) -> AuditRecord {
    let mut audit =
        AuditRecord::ceremony(&grant.principal, None, None, "revoke_label_grant", "", None);
    audit.risk = None;
    audit.acting_principal = caller.to_string();
    audit.reason_code = "permissions_revoke".to_string();
    audit.gate = Some("permissions_v1".to_string());
    audit.args_redaction_summary = Some(format!(
        "label grant {} revoked with permissions row {id}",
        grant.grant_id
    ));
    audit
}

/// Revoke only the row `id`, without querying the daemon for pairing liveness.
/// Operator revocation must work even when a paired computer is unavailable.
///
/// Federated ids are looked up directly and use the journaled row deletion,
/// which also retires outstanding consent requests that could mint a new row
/// under the same key. Local ids resolve only among local rows, so neither id
/// namespace can revoke the other's rows.
///
/// Local grants are journaled before deletion so a database restored from
/// before the revoke cannot restore their authority.
///
/// GitHub and search grants are revoked one at a time. After a partial
/// failure, the row keeps its id so a retry can revoke any remaining grants.
/// Plugin access uses one store transaction and immediate journal
/// recovery if it fails. Route callers should use [`revoke_with_plugin_changes`]
/// to publish plugin access changes after the transaction or recovery commits.
pub fn revoke(
    store: &PlexusStore,
    caller: &str,
    id: &str,
    now: i64,
) -> Result<RevokeOutcome, StoreError> {
    revoke_with_plugin_changes(store, caller, id, now, |_, _| {})
}

/// Revoke a permissions row and hand committed plugin pair changes to the
/// caller, including losses replayed from the journal after a failed revoke.
/// The callback's second argument distinguishes journal recovery from a revoke.
pub fn revoke_with_plugin_changes(
    store: &PlexusStore,
    caller: &str,
    id: &str,
    now: i64,
    mut on_plugin_changes: impl FnMut(Vec<PluginPairChange>, bool),
) -> Result<RevokeOutcome, StoreError> {
    if store.needs_lift(id)? {
        return Ok(RevokeOutcome::LiftRequired);
    }
    match RowKind::of(id) {
        RowKind::Rule(rule) => {
            let actor = rule_revoke_actor(caller);
            let outcome = match rule {
                LocalRule::Email => store.revoke_email_rule_audited(RULE_OWNER, id, actor)?,
                LocalRule::Target => store.revoke_target_rule_audited(RULE_OWNER, id, actor)?,
            };
            return Ok(match outcome {
                RevokeRuleOutcome::Applied | RevokeRuleOutcome::Unchanged => {
                    RevokeOutcome::RuleRevoked
                }
                RevokeRuleOutcome::NotFound => RevokeOutcome::NotFound,
            });
        }
        RowKind::Paired => {
            return Ok(if store.delete_federated_row(id)? {
                RevokeOutcome::FederatedRevoked
            } else {
                RevokeOutcome::NotFound
            });
        }
        RowKind::SharedAllow => {
            let outcome =
                remove_shared_allow(store, caller, id, None, now, &mut on_plugin_changes)?;
            return Ok(if outcome == DurableRevokeOutcome::Revoked {
                RevokeOutcome::RuleRevoked
            } else {
                RevokeOutcome::NotFound
            });
        }
        RowKind::SharedDeny => return Ok(RevokeOutcome::LiftRequired),
        RowKind::Unknown => return Ok(RevokeOutcome::NotFound),
        RowKind::Grants => {}
    }
    if let Some(recovered) = store.recover_pending_catalog_plugin_grants()? {
        on_plugin_changes(recovered, true);
    }
    let Some(row) = list_with(store, None, NeedsCheck::Listed, now)?
        .into_iter()
        .find(|row| row.id() == id)
    else {
        return Ok(RevokeOutcome::NotFound);
    };
    if let ListedRow::PluginAccess(row) = &row {
        return revoke_plugin_row(store, caller, row, &mut on_plugin_changes);
    }
    if let ListedRow::Label(_, grant) = &row {
        let audit = label_revoke_audit(caller, id, grant);
        return Ok(
            if store.revoke_label_grant(&grant.principal, &grant.grant_id, &audit)? {
                RevokeOutcome::LabelRevoked
            } else {
                RevokeOutcome::NotFound
            },
        );
    }
    let mut revoked = Vec::new();
    for grant in row.grants() {
        // `revoke_grant` returns false when the grant is no longer in
        // `grants`: a concurrent revoke (another `permissions.revoke`, the
        // admin `revoke-grant` or the agent-retirement sweep) removed it
        // after `list` read it. Nothing is left to revoke or record.
        if store.revoke_grant_as(&grant.principal, &grant.grant_id, caller)? {
            audit_grant_revocation(
                store,
                caller,
                grant,
                match &row {
                    ListedRow::Agent(row) => Some(&row.agent_id),
                    _ => None,
                },
                row.id(),
            );
            revoked.push(grant.clone());
        }
    }
    Ok(if revoked.is_empty() {
        RevokeOutcome::NotFound
    } else {
        RevokeOutcome::Revoked(revoked)
    })
}

/// Take a shared "Always allow" away on this computer.
fn remove_shared_allow(
    store: &PlexusStore,
    caller: &str,
    id: &str,
    asked: Option<WaitingRemoval>,
    now: i64,
    on_plugin_changes: &mut impl FnMut(Vec<PluginPairChange>, bool),
) -> Result<DurableRevokeOutcome, StoreError> {
    // A step of the guard can change who may use a plugin, so what an earlier failure left
    // undone comes first, as for any removal of access.
    if let Some(recovered) = store.recover_pending_catalog_plugin_grants()? {
        on_plugin_changes(recovered, true);
    }
    let removed = match store.remove_allow_here(id, rule_revoke_actor(caller), asked, now) {
        Ok(removed) => removed,
        Err(error) => {
            recover_plugin_revoke(store, on_plugin_changes);
            return Err(error);
        }
    };
    if !removed.pair_changes.is_empty() {
        on_plugin_changes(removed.pair_changes, false);
    }
    Ok(removed.outcome)
}

fn revoke_plugin_row(
    store: &PlexusStore,
    caller: &str,
    row: &PluginAccessRow,
    on_plugin_changes: &mut impl FnMut(Vec<PluginPairChange>, bool),
) -> Result<RevokeOutcome, StoreError> {
    let result = match store.revoke_catalog_plugin_access_checked(
        &row.agent_id,
        &row.package,
        Some(&row.connection_id),
        caller,
        Scope::ThisComputer,
    ) {
        Ok(Some(result)) => result,
        Ok(None) => return Ok(RevokeOutcome::NotFound),
        Err(error) => {
            recover_plugin_revoke(store, on_plugin_changes);
            return Err(error);
        }
    };
    if !result.pair_changes.is_empty() {
        on_plugin_changes(result.pair_changes, false);
    }
    let revoked: Vec<_> = result
        .revoked_grants
        .into_iter()
        .map(|(grant_id, agent_id)| {
            let grant = HeldGrant {
                principal: PLUGIN_OWNER.into(),
                grant_id,
                connection_id: row.connection_id.clone(),
            };
            audit_grant_revocation(store, caller, &grant, agent_id.as_deref(), &row.id);
            grant
        })
        .collect();
    Ok(if revoked.is_empty() && row.held_back.is_none() {
        RevokeOutcome::NotFound
    } else {
        RevokeOutcome::Revoked(revoked)
    })
}

fn recover_plugin_revoke(
    store: &PlexusStore,
    on_plugin_changes: &mut impl FnMut(Vec<PluginPairChange>, bool),
) {
    match store.recover_pending_catalog_plugin_grants() {
        Ok(Some(changes)) => on_plugin_changes(changes, true),
        Ok(None) => (),
        Err(recovery) => {
            tracing::error!(
                target: "governance",
                error = %recovery,
                "plugin grant recovery after permissions.revoke failed"
            );
        }
    }
}

fn audit_grant_revocation(
    store: &PlexusStore,
    caller: &str,
    grant: &HeldGrant,
    agent_id: Option<&str>,
    id: &str,
) {
    if let Err(error) = store.append_audit(&AuditRecord::permissions_revocation(
        caller,
        &grant.principal,
        agent_id,
        &grant.connection_id,
        &grant.grant_id,
        id,
    )) {
        tracing::error!(
            target: "governance",
            principal = %grant.principal,
            grant_id = %grant.grant_id,
            %error,
            "audit append failed: permissions.revoke"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::GrantInput;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    #[test]
    fn only_a_time_between_the_removal_and_now_says_that_it_was_given_again() {
        const UNSURE: i64 = WaitingRemoval::UNSURE_MS;
        let asked = WaitingRemoval {
            requested_at: 1_000_000,
            now: 2_000_000,
        };
        for (granted_at, again) in [
            (999_999, false),
            (1_000_000 + UNSURE, false),
            (1_000_001 + UNSURE, true),
            (2_000_000, true),
            // Given while the removal waited for its turn to write.
            (2_000_000 + UNSURE, true),
            (2_000_001 + UNSURE, false),
            (2_000_000 + 86_400_000, false),
        ] {
            assert_eq!(asked.given_again_since(granted_at), again, "{granted_at}");
        }
    }

    #[test]
    fn a_permission_names_the_dont_allow_that_stops_it() {
        use crate::storage::target_rules::NewTargetRule;
        let mut row = display_rule(
            TargetRule {
                rule_id: "plxr_allow".into(),
                connection_id: "connection".into(),
                rule: NewTargetRule {
                    holder: RuleHolder::AnyLocal,
                    action: "send".into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                },
                created_at_ms: 0,
            },
            None,
            "Mail",
            None,
            None,
            Some("plxr_deny".into()),
        );
        assert_eq!(row.to_wire(None, None)["stopped_by"], "plxr_deny");
        row.stopped_by = None;
        assert!(row.to_wire(None, None).get("stopped_by").is_none());
    }

    #[test]
    fn action_verb_phrase_uses_reviewed_words_or_a_display_title() {
        assert_eq!(
            action_verb_phrase("Browser", "go_to", "Open URL", Some("navigate to")),
            "navigate"
        );
        assert_eq!(
            action_verb_phrase("Browser", "read", "Read page", Some("read the page")),
            "read the page"
        );
        assert_eq!(
            action_verb_phrase("Browser", "list_tabs", "énumérer les onglets", None),
            "use Browser for Énumérer les onglets"
        );
        assert_eq!(
            action_verb_phrase("Browser", "*", "*", None),
            "use Browser for actions without their own setting"
        );
    }

    #[test]
    fn action_short_title_capitalises_the_verb_phrase_without_a_connection() {
        assert_eq!(
            action_short_title("send", "send", Some("send mail to")),
            "Send mail"
        );
        assert_eq!(
            action_short_title("navigate", "navigate", Some("navigate to")),
            "Navigate"
        );
        assert_eq!(action_short_title("draft", "draft", None), "Draft");
        assert_eq!(action_short_title("inspect", "inspect", None), "Inspect");
        assert_eq!(
            action_short_title("*", "*", None),
            "Actions without their own setting"
        );
    }

    #[test]
    fn rule_texts_read_a_wildcard_as_all_tools() {
        assert_eq!(rule_short_title("*", "*", None), "All tools");
        assert_eq!(
            rule_verb_phrase("Browser", "*", "*", None),
            "use all tools in Browser"
        );
        assert_eq!(
            rule_short_title("send", "send", Some("send mail to")),
            "Send mail"
        );
        assert_eq!(
            rule_verb_phrase("Browser", "go_to", "Open URL", Some("navigate to")),
            "navigate"
        );
    }

    #[test]
    #[ignore = "explicit audit timing measurement"]
    fn permission_list_and_revoke_at_542_grants() {
        let scratch = crate::test_scratch::Scratch::database("permissions-audit-timing");
        let store = crate::test_scratch::open_store(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "permissions-audit-timing".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: scratch.path().to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        for index in 0..32 {
            let handle = format!("handle-{index}");
            store
                .insert_connection(
                    "direct",
                    &format!("conn-{index}"),
                    "github",
                    "active",
                    &serde_json::json!({"required": [], "write_enabling": []}),
                )
                .unwrap();
            store
                .put_github_handle(&crate::storage::github_store::GithubHandle {
                    app_handle_id: handle.clone(),
                    agent_id: format!("agent-{index}"),
                    app_id: index,
                    installation_id: None,
                    credential_reference: format!("github_app:bot-{index}"),
                    credential_generation: 1,
                    status: "enabled".into(),
                    proven_at: None,
                    connection_principal: "direct".into(),
                    connection_id: format!("conn-{index}"),
                })
                .unwrap();
            store
                .bind_github_repo(&format!("owner/repo-{index}"), &handle)
                .unwrap();
        }
        for index in 0..542 {
            store
                .insert_agent_grant_for_test(
                    &GrantInput {
                        grant_id: format!("g-{index}"),
                        principal: "direct".into(),
                        connection_id: format!("conn-{}", index % 32),
                        grantee_principal: "direct".into(),
                        risk_ceiling: "write".into(),
                        action_selectors: vec!["add_comment".into()],
                        authority_kind: "invoke".into(),
                        expires_at: None,
                    },
                    &format!("agent-{}", index % 32),
                )
                .unwrap();
        }
        let start = std::time::Instant::now();
        let listed = list(&store, None, crate::storage::now_ms()).unwrap();
        let list_us = start.elapsed().as_micros();
        assert_eq!(listed.len(), 32);
        assert_eq!(
            listed.iter().map(|row| row.grants().len()).sum::<usize>(),
            542
        );
        let start = std::time::Instant::now();
        let revoked = revoke(&store, "direct", listed[0].id(), crate::storage::now_ms()).unwrap();
        let revoke_us = start.elapsed().as_micros();
        let RevokeOutcome::Revoked(revoked) = revoked else {
            panic!("no grants revoked")
        };
        println!("542 grants / 32 handles / 32 repositories: list={list_us} us, revoke={} grants={revoke_us} us", revoked.len());
    }

    #[test]
    fn a_capability_keeps_its_last_expiry_after_an_earlier_grant_expires() {
        let store = crate::test_scratch::open_store(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "permission-expiry".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: crate::test_scratch::store_path(),
            },
        })
        .unwrap();
        for (id, expiry) in [("early", Some(10)), ("late", Some(20))] {
            store
                .insert_agent_grant_for_test(
                    &GrantInput {
                        grant_id: id.into(),
                        principal: "direct".into(),
                        connection_id: "conn".into(),
                        grantee_principal: "direct".into(),
                        risk_ceiling: "write".into(),
                        action_selectors: vec!["add_comment".into()],
                        authority_kind: "invoke".into(),
                        expires_at: expiry,
                    },
                    "agent-a",
                )
                .unwrap();
        }
        let before = list(&store, None, 1).unwrap();
        assert_eq!(
            before[0].to_wire()["expires_at_ms"],
            json!(20),
            "row expires before capability ends"
        );
        let after = list(&store, None, 11).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id(), before[0].id());
        assert_eq!(after[0].to_wire()["expires_at_ms"], 20);
        store
            .insert_agent_grant_for_test(
                &GrantInput {
                    grant_id: "always".into(),
                    principal: "direct".into(),
                    connection_id: "conn".into(),
                    grantee_principal: "direct".into(),
                    risk_ceiling: "write".into(),
                    action_selectors: vec!["add_comment".into()],
                    authority_kind: "invoke".into(),
                    expires_at: None,
                },
                "agent-a",
            )
            .unwrap();
        assert!(list(&store, None, 11).unwrap()[0]
            .to_wire()
            .get("expires_at_ms")
            .is_none());
        assert!(list(&store, None, 21).unwrap()[0]
            .to_wire()
            .get("expires_at_ms")
            .is_none());
    }
}

#[cfg(test)]
mod search_tests;

#[cfg(test)]
mod plugin_tests {
    use super::*;
    use crate::grant_journal;
    use crate::storage::catalog_plugins::{
        InstallPicks, PluginAccessState, PluginCapability, PluginPackageAccess, ReviewedPlugin,
    };
    use crate::storage::{now_ms, plexus_store_descriptor, MIGRATIONS};
    use crate::test_scratch::Scratch;
    use rusqlite::params;

    const PACKAGE: &str = "@cortexkit/plugin-alpha";
    const KEY: &str = "ck__alpha";
    const CONNECTION: &str = "plugin-ck__alpha";
    const OPERATOR: &str = "reserved:cingulate";
    const A_ROW: &str = "plx_c379d017fc32022e91fa7026";

    fn reviewed(key: &str, digest: &str) -> ReviewedPlugin {
        let manifest = crate::manifest::ingest_value(json!({
            "schema_version": 1, "key": key, "name": "Alpha connector", "description": "fixture",
            "tier": "S2", "reuse_path": "mcp_direct", "reuse_rationale": "fixture",
            "transport": {"kind": "mcp_remote", "url": "https://example.test/mcp"},
            "auth": {"mode": "none"}, "credential_bindings": [],
            "resource_filters": {"required": [], "optional": [], "write_enabling": []},
            "actions_baseline": [
                {"name":"search", "risk":"read", "input_schema":{"type":"object"}},
                {"name":"update", "risk":"write", "input_schema":{"type":"object"}}
            ],
            "defaults": {"ask_first_risk": ["write"]}, "availability": "ga"
        }))
        .unwrap();
        ReviewedPlugin {
            package: PACKAGE.into(),
            version: "1.0".into(),
            manifest_sha256: digest.into(),
            archive_sha256: "archive".into(),
            key_provider: None,
            scopes: Default::default(),
            manifest,
        }
    }

    fn capability() -> PluginCapability {
        PluginCapability {
            tag: "plugin:alpha".into(),
            title: "Alpha tools".into(),
            summary: "Finds pages in a workspace.".into(),
            guide: "Guide".into(),
        }
    }

    fn install(store: &PlexusStore, key: &str, review: &str, picks: &[&str]) {
        store
            .apply_catalog_plugins_with_access(
                review,
                &[reviewed(key, review)],
                &BTreeSet::new(),
                &BTreeMap::from([(
                    PACKAGE.into(),
                    PluginPackageAccess {
                        capability: capability(),
                        tool_names: BTreeSet::from(["alpha_search".into(), "alpha_update".into()]),
                        picks: Some(InstallPicks {
                            review_id: review.into(),
                            agent_ids: picks.iter().map(|id| (*id).into()).collect(),
                        }),
                    },
                )]),
            )
            .unwrap();
    }

    fn open(path: &Scratch) -> PlexusStore {
        crate::test_scratch::open_store(&plexus_store_descriptor(path.to_str().unwrap())).unwrap()
    }

    fn journal(path: &Scratch) -> Vec<String> {
        grant_journal::read(&path.with_file_name(grant_journal::NAME))
            .unwrap()
            .into_iter()
            .map(|entry| entry.grant_id)
            .collect()
    }

    fn list_wire(store: &PlexusStore, agent: Option<&str>, now: i64) -> Vec<Value> {
        list(store, agent, now)
            .unwrap()
            .iter()
            .map(ListedRow::to_wire)
            .collect()
    }

    #[test]
    fn migrated_plugin_row_keeps_its_id_through_backfill_and_other_rows_keep_their_bytes() {
        let path = Scratch::database("permissions-plugin-migration");
        let descriptor = plexus_store_descriptor(path.to_str().unwrap());
        let old = cortexkit_store::open_sqlite(&descriptor).unwrap();
        let first_plugin_access = MIGRATIONS.iter().position(|m| m.version == 71).unwrap();
        old.migrate("plexus", &MIGRATIONS[..first_plugin_access])
            .unwrap();
        let manifest = reviewed(KEY, "old").manifest;
        old.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO app_manifests (principal,key,schema_version,content_hash,manifest_json,ingested_at_ms,plugin_package)
                 VALUES (?1,?2,1,?3,?4,1,?5)",
                params![crate::storage::CATALOG_PRINCIPAL, KEY, manifest.content_hash, manifest.json.to_string(), PACKAGE],
            )?;
            conn.execute(
                "INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                 VALUES ('direct',?1,?2,'active',1,1), ('direct','github-legacy','github','active',1,1),
                        ('direct','search-legacy',?3,'active',1,1)",
                params![CONNECTION, KEY, crate::code_search::BACKEND],
            )?;
            conn.execute(
                "INSERT INTO catalog_plugin_installs (package,version,manifest_sha256,archive_sha256,key,connection_id,generation_id)
                 VALUES (?1,'1.0','old','archive',?2,?3,'old')",
                params![PACKAGE, KEY, CONNECTION],
            )?;
            conn.execute(
                "INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,authority_kind,
                                     risk_ceiling,action_selectors,expires_at,created_at_ms)
                 VALUES ('direct','carrier',?1,'reserved:prefrontal',NULL,'invoke','write','[\"search\",\"update\"]',NULL,2),
                        ('direct','a-search',?1,'reserved:prefrontal','A','invoke','read','[\"search\"]',50,3),
                        ('direct','a-write',?1,'reserved:prefrontal','A','invoke','write','[\"update\"]',60,4),
                        ('direct','legacy-issue','github-legacy','direct','Legacy','invoke','write','[\"create_issue\"]',NULL,5),
                        ('direct','legacy-search','search-legacy','reserved:reader',NULL,'invoke','read','[\"search\"]',NULL,6)",
                [CONNECTION],
            )?;
            Ok(())
        }).unwrap();
        drop(old);

        let store = open(&path);
        let before = list_wire(&store, None, 10);
        assert_eq!(
            before[0],
            json!({
                "id": A_ROW, "agent_id": "A", "holder": {"kind":"agent", "agent_id":"A"},
                "module": "plexus", "subject_label": "Alpha connector", "scope": "plugin_access",
                "plugin": {"id": PACKAGE, "name": "Alpha connector"},
                "scope_label": "Can use Alpha connector.", "granted_at_ms": 4, "expires_at_ms": 60,
                "words": {
                    "subject_label":"as_written",
                    "scope_label":{"module":"plexus", "code":"row_can_use_plugin", "values":{"plugin":{"id":PACKAGE,"name":"Alpha connector"}}},
                },
            })
        );
        let non_plugin = json!([
            {
                "id": "plx_13415c20d20f005a9ad8106e", "agent_id": "Legacy",
                "holder": {"kind":"agent", "agent_id":"Legacy"}, "module": "plexus",
                "subject_label": "Create issues as an unknown GitHub bot", "scope": "github_bot_open_issues", "service": "github",
                "scope_label": "an unknown GitHub bot can open new issues. It has no repository at the moment.",
                "granted_at_ms": 5,
            },
            {
                "id": "plx_7088dcd2fb8edd65f70b1979", "holder": {"kind":"module", "module_id":"reader"},
                "module": "plexus", "subject_label": "GitHub code search", "scope": "code_search",
                "scope_label": "Can search public code on GitHub.", "granted_at_ms": 6,
                "words": {
                    "subject_label":{"module":"plexus", "code":"row_code_search"},
                    "scope_label":{"module":"plexus", "code":"row_can_search_code"},
                },
            },
        ]);
        let expected = serde_json::to_vec(&non_plugin).unwrap();
        assert_eq!(serde_json::to_vec(&before[1..]).unwrap(), expected);

        let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
        assert!(store
            .backfill_catalog_plugin_capability(&install, &capability())
            .unwrap());
        let after = list_wire(&store, None, 10);
        let mut updated = before[0].clone();
        updated["subject_label"] = json!("Alpha tools");
        updated["plugin"]["name"] = json!("Alpha tools");
        updated["scope_label"] = json!("Can use Alpha tools.");
        updated["words"]["scope_label"]["values"]["plugin"]["name"] = json!("Alpha tools");
        assert_eq!(after[0], updated);
        assert_eq!(serde_json::to_vec(&after[1..]).unwrap(), expected);
        assert_eq!(list_wire(&store, Some("A"), 55), [updated]);
        assert!(list_wire(&store, Some("A"), 60).is_empty());
    }

    #[test]
    fn a_poll_grant_or_another_modules_invoke_does_not_keep_orphans_listed() {
        let path = Scratch::database("permissions-plugin-orphan");
        let store = open(&path);
        install(&store, KEY, "review", &["A"]);
        store.sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,authority_kind,
                                     risk_ceiling,action_selectors,created_at_ms)
                 VALUES ('direct','module-poll',?1,?2,NULL,'poll','write','[\"search\",\"update\"]',1),
                        ('direct','module-other',?1,'reserved:other',NULL,'invoke','write','[\"search\",\"update\"]',1),
                        ('direct','agent-poll',?1,?2,'B','poll','read','[\"search\"]',1),
                        ('direct','agent-other',?1,'reserved:other','C','invoke','read','[\"search\"]',1)",
                [CONNECTION, PLUGIN_CARRIER],
            )?;
            conn.execute(
                "UPDATE grants SET expires_at=42
                 WHERE connection_id=?1 AND grantee_principal=?2
                   AND authority_kind='invoke' AND agent_id IS NULL",
                [CONNECTION, PLUGIN_CARRIER],
            )?;
            Ok(())
        });
        let before = list_wire(&store, None, 41);
        assert_eq!(before.len(), 1);
        assert_eq!(before[0]["id"], A_ROW);
        assert!(list_wire(&store, None, 42).is_empty());
        assert!(list_wire(&store, Some("A"), 42).is_empty());
    }

    #[test]
    fn revoking_a_partial_row_journals_and_audits_without_publishing_a_pair_change() {
        let path = Scratch::database("permissions-plugin-revoke");
        let store = open(&path);
        install(&store, KEY, "review", &["B"]);
        let (carrier, b_grant): (String, String) = store.sql_for_test(|conn| {
            let original = conn.query_row(
                "SELECT (SELECT grant_id FROM grants WHERE connection_id=?1 AND agent_id IS NULL),
                        (SELECT grant_id FROM grants WHERE connection_id=?1 AND agent_id='B')",
                [CONNECTION],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            conn.execute(
                "INSERT INTO grants (principal,grant_id,connection_id,grantee_principal,agent_id,authority_kind,
                                     risk_ceiling,action_selectors,expires_at,created_at_ms)
                 VALUES ('direct','a-1',?1,?2,'A','invoke','read','[\"search\"]',NULL,1),
                        ('direct','a-2',?1,?2,'A','invoke','read','[\"search\"]',NULL,2),
                        ('direct','a-expired',?1,?2,'A','invoke','read','[\"search\"]',1,3),
                        ('direct','a-poll',?1,?2,'A','poll','read','[\"search\"]',NULL,4)",
                [CONNECTION, PLUGIN_CARRIER],
            )?;
            Ok(original)
        });
        assert_eq!(
            store.catalog_plugin_access_state("A", PACKAGE).unwrap(),
            PluginAccessState::None,
        );
        let listed = list_wire(&store, None, now_ms());
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0]["id"], A_ROW);
        let b_row = listed[1]["id"].as_str().unwrap();
        let b_instance = store
            .catalog_plugin_grant_instance("B", PACKAGE)
            .unwrap()
            .unwrap();
        let mut published = Vec::new();
        let mut revoke = |id| {
            revoke_with_plugin_changes(&store, OPERATOR, id, now_ms(), |changes, _| {
                published.extend(changes);
            })
            .unwrap()
        };
        let held = |ids: &[&str]| {
            RevokeOutcome::Revoked(
                ids.iter()
                    .map(|id| HeldGrant {
                        principal: PLUGIN_OWNER.into(),
                        grant_id: (*id).into(),
                        connection_id: CONNECTION.into(),
                    })
                    .collect(),
            )
        };
        assert_eq!(revoke(A_ROW), held(&["a-1", "a-2"]));
        assert_eq!(revoke(A_ROW), RevokeOutcome::NotFound);
        assert_eq!(journal(&path), ["a-1", "a-2"]);
        assert_eq!(
            store.catalog_plugin_access_state("B", PACKAGE).unwrap(),
            PluginAccessState::Granted,
        );
        assert_eq!(revoke(b_row), held(&[&carrier, &b_grant]));
        assert_eq!(journal(&path), ["a-1", "a-2", &carrier, &b_grant]);
        assert_eq!(published, [loss("B", b_instance)]);
        assert!(list_wire(&store, None, now_ms()).is_empty());
        store.sql_for_test(|conn| {
            let mut query = conn.prepare(
                "SELECT agent_id, count(*) FROM audit_journal
                 WHERE reason_code='permissions_revoke' AND acting_principal=?1 GROUP BY agent_id ORDER BY agent_id",
            )?;
            let audits = query
                .query_map([OPERATOR], |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(audits, [(None, 1), (Some("A".into()), 2), (Some("B".into()), 1)]);
            Ok(())
        });
    }

    fn loss(agent: &str, grant_instance: String) -> PluginPairChange {
        PluginPairChange {
            package: PACKAGE.into(),
            agent_id: agent.into(),
            state: PluginAccessState::None,
            cause: crate::storage::catalog_plugins::PluginPairChangeCause::Revoked,
            grant_instance,
            title: Some("Alpha tools".into()),
            summary: Some("Finds pages in a workspace.".into()),
        }
    }

    #[test]
    fn a_row_resolved_before_reinstall_cannot_revoke_a_different_connection() {
        let path = Scratch::database("permissions-plugin-reinstall");
        let store = open(&path);
        install(&store, KEY, "first", &["A"]);
        let ListedRow::PluginAccess(row) = list(&store, Some("A"), now_ms()).unwrap().remove(0)
        else {
            panic!("expected a plugin row");
        };
        assert_eq!(row.id, A_ROW);
        store
            .apply_catalog_plugins("remove", &[], &BTreeSet::new())
            .unwrap();
        install(&store, "ck__replacement", "second", &["A"]);
        let journal_before = journal(&path);
        assert_eq!(
            revoke_plugin_row(&store, OPERATOR, &row, &mut |_, _| panic!(
                "stale row published a change"
            ))
            .unwrap(),
            RevokeOutcome::NotFound,
        );
        assert_eq!(journal(&path), journal_before);
        assert_eq!(
            store.catalog_plugin_access_state("A", PACKAGE).unwrap(),
            PluginAccessState::Granted,
        );
        let replacement = list_wire(&store, Some("A"), now_ms());
        assert_eq!(replacement.len(), 1);
        assert_ne!(replacement[0]["id"], A_ROW);
    }

    #[test]
    fn failed_revoke_commit_recovers_and_reports_the_loss_once() {
        let path = Scratch::database("permissions-plugin-commit");
        let store = open(&path);
        install(&store, KEY, "review", &["A"]);
        let instance = store
            .catalog_plugin_grant_instance("A", PACKAGE)
            .unwrap()
            .unwrap();
        store.sql_for_test(|conn| conn.execute_batch(
            "CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER fail_revoke_commit AFTER INSERT ON grant_revocations
                WHEN new.revoked_by='reserved:cingulate'
                BEGIN INSERT INTO test_child VALUES (7); END;",
        ));
        let mut published = Vec::new();
        let result = revoke_with_plugin_changes(&store, OPERATOR, A_ROW, now_ms(), |changes, _| {
            assert!(!store.catalog_plugin_awaiting_recovery(CONNECTION));
            assert!(list_wire(&store, None, now_ms()).is_empty());
            published.extend(changes);
        });
        assert!(result.unwrap_err().to_string().contains("FOREIGN KEY"));
        assert_eq!(published, [loss("A", instance)]);
        assert_eq!(journal(&path).len(), 2);
        assert!(store.recover_catalog_plugin_grants().unwrap().is_empty());
        drop(store);
        let reopened = open(&path);
        assert_eq!(
            reopened.catalog_plugin_access_state("A", PACKAGE).unwrap(),
            PluginAccessState::None,
        );
        assert!(list_wire(&reopened, None, now_ms()).is_empty());
    }
}
