use super::*;
use crate::grant_journal::{self, Revocation};
use crate::manifest::Risk;
use crate::storage::fleet_guard::FleetRow;
use crate::storage::history_reports::{self, Press, PressBy};
use cortexkit_fleet_guard::Scope;
use sha2::{Digest, Sha256};
use std::sync::Mutex;

#[path = "records.rs"]
pub(in crate::storage) mod records;

/// The source of a grant that comes from a permission signed for several computers.
const FLEET_RECORD: &str = "fleet_record";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginAccessState {
    None,
    Granted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginPairChangeCause {
    Granted,
    Revoked,
    ToolsChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPairChange {
    pub package: String,
    pub agent_id: String,
    pub state: PluginAccessState,
    pub cause: PluginPairChangeCause,
    /// Opaque equality marker for the two live grant rows, never an input or authorization credential.
    pub grant_instance: String,
    /// The install's display name and one-line summary, read in the same
    /// write that changed access, so a notice for a removed plugin still
    /// names it. `None` when the install has no stored value.
    pub title: Option<String>,
    pub summary: Option<String>,
}

/// Display name and summary by package, for the notices a write reports.
pub(super) type Labels = BTreeMap<String, (Option<String>, Option<String>)>;

/// The stored title and summary of each install, ignoring blank values.
pub(super) fn labels<'a>(installs: impl IntoIterator<Item = &'a Install>) -> Labels {
    let present = |value: &Option<String>| value.clone().filter(|text| !text.trim().is_empty());
    installs
        .into_iter()
        .map(|install| {
            (
                install.package.clone(),
                (
                    present(&install.capability_title),
                    present(&install.capability_summary),
                ),
            )
        })
        .collect()
}

/// [`labels`] for the named packages that are still installed.
pub(super) fn labels_on_conn<'a>(
    conn: &Connection,
    packages: impl IntoIterator<Item = &'a String>,
) -> rusqlite::Result<Labels> {
    let mut installs = Vec::new();
    for package in packages {
        installs.extend(install_for_package(conn, package)?);
    }
    Ok(labels(&installs))
}

/// One installed plugin with the calling agent's access state, as reported
/// by `plugin_access.list`. Entries sort by package name. The tag is the
/// installed manifest's capability tag, the same tag `tool.catalog` matches
/// for that plugin's tools; legacy installs without stored capability
/// metadata carry no tag.
#[derive(Debug, PartialEq, Eq)]
pub struct PluginAccessEntry {
    pub package: String,
    pub state: PluginAccessState,
    /// Assigned-mail limits block use independently of the underlying grant.
    pub limited: bool,
    /// The access comes from a permission that a person signed for several computers.
    pub shared: bool,
    pub tag: Option<String>,
    /// The plugin's name for people, as its package gives it.
    pub title: Option<String>,
    /// The matching Permissions row, even if a partial grant leaves access off.
    pub permission_id: Option<String>,
    /// The signed permission that this Permissions row shows. A device needs it to
    /// turn the plugin off on all of the person's computers.
    pub fleet: Option<FleetRow>,
}

#[derive(Default)]
pub(crate) struct CheckedRevoke {
    pub(crate) revoked_grants: Vec<(String, Option<String>)>,
    pub(crate) pair_changes: Vec<PluginPairChange>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PluginGrantOutcome {
    NotInstalled,
    InstallChanged,
    /// A local server's recorded settings digest is not the one the person saw.
    ServerChanged,
    Applied {
        state: PluginAccessState,
        pair_changes: Vec<PluginPairChange>,
    },
}

pub(super) type PairInstances = BTreeMap<(String, String), String>;

#[derive(Default)]
pub(in crate::storage) struct RecoveryFence {
    writer: Mutex<()>,
    pending: Mutex<Option<PendingRecovery>>,
}

struct PendingRecovery {
    // Connection id -> package. Readers check this without waiting for SQLite.
    packages: BTreeMap<String, String>,
    granted_before: PairInstances,
}

impl RecoveryFence {
    /// Announce revocations of these plugins' grants. One write can do so more than once,
    /// and what a pair was before the first time is what a recovery has to report.
    pub(super) fn begin(&self, packages: BTreeMap<String, String>, granted_before: PairInstances) {
        let mut pending = self.pending.lock().expect("plugin recovery lock");
        let pending = pending.get_or_insert_with(|| PendingRecovery {
            packages: BTreeMap::new(),
            granted_before: PairInstances::new(),
        });
        pending.packages.extend(packages);
        for (pair, instance) in granted_before {
            pending.granted_before.entry(pair).or_insert(instance);
        }
    }

    fn clear(&self) {
        *self.pending.lock().expect("plugin recovery lock") = None;
    }

    fn is_pending(&self, matches: impl FnOnce(&BTreeMap<String, String>) -> bool) -> bool {
        self.pending
            .lock()
            .expect("plugin recovery lock")
            .as_ref()
            .is_some_and(|pending| matches(&pending.packages))
    }
}

#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    InstallReview(&'a str),
    GrantRequest(&'a str),
    GroupLeft(&'a str, i64),
    FleetRecord {
        id: &'a str,
        /// When the person signed. The grant counts as given then, not when this computer
        /// worked it out, so that a removal asked for in between isn't taken for an older one.
        granted_at_ms: i64,
    },
}

impl<'a> Source<'a> {
    fn parts(self) -> (&'static str, &'a str) {
        match self {
            Self::InstallReview(id) => ("install_review", id),
            Self::GrantRequest(id) | Self::GroupLeft(id, _) => ("grant_request", id),
            Self::FleetRecord { id, .. } => (FLEET_RECORD, id),
        }
    }

    fn granted_at_ms(self) -> i64 {
        match self {
            Self::InstallReview(_) | Self::GrantRequest(_) => now_ms(),
            Self::FleetRecord { granted_at_ms, .. } | Self::GroupLeft(_, granted_at_ms) => {
                granted_at_ms
            }
        }
    }
}

#[derive(Clone)]
struct RecordedSource {
    kind: String,
    id: String,
}

impl RecordedSource {
    fn source(&self) -> rusqlite::Result<Source<'_>> {
        match self.kind.as_str() {
            "install_review" => Ok(Source::InstallReview(&self.id)),
            "grant_request" => Ok(Source::GrantRequest(&self.id)),
            FLEET_RECORD => Ok(Source::FleetRecord {
                id: &self.id,
                granted_at_ms: now_ms(),
            }),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

pub(super) struct Served {
    risk: Risk,
    actions: BTreeSet<String>,
}

impl Served {
    pub(super) fn new(manifest: &AppManifest) -> Option<Self> {
        if manifest.tools.is_some() {
            // The grant must cover tools the server offers later: they become
            // usable at once on a catalog plugin, and after the person
            // approves them on a server the person added.
            return Some(Self {
                risk: Risk::Write,
                actions: BTreeSet::from(["*".to_owned()]),
            });
        }
        let actions = || {
            manifest
                .actions_baseline
                .iter()
                .filter(|action| !action.facade_only)
        };
        Some(Self {
            risk: actions().map(|action| action.risk).max()?,
            actions: actions().map(|action| action.name.clone()).collect(),
        })
    }
}

struct Grant {
    id: String,
    agent_id: Option<String>,
    expires_at: Option<i64>,
    risk: Option<Risk>,
    selectors: BTreeSet<String>,
    source: Option<RecordedSource>,
    plugin_invoke: bool,
}

impl Grant {
    fn live(&self, now: i64) -> bool {
        self.expires_at.is_none_or(|expires| expires > now)
    }

    fn complete(&self, served: &Served) -> bool {
        self.expires_at.is_none()
            && self.risk.is_some_and(|risk| served.risk <= risk)
            && self.selectors.is_superset(&served.actions)
    }
}

pub(super) struct Grants(Vec<Grant>);

impl Grants {
    pub(super) fn read(
        conn: &Connection,
        connection: &str,
        removal: bool,
    ) -> rusqlite::Result<Self> {
        let mut query = conn.prepare(
            "SELECT g.grant_id, g.agent_id, g.expires_at, g.risk_ceiling, g.action_selectors,
                    s.source_kind, s.source_id,
                    (g.grantee_principal=?3 AND g.authority_kind='invoke') AS plugin_invoke
             FROM grants g LEFT JOIN plugin_grant_sources s ON s.grant_id=g.grant_id
             WHERE g.principal=?1 AND g.connection_id=?2 AND (plugin_invoke OR ?4)
             ORDER BY g.agent_id, g.grant_id",
        )?;
        let rows = query.query_map((OWNER, connection, PLUGIN_CARRIER, removal), map_grant)?;
        Ok(Self(rows.collect::<rusqlite::Result<_>>()?))
    }

    /// The plugin invoke grants that decide about one Fonso: its own and the
    /// module's. Each call asks for them, so the many grants of other Fonsos
    /// are not read. Catalog lists aren't deciding about a call.
    fn read_for_agent(
        conn: &Connection,
        connection: &str,
        agent_id: &str,
        for_call: bool,
    ) -> rusqlite::Result<Self> {
        let counts = crate::storage::fleet_guard::GRANT_COUNTS_FOR_CALL;
        let mut query = conn.prepare_cached(&format!(
            "SELECT grant_id, agent_id, expires_at, risk_ceiling, action_selectors,
                    NULL, NULL, 1
             FROM grants g
             WHERE principal=?1 AND connection_id=?2 AND (agent_id IS NULL OR agent_id=?3)
               AND grantee_principal=?4 AND authority_kind='invoke' AND (NOT ?5 OR {counts})",
        ))?;
        let rows = query.query_map(
            (OWNER, connection, agent_id, PLUGIN_CARRIER, for_call),
            map_grant,
        )?;
        Ok(Self(rows.collect::<rusqlite::Result<_>>()?))
    }

    /// The plugin invoke grants of every installed plugin, by connection id,
    /// in one query. Each entry holds what [`Self::read`] returns for that
    /// connection without removal rows.
    fn read_installed(conn: &Connection) -> rusqlite::Result<BTreeMap<String, Self>> {
        let mut query = conn.prepare(
            "SELECT g.grant_id, g.agent_id, g.expires_at, g.risk_ceiling, g.action_selectors,
                    s.source_kind, s.source_id, 1 AS plugin_invoke, g.connection_id
             FROM grants g LEFT JOIN plugin_grant_sources s ON s.grant_id=g.grant_id
             WHERE g.principal=?1 AND g.grantee_principal=?2 AND g.authority_kind='invoke'
               AND g.connection_id IN (SELECT connection_id FROM catalog_plugin_installs)
             ORDER BY g.connection_id, g.agent_id, g.grant_id",
        )?;
        let mut rows = query.query((OWNER, PLUGIN_CARRIER))?;
        let mut grants = BTreeMap::<String, Self>::new();
        while let Some(row) = rows.next()? {
            grants
                .entry(row.get(8)?)
                .or_insert_with(|| Self(Vec::new()))
                .0
                .push(map_grant(row)?);
        }
        Ok(grants)
    }

    fn module(&self, served: &Served, now: i64) -> Option<&Grant> {
        let mut modules = self
            .0
            .iter()
            .filter(|grant| grant.plugin_invoke && grant.agent_id.is_none() && grant.live(now));
        let candidate = modules.next()?;
        (modules.next().is_none() && candidate.complete(served)).then_some(candidate)
    }

    // Use the lowest grant id among the calling agent's complete invoke grants;
    // the store reads each agent's rows in that order.
    fn agent_grants<'a>(&'a self, served: &'a Served) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.0
            .iter()
            .filter(|grant| grant.plugin_invoke && grant.complete(served))
            .filter_map(|grant| Some((grant.agent_id.as_deref()?, grant.id.as_str())))
    }

    pub(super) fn pairs(&self, package: &str, served: Option<&Served>, now: i64) -> PairInstances {
        let Some(served) = served else {
            return PairInstances::new();
        };
        let Some(module) = self.module(served, now) else {
            return PairInstances::new();
        };
        let mut pairs = PairInstances::new();
        for (agent, id) in self.agent_grants(served) {
            pairs
                .entry((package.to_owned(), agent.to_owned()))
                .or_insert_with(|| grant_instance(id, &module.id));
        }
        pairs
    }
}

fn map_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<Grant> {
    Ok(Grant {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        expires_at: row.get(2)?,
        risk: Risk::parse(&row.get::<_, String>(3)?),
        selectors: parse_json_column(&row.get::<_, String>(4)?)?,
        source: row
            .get::<_, Option<String>>(5)?
            .zip(row.get(6)?)
            .map(|(kind, id)| RecordedSource { kind, id }),
        plugin_invoke: row.get(7)?,
    })
}

/// Every granted (package, agent) pair across all installed plugins, by the
/// rule [`access_on_conn`] applies to one pair, read with two queries rather
/// than several per plugin. A plugin whose installed manifest is missing or
/// unreadable has no granted pair here; the per-pair reads fail instead.
/// Recovery-pending plugins are not excluded; callers apply that rule.
fn installed_pairs_on_conn(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<BTreeSet<(String, String)>> {
    let mut grants = Grants::read_installed(conn)?;
    let mut query = conn.prepare(
        "SELECT i.package, i.connection_id, m.manifest_json FROM catalog_plugin_installs i
         LEFT JOIN app_manifests m ON m.principal=?1 AND m.key=i.key AND m.plugin_package=i.package",
    )?;
    let installs = query.query_map([CATALOG_PRINCIPAL], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    let mut pairs = BTreeSet::new();
    for install in installs {
        let (package, connection, manifest) = install?;
        let Some(grants) = grants.remove(&connection) else {
            continue;
        };
        let served = manifest
            .and_then(|json| parse_json_column::<AppManifest>(&json).ok())
            .and_then(|manifest| Served::new(&manifest));
        if let Some(served) = served.filter(|served| grants.module(served, now).is_some()) {
            pairs.extend(
                grants
                    .agent_grants(&served)
                    .map(|(agent, _)| (package.clone(), agent.to_owned())),
            );
        }
    }
    Ok(pairs)
}

pub(super) struct JournalIds(BTreeSet<String>);

impl JournalIds {
    pub(super) fn read(store: &PlexusStore) -> rusqlite::Result<Self> {
        let mut ids = BTreeSet::new();
        if let Some(path) = &store.grant_journal {
            grant_journal::scan(path, |entry| {
                ids.insert(entry.grant_id);
                Ok(())
            })
            .map_err(journal_error)?;
        }
        Ok(Self(ids))
    }

    fn blocks(&self, conn: &Connection, id: &str) -> rusqlite::Result<bool> {
        if self.0.contains(id) {
            return Ok(true);
        }
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grant_revocations WHERE principal=?1 AND grant_id=?2)",
            (OWNER, id),
            |row| row.get(0),
        )
    }
}

fn journal_error(error: String) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(error.into())
}

fn grant_instance(agent_grant: &str, module_grant: &str) -> String {
    let mut digest = Sha256::new();
    for id in [agent_grant, module_grant] {
        digest.update((id.len() as u64).to_be_bytes());
        digest.update(id.as_bytes());
    }
    hex::encode(&digest.finalize()[..12])
}

fn grant_id(
    source: Source<'_>,
    agent_id: Option<&str>,
    connection: &str,
    predecessor: Option<&str>,
) -> rusqlite::Result<String> {
    let (kind, id) = source.parts();
    let holder = match agent_id {
        Some(agent) => serde_json::json!({"kind": "agent", "id": agent}),
        None => serde_json::json!({"kind": "module"}),
    };
    let hash = jcs_sqlite_hash(&serde_json::json!({
        "source": {"kind": kind, "id": id}, "holder": holder,
        "connection_id": connection, "predecessor": predecessor,
    }))?;
    Ok(format!(
        "plg_{}",
        hash.strip_prefix("sha256:").expect("tagged JCS hash")
    ))
}

struct Mint {
    grant: Grant,
    source: RecordedSource,
    risk: Risk,
    created_at_ms: i64,
    group_left: bool,
}

impl Mint {
    fn new(
        source: Source<'_>,
        agent_id: Option<&str>,
        connection: &str,
        predecessor: Option<&str>,
        served: &Served,
    ) -> rusqlite::Result<Self> {
        let (kind, id) = source.parts();
        let source_row = RecordedSource {
            kind: kind.into(),
            id: id.into(),
        };
        Ok(Self {
            grant: Grant {
                id: grant_id(source, agent_id, connection, predecessor)?,
                agent_id: agent_id.map(str::to_owned),
                expires_at: None,
                risk: Some(served.risk),
                selectors: served.actions.clone(),
                source: Some(source_row.clone()),
                plugin_invoke: true,
            },
            source: source_row,
            risk: served.risk,
            created_at_ms: source.granted_at_ms(),
            group_left: matches!(source, Source::GroupLeft(..)),
        })
    }

    fn insert(&self, conn: &Connection, key: &str, connection: &str) -> rusqlite::Result<()> {
        let grant = &self.grant;
        let risk = self.risk.to_string();
        let selectors = serde_json::to_string(&grant.selectors)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
        conn.execute(
            "INSERT INTO grants (principal, grant_id, connection_id, grantee_principal,
                                 authority_kind, agent_id, risk_ceiling, action_selectors,
                                 expires_at, generation, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'invoke', ?5, ?6, ?7, NULL, 1, ?8)",
            params![
                OWNER,
                grant.id,
                connection,
                PLUGIN_CARRIER,
                grant.agent_id,
                risk,
                selectors,
                self.created_at_ms
            ],
        )?;
        conn.execute(
            "INSERT INTO plugin_grant_sources (grant_id, source_kind, source_id) VALUES (?1, ?2, ?3)",
            (&grant.id, &self.source.kind, &self.source.id),
        )?;
        let mut audit =
            AuditRecord::ceremony(OWNER, Some(key), Some(connection), "grant", &risk, None);
        audit.agent_id.clone_from(&grant.agent_id);
        audit.request_id = Some(self.source.id.clone());
        if self.group_left {
            audit.actor = "plexus".into();
            audit.reason_code = crate::storage::target_rules::GROUP_LEFT_REASON.into();
            audit.gate = None;
            audit.args_redaction_summary = None;
        }
        append_audit_on_conn(conn, &audit, None, None, None, None)
    }
}

pub(super) struct GrantPlan {
    connection: String,
    kept: Grants,
    revoked: Vec<Grant>,
    mints: Vec<Mint>,
}

pub(super) struct Guard<'a> {
    pub(super) conn: &'a Connection,
    pub(super) journal: &'a JournalIds,
}

impl GrantPlan {
    pub(super) fn new(connection: &str, kept: Grants) -> Self {
        Self {
            connection: connection.into(),
            kept,
            revoked: Vec::new(),
            mints: Vec::new(),
        }
    }

    pub(super) fn revoke_all(&mut self) {
        self.revoked.append(&mut self.kept.0);
    }

    pub(super) fn revoke_agent(&mut self, agent: &str, now: i64) {
        let mut live_agents = self
            .kept
            .0
            .iter()
            .filter(|grant| grant.live(now))
            .filter_map(|grant| grant.agent_id.as_deref());
        let Some(first) = live_agents.next() else {
            return;
        };
        let last_agent = first == agent && live_agents.all(|other| other == agent);
        self.extract(|grant| {
            grant.live(now)
                && match grant.agent_id.as_deref() {
                    Some(holder) => holder == agent,
                    None => last_agent,
                }
        });
    }

    fn extract(&mut self, revoke: impl Fn(&Grant) -> bool) {
        for grant in std::mem::take(&mut self.kept.0) {
            if revoke(&grant) {
                self.revoked.push(grant);
            } else {
                self.kept.0.push(grant);
            }
        }
    }

    fn record_mint(&mut self, mint: Mint) {
        let grant = &mint.grant;
        self.kept.0.push(Grant {
            id: grant.id.clone(),
            agent_id: grant.agent_id.clone(),
            expires_at: grant.expires_at,
            risk: grant.risk,
            selectors: grant.selectors.clone(),
            source: grant.source.clone(),
            plugin_invoke: true,
        });
        self.mints.push(mint);
    }

    fn blocked(&self, guard: &Guard<'_>, mint: &Mint) -> rusqlite::Result<bool> {
        let id = &mint.grant.id;
        // A row we plan to revoke is not a candidate for reinsertion, even
        // though it has not yet reached the durable journal.
        if self
            .revoked
            .iter()
            .chain(&self.kept.0)
            .any(|grant| &grant.id == id)
        {
            return Ok(true);
        }
        guard.journal.blocks(guard.conn, id)
    }

    pub(super) fn upgrade(
        &mut self,
        guard: &Guard<'_>,
        prior: Option<&Served>,
        next: Option<&Served>,
        now: i64,
    ) -> rusqlite::Result<()> {
        let (Some(prior), Some(next)) = (prior, next) else {
            self.revoke_all();
            return Ok(());
        };
        let Some(module) = self.kept.module(prior, now) else {
            self.revoke_all();
            return Ok(());
        };
        if guard.journal.blocks(guard.conn, &module.id)? {
            self.revoke_all();
            return Ok(());
        }
        let mut replacement_agents = BTreeMap::new();
        for grant in &self.kept.0 {
            let (Some(agent), Some(source)) = (&grant.agent_id, &grant.source) else {
                continue;
            };
            if !grant.complete(prior)
                || replacement_agents.contains_key(agent)
                || guard.journal.blocks(guard.conn, &grant.id)?
            {
                continue;
            }
            let mint = Mint::new(
                source.source()?,
                Some(agent),
                &self.connection,
                Some(&grant.id),
                next,
            )?;
            if !self.blocked(guard, &mint)? {
                replacement_agents.insert(agent.clone(), mint);
            }
        }
        let mut replacements = None;
        if let Some(first) = replacement_agents.values().next() {
            let source = module.source.as_ref().unwrap_or(&first.source).source()?;
            let mint = Mint::new(source, None, &self.connection, Some(&module.id), next)?;
            if !self.blocked(guard, &mint)? {
                replacements = Some(mint);
            }
        }
        self.revoke_all();
        if let Some(module) = replacements {
            self.record_mint(module);
            for mint in replacement_agents.into_values() {
                self.record_mint(mint);
            }
        }
        Ok(())
    }

    pub(super) fn pair(
        &mut self,
        guard: &Guard<'_>,
        served: &Served,
        now: i64,
        source: Source<'_>,
        agent: &str,
    ) -> rusqlite::Result<()> {
        let module = self.kept.module(served, now);
        let reuse = match module {
            Some(module) => !guard.journal.blocks(guard.conn, &module.id)?,
            None => false,
        };
        if reuse {
            for grant in
                self.kept.0.iter().filter(|grant| {
                    grant.agent_id.as_deref() == Some(agent) && grant.complete(served)
                })
            {
                if !guard.journal.blocks(guard.conn, &grant.id)? {
                    return Ok(());
                }
            }
        }

        let agent_mint = Mint::new(source, Some(agent), &self.connection, None, served)?;
        if self.blocked(guard, &agent_mint)? {
            return Ok(());
        }
        if reuse {
            self.extract(|grant| grant.agent_id.as_deref() == Some(agent));
        } else {
            let module_mint = Mint::new(source, None, &self.connection, None, served)?;
            if self.blocked(guard, &module_mint)? {
                return Ok(());
            }
            self.revoke_all();
            self.record_mint(module_mint);
        }
        self.record_mint(agent_mint);
        Ok(())
    }

    pub(super) fn journal_and_revoke(
        &mut self,
        store: &PlexusStore,
        conn: &Connection,
        actor: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        self.revoked.sort_by(|a, b| {
            let rank = |grant: &Grant| !(grant.plugin_invoke && grant.agent_id.is_none());
            rank(a)
                .cmp(&rank(b))
                .then(a.agent_id.cmp(&b.agent_id))
                .then(a.id.cmp(&b.id))
        });
        for grant in &self.revoked {
            revoke_on_conn(store, conn, &grant.id, actor, now)?;
        }
        Ok(())
    }

    pub(super) fn mint(&self, conn: &Connection, key: &str) -> rusqlite::Result<()> {
        for mint in &self.mints {
            mint.insert(conn, key, &self.connection)?;
        }
        Ok(())
    }
}

fn revoke_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    id: &str,
    actor: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let entry = Revocation {
        principal: OWNER.into(),
        grant_id: id.into(),
        revoked_at_ms: now,
    };
    grant_journal::revoke_on_conn(conn, store.grant_journal.as_deref(), &entry, actor)
}

fn one_package(install: &Install) -> BTreeMap<String, String> {
    BTreeMap::from([(install.connection_id.clone(), install.package.clone())])
}

pub(super) fn pair_changes(
    before: &PairInstances,
    after: &PairInstances,
    labels: &Labels,
) -> Vec<PluginPairChange> {
    let transitions = |from: &PairInstances, other: &PairInstances, state| {
        from.iter()
            .filter(|(key, _)| !other.contains_key(*key))
            .map(|(key, instance)| labelled(key, state, instance, labels))
            .collect::<Vec<_>>()
    };
    let mut changes = transitions(before, after, PluginAccessState::None)
        .into_iter()
        .chain(transitions(after, before, PluginAccessState::Granted))
        .collect::<Vec<_>>();
    changes.sort_unstable_by(|a, b| (&a.package, &a.agent_id).cmp(&(&b.package, &b.agent_id)));
    changes
}

fn labelled(
    (package, agent_id): &(String, String),
    state: PluginAccessState,
    grant_instance: &str,
    labels: &Labels,
) -> PluginPairChange {
    let (title, summary) = labels.get(package).cloned().unwrap_or_default();
    PluginPairChange {
        package: package.clone(),
        agent_id: agent_id.clone(),
        state,
        cause: match state {
            PluginAccessState::Granted => PluginPairChangeCause::Granted,
            PluginAccessState::None => PluginPairChangeCause::Revoked,
        },
        grant_instance: grant_instance.into(),
        title,
        summary,
    }
}

pub(super) fn current_pairs<'a>(
    conn: &Connection,
    packages: impl IntoIterator<Item = &'a String>,
    now: i64,
) -> rusqlite::Result<PairInstances> {
    let mut pairs = PairInstances::new();
    for package in packages {
        if let Some(install) = install_for_package(conn, package)? {
            let served = Served::new(&installed_manifest(conn, &install)?);
            let grants = Grants::read(conn, &install.connection_id, false)?;
            pairs.extend(grants.pairs(package, served.as_ref(), now));
        }
    }
    Ok(pairs)
}

/// The agents that may use the plugin installed on `connection_id` now, each
/// with its grant instance. Like the granted pairs, a plugin that is gone or
/// whose manifest can't be read has none.
pub(in crate::storage) fn agents_with_access_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> rusqlite::Result<BTreeMap<String, String>> {
    let install = conn
        .query_row(
            &format!(
                "SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs WHERE connection_id=?1"
            ),
            [connection_id],
            map_install,
        )
        .optional()?;
    let Some(install) = install else {
        return Ok(BTreeMap::new());
    };
    let served = installed_manifest(conn, &install)
        .ok()
        .and_then(|manifest| Served::new(&manifest));
    let pairs = Grants::read(conn, connection_id, false)?.pairs(
        &install.package,
        served.as_ref(),
        now_ms(),
    );
    let agents = pairs
        .into_iter()
        .map(|((_, agent), instance)| (agent, instance));
    Ok(agents.collect())
}

/// The agent's grant instance for one installed plugin, present only when a
/// live module grant covers the served actions and a complete agent grant
/// names the agent. Shared by `get` and `list` so the two cannot disagree.
fn access_on_conn(
    conn: &Connection,
    install: &Install,
    agent_id: &str,
) -> rusqlite::Result<Option<String>> {
    let manifest = installed_manifest(conn, install)?;
    grant_instance_for_manifest(conn, &install.connection_id, &manifest, agent_id)
}

/// Whether this agent may use the plugin installed on `connection_id` now. `None` means that no
/// plugin is installed there.
pub(in crate::storage) fn agent_may_use_on_conn(
    conn: &Connection,
    connection_id: &str,
    agent_id: &str,
) -> rusqlite::Result<Option<bool>> {
    let install = conn
        .query_row(
            &format!(
                "SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs WHERE connection_id=?1"
            ),
            [connection_id],
            map_install,
        )
        .optional()?;
    install
        .map(|install| Ok(access_on_conn(conn, &install, agent_id)?.is_some()))
        .transpose()
}

pub(super) fn access_for_manifest(
    conn: &Connection,
    connection_id: &str,
    manifest: &AppManifest,
    agent_id: &str,
) -> rusqlite::Result<PluginAccessState> {
    Ok(
        if grant_instance_for_manifest(conn, connection_id, manifest, agent_id)?.is_some() {
            PluginAccessState::Granted
        } else {
            PluginAccessState::None
        },
    )
}

fn grant_instance_for_manifest(
    conn: &Connection,
    connection_id: &str,
    manifest: &AppManifest,
    agent_id: &str,
) -> rusqlite::Result<Option<String>> {
    let served = Served::new(manifest);
    let grants = Grants::read(conn, connection_id, false)?;
    Ok(served.as_ref().and_then(|served| {
        let module = grants.module(served, now_ms())?;
        let (_, agent) = grants
            .agent_grants(served)
            .find(|(holder, _)| *holder == agent_id)?;
        Some(grant_instance(agent, &module.id))
    }))
}

/// Queue one press that gave these Fonsos the plugin or the added server.
pub(super) fn report_access_on_conn<'a>(
    conn: &Connection,
    install: &Install,
    agents: impl IntoIterator<Item = &'a str>,
    press: Press,
    by: PressBy,
    now: i64,
) -> rusqlite::Result<bool> {
    let rows = history_reports::snapshot(|| {
        agents
            .into_iter()
            .map(|agent| {
                let granted_at_ms = conn.query_row(
                    "SELECT max(created_at_ms) FROM grants
                     WHERE principal=?1 AND connection_id=?2 AND agent_id=?3",
                    (OWNER, &install.connection_id, agent),
                    |row| row.get(0),
                )?;
                crate::permissions::plugin_access_row_on_conn(conn, agent, install, granted_at_ms)
            })
            .collect()
    });
    history_reports::enqueue(conn, now, press, by, false, rows.unwrap_or_default())
}

impl PlexusStore {
    pub(in crate::storage) fn plugin_write<T>(
        &self,
        changes_overview: bool,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _writer = self
            .plugin_recovery
            .writer
            .lock()
            .expect("plugin writer lock");
        if self.plugin_recovery.is_pending(|_| true) {
            return Err(StoreError::Backend(
                "plugin grant recovery is pending".into(),
            ));
        }
        // The connections overview shows how many agents each plugin is granted
        // to, so any write that moves a granted pair must wake its watchers,
        // even when the write is not otherwise an overview change. So must one
        // that only changes whether the access counts on several computers.
        let result = self.inner.with_conn_fenced(|conn| {
            let rows_before = conn.total_changes();
            let pairs_before = installed_pairs_on_conn(conn, now_ms())?;
            let shared_before = records::shared_pairs_on_conn(conn)?;
            let value = work(conn)?;
            access_requests::follow_grants_on_conn(conn)?;
            open_questions::end_unfounded_questions_on_conn(conn)?;
            let changed = (changes_overview && conn.total_changes() != rows_before)
                || installed_pairs_on_conn(conn, now_ms())? != pairs_before
                || records::shared_pairs_on_conn(conn)? != shared_before;
            Ok((value, changed))
        });
        // A write that began recovery hid its plugin's grants from readers
        // until now, so a reader may have counted them as gone meanwhile.
        let began_recovery = self.plugin_recovery.is_pending(|_| true);
        match result {
            Ok((value, changed)) => {
                self.plugin_recovery.clear();
                if changed || began_recovery {
                    self.inner.mark_overview_structure();
                }
                Ok(value)
            }
            Err(error) => {
                if began_recovery {
                    self.inner.mark_overview_structure();
                }
                Err(error)
            }
        }
    }

    /// How many agents each installed plugin is granted to, by package, read
    /// in the caller's transaction. Counts the pairs
    /// [`Self::catalog_plugin_access_list`] reports as granted, including its
    /// rule that a plugin awaiting grant recovery has no granted agent; the
    /// caller passes the result through
    /// [`Self::without_recovering_plugin_counts`] after its read ends.
    pub(in crate::storage) fn plugin_grant_counts_on_conn(
        &self,
        conn: &Connection,
    ) -> rusqlite::Result<BTreeMap<String, usize>> {
        let mut counts = BTreeMap::new();
        for install in installs_on_conn(conn)? {
            counts.insert(install.package, 0);
        }
        for (package, _) in installed_pairs_on_conn(conn, now_ms())? {
            *counts.entry(package).or_default() += 1;
        }
        Ok(self.without_recovering_plugin_counts(counts))
    }

    /// Zero the counts of plugins whose grant recovery is pending. Applied
    /// again after the read, as the access reads do, because recovery can
    /// begin while the read is running.
    pub(in crate::storage) fn without_recovering_plugin_counts(
        &self,
        mut counts: BTreeMap<String, usize>,
    ) -> BTreeMap<String, usize> {
        for (package, count) in &mut counts {
            if self
                .plugin_recovery
                .is_pending(|packages| packages.values().any(|name| name == package))
            {
                *count = 0;
            }
        }
        counts
    }

    pub fn catalog_plugin_awaiting_recovery(&self, connection_id: &str) -> bool {
        self.plugin_recovery
            .is_pending(|packages| packages.contains_key(connection_id))
    }

    pub fn catalog_plugin_access_state(
        &self,
        agent_id: &str,
        package: &str,
    ) -> Result<PluginAccessState, StoreError> {
        Ok(
            if self
                .catalog_plugin_grant_instance(agent_id, package)?
                .is_some()
            {
                PluginAccessState::Granted
            } else {
                PluginAccessState::None
            },
        )
    }

    pub fn catalog_plugin_grant_instance(
        &self,
        agent_id: &str,
        package: &str,
    ) -> Result<Option<String>, StoreError> {
        let pending = || {
            self.plugin_recovery
                .is_pending(|packages| packages.values().any(|name| name == package))
        };
        if pending() {
            return Ok(None);
        }
        let instance = self.inner.with_read(|conn| {
            let Some(install) = install_for_package(conn, package)? else {
                return Ok(None);
            };
            access_on_conn(conn, &install, agent_id)
        })?;
        Ok(instance.filter(|_| !pending()))
    }

    /// One entry per installed plugin, sorted by package, with the state
    /// `catalog_plugin_access_state` reports for that pair, except Gmail is
    /// omitted for a Fonso whose mail is restricted. Every entry is
    /// read in a single store transaction, never one call per package.
    /// Connections that are not catalog plugin installs never appear.
    pub fn catalog_plugin_access_list(
        &self,
        agent_id: &str,
    ) -> Result<Vec<PluginAccessEntry>, StoreError> {
        self.catalog_plugin_access_rows(agent_id, false)
    }

    pub fn catalog_plugin_access_for_operator(
        &self,
        agent_id: &str,
    ) -> Result<Vec<PluginAccessEntry>, StoreError> {
        self.catalog_plugin_access_rows(agent_id, true)
    }

    fn catalog_plugin_access_rows(
        &self,
        agent_id: &str,
        include_limited: bool,
    ) -> Result<Vec<PluginAccessEntry>, StoreError> {
        self.inner.with_read(|conn| {
            let restricted = crate::storage::mail_limits::is_limited_on_conn(conn, agent_id)?;
            let mut installs = Vec::new();
            for install in installs_on_conn(conn)? {
                let limited = restricted
                    && crate::storage::mail_limits::connection_is_gmail_on_conn(
                        conn,
                        OWNER,
                        &install.connection_id,
                    )?;
                if include_limited || !limited {
                    installs.push((install, limited));
                }
            }
            if installs.is_empty() {
                return Ok(Vec::new());
            }
            let now = now_ms();
            let mut permission_ids =
                crate::permissions::plugin_permission_ids_on_conn(self, conn, agent_id, now)?;
            let mut signed = if permission_ids.is_empty() {
                BTreeMap::new()
            } else {
                self.fleet_rows_on_conn(conn, now)?
            };
            installs
                .into_iter()
                .map(|(install, limited)| {
                    let pending = || {
                        self.plugin_recovery.is_pending(|packages| {
                            packages.values().any(|name| name == &install.package)
                        })
                    };
                    let state = if !pending()
                        && access_on_conn(conn, &install, agent_id)?.is_some()
                        && !pending()
                    {
                        PluginAccessState::Granted
                    } else {
                        PluginAccessState::None
                    };
                    let shared = state == PluginAccessState::Granted
                        && records::record_agents_on_conn(conn, &install.connection_id)?
                            .contains(agent_id);
                    let permission_id = permission_ids
                        .remove(&install.connection_id)
                        .filter(|_| !self.catalog_plugin_awaiting_recovery(&install.connection_id));
                    let fleet = permission_id.as_ref().and_then(|_| {
                        signed.remove(&(agent_id.to_owned(), install.package.clone()))
                    });
                    Ok(PluginAccessEntry {
                        tag: install.capability_tag.clone(),
                        title: install.capability_title,
                        package: install.package,
                        state,
                        limited,
                        shared,
                        permission_id,
                        fleet,
                    })
                })
                .collect()
        })
    }

    /// Granted pairs in (package, agent) order, excluding plugins with grant
    /// recovery pending, just as the individual access reads do.
    pub fn granted_catalog_plugin_pairs(&self) -> Result<BTreeSet<(String, String)>, StoreError> {
        Ok(self
            .granted_catalog_plugin_pair_instances()?
            .into_keys()
            .collect())
    }

    /// Granted pairs and their instances, together in one read for offer notices.
    pub fn granted_catalog_plugin_pair_instances(
        &self,
    ) -> Result<BTreeMap<(String, String), String>, StoreError> {
        let pending = |package: &String| {
            self.plugin_recovery
                .is_pending(|packages| packages.values().any(|name| name == package))
        };
        self.inner.with_read(|conn| {
            let packages = installs_on_conn(conn)?
                .into_iter()
                .map(|install| install.package)
                .filter(|package| !pending(package))
                .collect::<Vec<_>>();
            let mut pairs = current_pairs(conn, &packages, now_ms())?;
            pairs.retain(|(package, _), _| !pending(package));
            Ok(pairs)
        })
    }

    /// Include revoked plugin grants so startup can clear reports that were
    /// not sent before the process stopped. Revocation snapshots retain the
    /// grantee at the time of revocation, including the former carrier.
    pub fn catalog_plugin_grant_agents(&self) -> Result<BTreeSet<String>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "WITH plugin_grants AS (
                     SELECT grant_id, connection_id, agent_id FROM grants
                     WHERE principal=?1 AND grantee_principal=?2 AND authority_kind='invoke'
                     UNION ALL
                     SELECT grant_id, connection_id, agent_id FROM grant_revocations
                     WHERE principal=?1 AND grantee_principal IN (?2, ?3) AND authority_kind='invoke'
                 )
                 SELECT DISTINCT agent_id FROM plugin_grants
                 WHERE agent_id IS NOT NULL AND (
                     connection_id IN (SELECT connection_id FROM catalog_plugin_installs)
                     OR grant_id IN (SELECT grant_id FROM plugin_grant_sources)
                 )",
            )?;
            let agents = query.query_map(
                (OWNER, PLUGIN_CARRIER, crate::github::PREFRONTAL_PRINCIPAL),
                |row| row.get(0),
            )?;
            agents.collect()
        })
    }

    /// Retry after a failed plugin write and before a subsequent apply or access
    /// change. Returns the pairs that lost access, once. Opening the store never
    /// reports them: only the process that saw the failure publishes them.
    pub fn recover_catalog_plugin_grants(&self) -> Result<Vec<PluginPairChange>, StoreError> {
        Ok(self
            .recover_pending_catalog_plugin_grants()?
            .unwrap_or_default())
    }

    /// Like `recover_catalog_plugin_grants`, but distinguishes completed
    /// recovery without a pair change from having no recovery work to do.
    pub fn recover_pending_catalog_plugin_grants(
        &self,
    ) -> Result<Option<Vec<PluginPairChange>>, StoreError> {
        let _writer = self
            .plugin_recovery
            .writer
            .lock()
            .expect("plugin writer lock");
        let (packages, before) = {
            let pending = self
                .plugin_recovery
                .pending
                .lock()
                .expect("plugin recovery lock");
            let Some(pending) = pending.as_ref() else {
                return Ok(None);
            };
            (pending.packages.clone(), pending.granted_before.clone())
        };
        let (after, names) = self.inner.with_conn_fenced(|conn| {
            if let Some(path) = self.grant_journal.as_deref() {
                grant_journal::scan(path, |entry| {
                    grant_journal::apply(conn, &entry)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                })
                .map_err(journal_error)?;
            }
            access_requests::follow_grants_on_conn(conn)?;
            Ok((
                current_pairs(conn, packages.values(), now_ms())?,
                labels_on_conn(conn, packages.values())?,
            ))
        })?;
        self.plugin_recovery.clear();
        // Readers counted the recovering plugins as having no granted agent.
        self.inner.mark_overview_structure();
        Ok(Some(
            before
                .iter()
                .filter(|(key, _)| !after.contains_key(*key))
                .map(|(key, instance)| labelled(key, PluginAccessState::None, instance, &names))
                .collect(),
        ))
    }

    /// The caller has already confirmed this specific install with the operator.
    pub fn grant_catalog_plugin_access(
        &self,
        agent_id: &str,
        package: &str,
        manifest_sha256: &str,
        request_id: &str,
    ) -> Result<PluginGrantOutcome, StoreError> {
        self.switch_on_catalog_plugin_access(
            agent_id,
            package,
            manifest_sha256,
            None,
            request_id,
            None,
        )
    }

    /// Grant like [`Self::grant_catalog_plugin_access`]. For a local server,
    /// `server_digest` is the settings digest the person saw; the grant is
    /// refused with [`PluginGrantOutcome::ServerChanged`] unless it is still
    /// the recorded one, checked in the same write as the grant. With `by`, the
    /// history hears about the press if it gave the Fonso something.
    pub fn switch_on_catalog_plugin_access(
        &self,
        agent_id: &str,
        package: &str,
        manifest_sha256: &str,
        server_digest: Option<&str>,
        request_id: &str,
        by: Option<PressBy>,
    ) -> Result<PluginGrantOutcome, StoreError> {
        let mut reported = false;
        let outcome = self.plugin_write(false, |conn| {
            let now = now_ms();
            let Some(install) = install_for_package(conn, package)?.filter(|install| {
                install.capability_tag.is_some() && install.capability_title.is_some()
            }) else {
                return Ok(PluginGrantOutcome::NotInstalled);
            };
            if install.manifest_sha256 != manifest_sha256 {
                return Ok(PluginGrantOutcome::InstallChanged);
            }
            // A local server needs the digest the person saw, and a local
            // server whose record cannot be read is refused.
            match super::added::local_server_on_conn(conn, OWNER, &install.connection_id)? {
                super::added::LocalServer::NotLocal => {}
                super::added::LocalServer::Unreadable => {
                    return Ok(PluginGrantOutcome::ServerChanged);
                }
                super::added::LocalServer::Record(record) => {
                    if server_digest != Some(record.server_digest.as_str()) {
                        return Ok(PluginGrantOutcome::ServerChanged);
                    }
                }
            }
            let manifest = installed_manifest(conn, &install)?;
            let Some(served) = Served::new(&manifest) else {
                return Ok(PluginGrantOutcome::NotInstalled);
            };
            let grants = Grants::read(conn, &install.connection_id, false)?;
            let before = grants.pairs(package, Some(&served), now);
            let journal = JournalIds::read(self)?;
            let mut plan = GrantPlan::new(&install.connection_id, grants);
            plan.pair(
                &Guard {
                    conn,
                    journal: &journal,
                },
                &served,
                now,
                Source::GrantRequest(request_id),
                agent_id,
            )?;
            if !plan.revoked.is_empty() {
                self.plugin_recovery
                    .begin(one_package(&install), before.clone());
            }
            plan.journal_and_revoke(self, conn, "operator", now)?;
            plan.mint(conn, &install.key)?;
            let after = current_pairs(conn, [&install.package], now)?;
            let pair = (package.into(), agent_id.into());
            let state = if after.contains_key(&pair) {
                PluginAccessState::Granted
            } else {
                PluginAccessState::None
            };
            if let Some(by) =
                by.filter(|_| state == PluginAccessState::Granted && !before.contains_key(&pair))
            {
                reported =
                    report_access_on_conn(conn, &install, [agent_id], Press::PluginOn, by, now)?;
            }
            Ok(PluginGrantOutcome::Applied {
                state,
                pair_changes: pair_changes(&before, &after, &labels([&install])),
            })
        })?;
        self.wake_history_reports(reported);
        Ok(outcome)
    }

    /// Read the title for a revoke prompt only when the agent has a permission
    /// to remove. A signed permission can still count on another computer, or
    /// once this one catches up, even without a local grant. This read never
    /// runs journal recovery.
    pub fn catalog_plugin_revoke_title(
        &self,
        agent_id: &str,
        package: &str,
    ) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            let Some(install) = install_for_package(conn, package)? else {
                return Ok(None);
            };
            let now = now_ms();
            let grants = Grants::read(conn, &install.connection_id, false)?;
            let local = grants
                .0
                .iter()
                .any(|grant| grant.live(now) && grant.agent_id.as_deref() == Some(agent_id));
            if !local
                && self
                    .plugin_access_signed_at_on_conn(conn, agent_id, package, now)?
                    .is_none()
            {
                return Ok(None);
            }
            let title = match install.capability_title {
                Some(title) => title,
                None => installed_manifest(conn, &install)?.name,
            };
            Ok(Some(title))
        })
    }

    /// Revoke the agent's invoke grants, retaining the shared module grant
    /// while another agent still holds a live invoke grant. A permission that
    /// was given for several computers ends on all of them.
    pub fn revoke_catalog_plugin_access(
        &self,
        agent_id: &str,
        package: &str,
        actor: &str,
    ) -> Result<Vec<PluginPairChange>, StoreError> {
        Ok(self
            .revoke_catalog_plugin_access_checked(agent_id, package, None, actor, Scope::Fleet)?
            .map_or_else(Vec::new, |result| result.pair_changes))
    }

    /// The access switch, unlike revocation from the Permissions page, owns its history line.
    pub fn switch_off_catalog_plugin_access(
        &self,
        agent_id: &str,
        package: &str,
        actor: &str,
        by: PressBy,
    ) -> Result<Vec<PluginPairChange>, StoreError> {
        let (changes, reported) = self.fleet_write(|conn| {
            let Some(install) = install_for_package(conn, package)? else {
                return Ok((Vec::new(), false));
            };
            let now = now_ms();
            // Read while the plugin is still visible; starting recovery hides every Fonso's row.
            let removed = history_reports::snapshot(|| {
                crate::permissions::plugin_off_row_on_conn(self, conn, agent_id, &install, now)
            })
            .flatten();
            let mut reported = false;
            if let Some((row, shared)) = removed {
                reported =
                    history_reports::enqueue(conn, now, Press::PluginOff, by, shared, vec![row])?;
            }
            let changes = self
                .revoke_catalog_plugin_access_at(
                    conn,
                    agent_id,
                    package,
                    None,
                    actor,
                    (Scope::Fleet, now),
                )?
                .map_or_else(Vec::new, |result| result.pair_changes);
            Ok((changes, reported))
        })?;
        self.wake_history_reports(reported);
        Ok(changes)
    }

    /// Permissions rows identify a connection, not just a package. Check that
    /// the package still owns that connection in the same transaction as the revoke.
    /// `None` is a stale or missing install; a matched install can be a no-op.
    pub(crate) fn revoke_catalog_plugin_access_checked(
        &self,
        agent_id: &str,
        package: &str,
        expected_connection: Option<&str>,
        actor: &str,
        reach: Scope,
    ) -> Result<Option<CheckedRevoke>, StoreError> {
        self.fleet_write(|conn| {
            self.revoke_catalog_plugin_access_on(
                conn,
                agent_id,
                package,
                expected_connection,
                actor,
                reach,
            )
        })
    }

    pub(crate) fn revoke_catalog_plugin_access_on(
        &self,
        conn: &Connection,
        agent_id: &str,
        package: &str,
        expected_connection: Option<&str>,
        actor: &str,
        reach: Scope,
    ) -> rusqlite::Result<Option<CheckedRevoke>> {
        self.revoke_catalog_plugin_access_at(
            conn,
            agent_id,
            package,
            expected_connection,
            actor,
            (reach, now_ms()),
        )
    }

    fn revoke_catalog_plugin_access_at(
        &self,
        conn: &Connection,
        agent_id: &str,
        package: &str,
        expected_connection: Option<&str>,
        actor: &str,
        (reach, now): (Scope, i64),
    ) -> rusqlite::Result<Option<CheckedRevoke>> {
        let Some(install) = install_for_package(conn, package)? else {
            return Ok(None);
        };
        if expected_connection.is_some_and(|id| id != install.connection_id) {
            return Ok(None);
        }
        let served = Served::new(&installed_manifest(conn, &install)?);
        let grants = Grants::read(conn, &install.connection_id, false)?;
        let before = grants.pairs(package, served.as_ref(), now);
        let mut plan = GrantPlan::new(&install.connection_id, grants);
        plan.revoke_agent(agent_id, now);
        let mut result = CheckedRevoke::default();
        if !plan.revoked.is_empty() {
            self.plugin_recovery
                .begin(one_package(&install), before.clone());
            plan.journal_and_revoke(self, conn, actor, now)?;
            let after = current_pairs(conn, [&install.package], now)?;
            result.pair_changes = pair_changes(&before, &after, &labels([&install]));
            result.revoked_grants = plan
                .revoked
                .into_iter()
                .map(|grant| (grant.id, grant.agent_id))
                .collect();
        }
        // Also when nothing was left to revoke here: a paused permission has no
        // grants now, and would come back.
        result.pair_changes.extend(self.remove_from_records_on_conn(
            conn,
            &BTreeSet::from([agent_id.to_owned()]),
            package,
            reach,
            now,
        )?);
        Ok(Some(result))
    }

    /// Admin revocation of a single grant. `None` means the target is not a
    /// grant on a catalog plugin connection; the caller can use ordinary revoke.
    /// Access that came from a record ends on this computer in the record too,
    /// because the grant would otherwise be worked out from it again.
    pub fn revoke_catalog_plugin_grant_audited(
        &self,
        principal: &str,
        grant_id: &str,
        actor: &str,
        by: PressBy,
        audit: &dyn Fn(&GrantSummary) -> AuditRecord,
    ) -> Result<Option<Vec<PluginPairChange>>, StoreError> {
        if principal != OWNER {
            return Ok(None);
        }
        let (changes, reported) = self.fleet_write(|conn| {
            let target: Option<(String, Option<String>)> = conn.query_row(
                "SELECT i.package, g.agent_id FROM grants g JOIN catalog_plugin_installs i USING (connection_id)
                 WHERE g.principal=?1 AND g.grant_id=?2",
                (principal, grant_id), |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?;
            let Some((package, agent_id)) = target else {
                return Ok((None, false));
            };
            let Some(install) = install_for_package(conn, &package)? else {
                return Ok((None, false));
            };
            let now = now_ms();
            let before = current_pairs(conn, [&package], now)?;
            let Some(summary) = crate::storage::grants_store::grant_summary_on_conn(
                conn, principal, grant_id, now,
            )?
            else {
                return Ok((None, false));
            };
            let rows = history_reports::snapshot(|| {
                crate::permissions::plugin_grant_removal_rows(self, conn, &install.connection_id, agent_id.as_deref(), now)
            });
            self.plugin_recovery
                .begin(one_package(&install), before.clone());
            if revoke_on_conn(self, conn, grant_id, actor, now)? {
                append_audit_for(conn, Some(audit), &summary)?;
            }
            match agent_id {
                Some(agent) => self.remove_from_records_on_conn(
                    conn,
                    &BTreeSet::from([agent]),
                    &package,
                    Scope::ThisComputer,
                    now,
                )?,
                // Without the grant they share, no Fonso has access.
                None => self.remove_records_of_connection_on_conn(
                    conn,
                    &install.connection_id,
                    &package,
                    now,
                )?,
            };
            let after = current_pairs(conn, [&package], now)?;
            // The permissions page can show a row even when its grants aren't enough to call
            // the plugin. Check the remaining grants directly, since the page hides this plugin
            // until the write commits.
            let rows = rows.filter(|rows| !rows.is_empty()).and_then(|rows| {
                history_reports::snapshot(|| {
                    let grants = Grants::read(conn, &install.connection_id, false)?;
                    let live: Vec<_> = grants.0.iter().filter(|grant| grant.live(now)).collect();
                    let carrier = live.iter().any(|grant| grant.agent_id.is_none());
                    Ok(rows.into_iter().filter_map(|(agent, row)| {
                        (!carrier || !live.iter().any(|grant| grant.agent_id.as_deref() == Some(agent.as_str()))).then_some(row)
                    }).collect())
                })
            }).unwrap_or_default();
            let reported = history_reports::enqueue(conn, now, Press::CommandTook, by, false, rows)?;
            Ok((Some(pair_changes(&before, &after, &labels([&install]))), reported))
        })?;
        self.wake_history_reports(reported);
        Ok(changes)
    }

    /// Read the install and its pair in the same store snapshot. `None` means
    /// the connection is not a catalog plugin. The caller checks separately
    /// whether a plugin write is in progress or still needs recovery, so it
    /// can distinguish a temporary refusal from a missing grant.
    pub(crate) fn catalog_plugin_call_access(
        &self,
        connection_id: &str,
        agent_id: Option<&str>,
        for_call: bool,
    ) -> Result<(Option<PluginAccessState>, Option<String>), StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare_cached(&format!(
                "SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs WHERE connection_id=?1"
            ))?;
            // Keep the install cursor open while reading the manifest and grants.
            let mut rows = query.query([connection_id])?;
            let Some(row) = rows.next()? else {
                return Ok((None, None));
            };
            let Some(agent_id) = agent_id else {
                return Ok((Some(PluginAccessState::None), None));
            };
            let install = map_install(row)?;
            let manifest = installed_manifest(conn, &install)?;
            let served = Served::new(&manifest);
            let now = now_ms();
            let permits = |grants: Grants| {
                served.as_ref().is_some_and(|served| {
                    grants.module(served, now).is_some()
                        && grants.0.iter().any(|grant| {
                            grant.agent_id.as_deref() == Some(agent_id) && grant.complete(served)
                        })
                })
            };
            if permits(Grants::read_for_agent(
                conn,
                connection_id,
                agent_id,
                for_call,
            )?) {
                return Ok((Some(PluginAccessState::Granted), None));
            }
            // The unfiltered rows can explain a refusal, but cannot authorize a call.
            let awaiting_book = for_call
                && crate::storage::fleet_guard::awaits_book_on_conn(conn)?
                && permits(Grants::read_for_agent(
                    conn,
                    connection_id,
                    agent_id,
                    false,
                )?);
            let held = awaiting_book.then(|| install.capability_title.unwrap_or(manifest.name));
            Ok((Some(PluginAccessState::None), held))
        })
    }
}
