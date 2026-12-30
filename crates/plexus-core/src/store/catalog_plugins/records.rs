//! The access that comes from permissions signed for several computers.
//!
//! The signed records decide which Fonsos may use a plugin. Their grants are worked out here
//! anew each time, so that every check before a call finds an ordinary pair of grants.

use super::*;
use crate::fleet_guard::unasked::{mail_tools, ListedTool};
use crate::fleet_guard::{reach_digest, InstalledPlugin};

/// A Fonso that the records let use a plugin.
pub(in crate::storage) struct Wanted {
    /// One of the records that say so.
    pub record_id: String,
    /// When the person signed the newest of them.
    pub granted_at_ms: i64,
}

/// Fonsos by package.
pub(in crate::storage) type WantedPairs = BTreeMap<String, BTreeMap<String, Wanted>>;

/// Remember what an installed plugin can do. After an update that asks for the same or less,
/// permissions given for the version before still count; after any other, only its own do.
pub(in crate::storage::catalog_plugins) fn accept_reach_on_conn(
    conn: &Connection,
    package: &str,
    before: Option<&str>,
    now: Option<&str>,
) -> rusqlite::Result<()> {
    if before.is_none() {
        forget_reach_on_conn(conn, package)?;
    }
    for digest in before.into_iter().chain(now) {
        conn.execute(
            "INSERT OR IGNORE INTO plugin_accepted_reach (package, digest) VALUES (?1, ?2)",
            (package, digest),
        )?;
    }
    Ok(())
}

pub(in crate::storage::catalog_plugins) fn forget_reach_on_conn(
    conn: &Connection,
    package: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM plugin_accepted_reach WHERE package=?1",
        [package],
    )?;
    Ok(())
}

/// The installed plugins that a signed permission can speak about.
///
/// A plugin that was installed before Plexus knew shared permissions has no accepted digest
/// yet. Its own one counts all the same, and the next update stores it.
pub(in crate::storage) fn described_plugins_on_conn(
    conn: &Connection,
) -> rusqlite::Result<BTreeMap<String, InstalledPlugin>> {
    let mut accepted = BTreeMap::<String, BTreeSet<String>>::new();
    let mut query = conn.prepare("SELECT package, digest FROM plugin_accepted_reach")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        accepted.entry(row.get(0)?).or_default().insert(row.get(1)?);
    }
    let mut plugins = BTreeMap::new();
    for install in installs_on_conn(conn)? {
        if is_local_plugin(&install.package) {
            continue;
        }
        // One plugin whose manifest can't be read must not stop the others. Nobody has
        // access to it either.
        let Ok(manifest) = installed_manifest(conn, &install) else {
            continue;
        };
        let mut digests = accepted.remove(&install.package).unwrap_or_default();
        let own = reach_digest(&manifest, install.key_provider.as_deref(), &install.scopes);
        digests.extend(own.clone());
        let tools = listed_tools_on_conn(conn, &install, &manifest, None)?;
        let plugin = described(&install, &manifest, digests)
            .with_own_digest(own)
            .with_tools(tools);
        plugins.insert(install.package, plugin);
    }
    Ok(plugins)
}

fn described(
    install: &Install,
    manifest: &AppManifest,
    accepted: BTreeSet<String>,
) -> InstalledPlugin {
    let plugin = InstalledPlugin::new(manifest, accepted);
    if is_from_another_publisher(&install.package) {
        plugin.asking_for_every_change()
    } else {
        plugin
    }
}

/// The installed plugins whose manifest this version can't read. Their grants are still there, but
/// they give nothing until a version runs that can.
pub(in crate::storage) fn unreadable_on_conn(
    conn: &Connection,
) -> rusqlite::Result<BTreeSet<String>> {
    let mut installs = installs_on_conn(conn)?;
    installs.retain(|install| installed_manifest(conn, install).is_err());
    Ok(installs
        .into_iter()
        .map(|install| install.package)
        .collect())
}

/// The same for the check of one call. It knows one tool only, and says nothing about access.
pub(in crate::storage) fn described_for_call_on_conn(
    conn: &Connection,
    package: &str,
    tool: &str,
) -> rusqlite::Result<Option<InstalledPlugin>> {
    let Some(install) = install_for_package(conn, package)?.filter(|_| !is_local_plugin(package))
    else {
        return Ok(None);
    };
    // Nobody can call a plugin whose manifest can't be read.
    let Ok(manifest) = installed_manifest(conn, &install) else {
        return Ok(None);
    };
    let tools = listed_tools_on_conn(conn, &install, &manifest, Some(tool))?;
    Ok(Some(
        described(&install, &manifest, BTreeSet::new()).with_tools(tools),
    ))
}

/// The tools with which this installed plugin sends email.
pub(in crate::storage) fn mail_tools_on_conn(
    conn: &Connection,
    package: &str,
) -> rusqlite::Result<Vec<String>> {
    let Some(install) = install_for_package(conn, package)? else {
        return Ok(Vec::new());
    };
    Ok(installed_manifest(conn, &install)
        .map(|manifest| mail_tools(&manifest))
        .unwrap_or_default())
}

/// The tools that the plugin's server lists now, or the one of this name.
fn listed_tools_on_conn(
    conn: &Connection,
    install: &Install,
    manifest: &AppManifest,
    only: Option<&str>,
) -> rusqlite::Result<BTreeMap<String, ListedTool>> {
    let mut query = conn.prepare_cached(
        "SELECT name, schema_hash, tool_annotations_hash, tool_annotations_json
         FROM catalog_actions WHERE principal=?1 AND connection_id=?2 AND (?3 IS NULL OR name=?3)
           AND status<>'disabled' AND tool_annotations_hash IS NOT NULL",
    )?;
    let mut rows = query.query((OWNER, &install.connection_id, only))?;
    let only_tightens = is_from_another_publisher(&install.package);
    let mut tools = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let marks = row
            .get::<_, Option<String>>(3)?
            .map(|marks| parse_json_column(&marks))
            .transpose()?
            .unwrap_or_default();
        let (schema, marks_hash): (String, String) = (row.get(1)?, row.get(2)?);
        let tool = ListedTool::new(manifest, &name, &schema, &marks_hash, &marks, only_tightens);
        if let Some(tool) = tool {
            tools.insert(name, tool);
        }
    }
    Ok(tools)
}

/// The package and the connection of the plugin whose connection `matches`.
pub(in crate::storage) fn package_for_row_on_conn(
    conn: &Connection,
    matches: impl Fn(&str) -> bool,
) -> rusqlite::Result<Option<(String, String)>> {
    Ok(installs_on_conn(conn)?
        .into_iter()
        .find(|install| matches(&install.connection_id))
        .map(|install| (install.package, install.connection_id)))
}

/// The agents whose access to this plugin comes from a record.
pub(in crate::storage) fn record_agents_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> rusqlite::Result<BTreeSet<String>> {
    Ok(Grants::read(conn, connection_id, false)?.record_agents())
}

/// Every plugin and Fonso whose access comes from a record.
pub(in crate::storage) fn shared_pairs_on_conn(
    conn: &Connection,
) -> rusqlite::Result<BTreeSet<(String, String)>> {
    let mut query = conn.prepare_cached(
        "SELECT i.package, g.agent_id FROM grants g
         JOIN catalog_plugin_installs i ON i.connection_id=g.connection_id
         JOIN plugin_grant_sources s ON s.grant_id=g.grant_id
         WHERE g.principal=?1 AND g.grantee_principal=?2 AND g.authority_kind='invoke'
           AND g.agent_id IS NOT NULL AND s.source_kind=?3",
    )?;
    let pairs = query.query_map((OWNER, PLUGIN_CARRIER, FLEET_RECORD), |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    pairs.collect()
}

impl Grants {
    fn record_agents(&self) -> BTreeSet<String> {
        self.0
            .iter()
            .filter(|grant| {
                grant
                    .source
                    .as_ref()
                    .is_some_and(|source| source.kind == FLEET_RECORD)
            })
            .filter_map(|grant| grant.agent_id.clone())
            .collect()
    }
}

/// What changed for the Fonsos.
#[derive(Default)]
pub(in crate::storage) struct Followed {
    /// Grant id, connection and agent.
    pub revoked_grants: Vec<(String, String, Option<String>)>,
    pub pair_changes: Vec<PluginPairChange>,
}

/// Give access to every Fonso in `wanted` and take it from those that had it from a record
/// and aren't there any more. Access that a person gave on this computer alone stays; once a
/// record says the same, it belongs to the record, so that a removal on another computer
/// reaches it.
pub(in crate::storage) fn follow_records_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    wanted: &WantedPairs,
    now: i64,
) -> rusqlite::Result<Followed> {
    let none = BTreeMap::new();
    let mut journal = None;
    let mut before = PairInstances::new();
    let mut touched = BTreeSet::new();
    let mut losing = BTreeMap::new();
    let mut plans = Vec::new();
    let mut names = Labels::new();
    for install in installs_on_conn(conn)? {
        if is_local_plugin(&install.package) {
            continue;
        }
        let Some(served) = installed_manifest(conn, &install)
            .ok()
            .and_then(|manifest| Served::new(&manifest))
        else {
            continue;
        };
        let wanted = wanted.get(&install.package).unwrap_or(&none);
        let grants = Grants::read(conn, &install.connection_id, false)?;
        let had = grants.pairs(&install.package, Some(&served), now);
        let from_records = grants.record_agents();
        let has = |agent: &String| had.contains_key(&(install.package.clone(), agent.clone()));
        for (agent, wanted) in wanted.iter().filter(|(agent, _)| has(agent)) {
            if !from_records.contains(agent) {
                conn.execute(
                    "INSERT INTO plugin_grant_sources (grant_id, source_kind, source_id)
                     SELECT grant_id, ?1, ?2 FROM grants
                     WHERE principal=?3 AND connection_id=?4 AND agent_id=?5
                       AND grantee_principal=?6 AND authority_kind='invoke'
                     ON CONFLICT(grant_id) DO UPDATE
                         SET source_kind=excluded.source_kind, source_id=excluded.source_id",
                    (
                        FLEET_RECORD,
                        &wanted.record_id,
                        OWNER,
                        &install.connection_id,
                        agent,
                        PLUGIN_CARRIER,
                    ),
                )?;
            }
        }
        let missing: Vec<_> = wanted.iter().filter(|(agent, _)| !has(agent)).collect();
        let lost: Vec<_> = from_records
            .into_iter()
            .filter(|agent| !wanted.contains_key(agent))
            .collect();
        if missing.is_empty() && lost.is_empty() {
            continue;
        }
        if journal.is_none() {
            journal = Some(JournalIds::read(store)?);
        }
        let guard = Guard {
            conn,
            journal: journal.as_ref().expect("read above"),
        };
        let mut plan = GrantPlan::new(&install.connection_id, grants);
        for (agent, wanted) in missing {
            // The journal blocks a grant id for good once it was revoked, and the id follows
            // from its source. A permission that was only paused has to come back, so each
            // pair gets a source that never occurred before.
            let source = new_id(&wanted.record_id);
            plan.pair(
                &guard,
                &served,
                now,
                Source::FleetRecord {
                    id: &source,
                    granted_at_ms: wanted.granted_at_ms,
                },
                agent,
            )?;
        }
        for agent in &lost {
            plan.revoke_agent(agent, now);
        }
        if !plan.revoked.is_empty() {
            losing.insert(install.connection_id.clone(), install.package.clone());
        }
        before.extend(had);
        names.extend(labels([&install]));
        touched.insert(install.package);
        plans.push((install.key, plan));
    }
    if !losing.is_empty() {
        store.plugin_recovery.begin(losing, before.clone());
    }
    for (_, plan) in &mut plans {
        plan.journal_and_revoke(store, conn, "fleet", now)?;
    }
    for (key, plan) in &plans {
        plan.mint(conn, key)?;
    }
    let after = current_pairs(conn, &touched, now)?;
    Ok(Followed {
        revoked_grants: plans
            .into_iter()
            .flat_map(|(_, plan)| {
                let connection = plan.connection;
                plan.revoked
                    .into_iter()
                    .map(move |grant| (grant.id, connection.clone(), grant.agent_id))
            })
            .collect(),
        pair_changes: pair_changes(&before, &after, &names),
    })
}

/// Let the access that comes from records stand on its own, as if a person had given it on this
/// computer. The grants stay as they are, so no Fonso loses the plugin for a moment.
pub(in crate::storage) fn keep_shared_access_on_conn(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE plugin_grant_sources SET source_kind='grant_request' WHERE source_kind=?1",
        [FLEET_RECORD],
    )?;
    Ok(())
}

/// Mint fresh local grants. The old grants were revoked on departure, so their journal entries
/// must not match what is granted here.
pub(in crate::storage) fn keep_departed_access_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    wanted: &BTreeMap<String, BTreeSet<String>>,
    now: i64,
) -> rusqlite::Result<Vec<PluginPairChange>> {
    let mut changes = Vec::new();
    if wanted.is_empty() {
        return Ok(changes);
    }
    let journal = JournalIds::read(store)?;
    let guard = Guard {
        conn,
        journal: &journal,
    };
    for (package, agents) in wanted {
        let Some(install) = install_for_package(conn, package)? else {
            continue;
        };
        let Some(served) = installed_manifest(conn, &install)
            .ok()
            .and_then(|m| Served::new(&m))
        else {
            continue;
        };
        let grants = Grants::read(conn, &install.connection_id, false)?;
        let before = grants.pairs(package, Some(&served), now);
        let mut plan = GrantPlan::new(&install.connection_id, grants);
        for agent in agents {
            let source = new_id("group_left");
            plan.pair(&guard, &served, now, Source::GroupLeft(&source, now), agent)?;
        }
        if !plan.revoked.is_empty() {
            store.plugin_recovery.begin(
                BTreeMap::from([(install.connection_id.clone(), package.clone())]),
                before.clone(),
            );
        }
        plan.journal_and_revoke(store, conn, "plexus", now)?;
        plan.mint(conn, &install.key)?;
        let after = current_pairs(conn, &BTreeSet::from([package.clone()]), now)?;
        changes.extend(pair_changes(&before, &after, &labels([&install])));
    }
    Ok(changes)
}

/// Every plugin and Fonso that may use it now, wherever the access comes from.
pub(in crate::storage) fn pairs_with_access_on_conn(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<BTreeSet<(String, String)>> {
    installed_pairs_on_conn(conn, now)
}
