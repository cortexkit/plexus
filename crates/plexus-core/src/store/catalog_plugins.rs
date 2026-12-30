//! Durable state for connectors on Entorhinal's computer install target.

use super::catalog_store::{
    hold_tools_for_url_change, retire_manifest_on_conn, seed_catalog_plugin_from_manifest_on_conn,
    upsert_manifest_on_conn,
};
use super::fleet_guard::InstallAnswer;
use super::*;
use crate::manifest::{AppManifest, AuthMode, IngestedManifest, Tools, TransportKind};
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};

#[path = "catalog_plugins/access.rs"]
mod access;
#[path = "catalog_plugins/added.rs"]
mod added;
#[path = "catalog_plugins/local_reviews.rs"]
mod local_reviews;
#[path = "catalog_plugins/publisher.rs"]
mod publisher;
#[path = "catalog_plugins/skills.rs"]
mod skills;
use access::records::{accept_reach_on_conn, forget_reach_on_conn};
pub(super) use access::records::{
    described_for_call_on_conn, described_plugins_on_conn, follow_records_on_conn,
    keep_departed_access_on_conn, keep_shared_access_on_conn, mail_tools_on_conn,
    package_for_row_on_conn, pairs_with_access_on_conn, record_agents_on_conn,
    shared_pairs_on_conn, unreadable_on_conn, Followed, Wanted, WantedPairs,
};
pub(super) use access::{agent_may_use_on_conn, agents_with_access_on_conn, RecoveryFence};
use access::{
    current_pairs, labels, labels_on_conn, pair_changes, report_access_on_conn, GrantPlan, Grants,
    Guard, JournalIds, PairInstances, Served, Source,
};
pub use access::{
    PluginAccessEntry, PluginAccessState, PluginGrantOutcome, PluginPairChange,
    PluginPairChangeCause,
};
pub use added::{
    is_local_plugin, mcp_remote_key_label, AddLocalMcpOutcome, AddMcpOutcome,
    AddedLocalMcpManifest, AddedMcpManifest, AddedMcpTarget, LocalEntryObservation, LocalServer,
    LocalServerRecord, McpAuth, PagePicks,
};
pub use local_reviews::AcceptLocalChange;
pub(super) use local_reviews::{accept_recorded_entry, change_on_conn, LocalServerChange};
pub use publisher::{is_from_another_publisher, is_general_mcp_sign_in, may_use_its_sign_in};
pub use skills::{
    GrantedSkillPackage, PluginSkill, PluginSkillFile, PluginSkillIndex, PluginSkillProblem,
};

pub const OWNER: &str = "direct";

/// Basal carries provider calls made by code programs. Prefrontal publishes
/// their run scopes but does not relay the calls.
pub const PLUGIN_CARRIER: &str = "reserved:basal";

#[derive(Debug, PartialEq, Eq)]
pub struct Install {
    pub package: String,
    pub version: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub key: String,
    pub connection_id: String,
    pub generation_id: String,
    pub key_provider: Option<String>,
    pub scopes: BTreeSet<String>,
    pub credential_id: Option<String>,
    pub capability_tag: Option<String>,
    pub capability_title: Option<String>,
    pub capability_guide: Option<String>,
    pub capability_summary: Option<String>,
}

pub struct ReviewedPlugin {
    pub package: String,
    pub version: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub key_provider: Option<String>,
    pub scopes: BTreeSet<String>,
    pub manifest: IngestedManifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginCapability {
    pub tag: String,
    pub title: String,
    pub summary: String,
    pub guide: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPicks {
    pub review_id: String,
    pub agent_ids: BTreeSet<String>,
}

pub struct PluginPackageAccess {
    pub capability: PluginCapability,
    pub tool_names: BTreeSet<String>,
    pub picks: Option<InstallPicks>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CatalogPluginApply {
    pub changed_connections: Vec<String>,
    pub pair_changes: Vec<PluginPairChange>,
    pub skill_agents: BTreeSet<String>,
}

/// What one answer about the Fonsos of some plugins can count for: exactly these
/// plugins at exactly these manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPickOffer {
    pub picks_digest: String,
    pub sections: Vec<PluginPickSection>,
    pub created_at_ms: i64,
}

/// One question of an offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPickSection {
    pub key: String,
    pub option_ids: BTreeSet<String>,
    /// The manifest hash of each plugin the answer counts for. A plugin that was
    /// installed, updated or removed since is no longer here, but the options
    /// stay, so that the rest of an answer can still be checked.
    pub packages: BTreeMap<String, String>,
}

impl PluginPickOffer {
    /// Names the exact set of plugins and manifests, so that asking the same
    /// question about the same versions finds the offer again.
    fn id(&self) -> rusqlite::Result<String> {
        let packages: BTreeMap<_, _> = self
            .sections
            .iter()
            .flat_map(|section| &section.packages)
            .collect();
        let bytes = serde_json::to_vec(&packages)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
        Ok(crate::jcs::sha256_hex(&bytes))
    }
}

/// The key of a card's first question. Offers in the older table have only it.
pub const FIRST_PICK_SECTION: &str = "alfonsos";
const PICK_OFFER_LIFETIME_MS: i64 = 7 * 24 * 60 * 60 * 1000;
// Live offers have options. An empty array reserves a consumed digest without allowing approval.
const CONSUMED_PICK_OPTIONS: &str = "[]";
// Asking about ever newer versions must not grow the store without an end.
const MAX_OFFERS_FOR_DIGEST: i64 = 32;

const INSTALL_COLUMNS: &str = "package, version, manifest_sha256, archive_sha256, key,
    connection_id, generation_id, key_provider, credential_id,
    capability_tag, capability_title, capability_guide, capability_summary, oauth_scopes";

fn map_install(row: &rusqlite::Row<'_>) -> rusqlite::Result<Install> {
    Ok(Install {
        package: row.get(0)?,
        version: row.get(1)?,
        manifest_sha256: row.get(2)?,
        archive_sha256: row.get(3)?,
        key: row.get(4)?,
        connection_id: row.get(5)?,
        generation_id: row.get(6)?,
        key_provider: row.get(7)?,
        scopes: map_scopes(row.get(13)?)?,
        credential_id: row.get(8)?,
        capability_tag: row.get(9)?,
        capability_title: row.get(10)?,
        capability_guide: row.get(11)?,
        capability_summary: row.get(12)?,
    })
}

pub(super) fn map_scopes(json: Option<String>) -> rusqlite::Result<BTreeSet<String>> {
    json.as_deref()
        .map(parse_json_column)
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(crate) fn installs_on_conn(conn: &Connection) -> rusqlite::Result<Vec<Install>> {
    let mut statement = conn.prepare(&format!(
        "SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs ORDER BY package"
    ))?;
    let rows = statement.query_map([], map_install)?;
    rows.collect()
}

pub(super) fn install_for_package(
    conn: &Connection,
    package: &str,
) -> rusqlite::Result<Option<Install>> {
    conn.query_row(
        &format!("SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs WHERE package=?1"),
        [package],
        map_install,
    )
    .optional()
}

/// Whether the grant is on an installed plugin's connection.
pub(crate) fn grant_on_plugin_install_on_conn(
    conn: &Connection,
    principal: &str,
    grant_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT ?1=?3 AND EXISTS(SELECT 1 FROM grants g JOIN catalog_plugin_installs i USING (connection_id)
             WHERE g.principal=?1 AND g.grant_id=?2)",
        (principal, grant_id, OWNER),
        |row| row.get(0),
    )
}

pub(crate) fn installed_manifest(
    conn: &Connection,
    install: &Install,
) -> rusqlite::Result<AppManifest> {
    let json: String = conn.query_row(
        "SELECT manifest_json FROM app_manifests WHERE principal=?1 AND key=?2 AND plugin_package=?3",
        (CATALOG_PRINCIPAL, &install.key, &install.package),
        |row| row.get(0),
    )?;
    parse_json_column(&json)
}

/// The tools for which a new version of a plugin has fewer limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoosenedFilters {
    /// Only the tools that change something.
    Writes,
    AllTools,
}

/// Whether the filters of `next` let a call through that those of `prior`
/// refuse, or lack one that the person may have limited to certain values.
///
/// It compares filter by filter: a version that drops one counts as looser even
/// if another one that it adds would refuse the same calls.
pub fn loosened_filters(prior: &AppManifest, next: &AppManifest) -> Option<LoosenedFilters> {
    let (old, new) = (&prior.resource_filters, &next.resource_filters);
    if old.required.iter().any(|key| !new.required.contains(key))
        || old.optional.iter().any(|key| !new.declares(key))
    {
        return Some(LoosenedFilters::AllTools);
    }
    let writes = if old.write_enabling.is_empty() {
        // Without such a filter, the writes that a manifest lists itself are
        // refused. The ones that a server lists run without it.
        next.tools.is_none() && !new.write_enabling.is_empty()
    } else {
        old.write_enabling
            .iter()
            .any(|key| !new.write_enabling.contains(key) && !new.required.contains(key))
    };
    writes.then_some(LoosenedFilters::Writes)
}

pub fn preserves_plugin_authority(
    prior: &AppManifest,
    next: &AppManifest,
    prior_key_provider: Option<&str>,
    next_key_provider: Option<&str>,
    prior_scopes: &BTreeSet<String>,
    next_scopes: &BTreeSet<String>,
) -> bool {
    prior.tier == next.tier
        && prior.transport == next.transport
        && prior.auth == next.auth
        && prior.credential_bindings == next.credential_bindings
        && prior_key_provider == next_key_provider
        && next_scopes.is_subset(prior_scopes)
        && prior.defaults == next.defaults
        && prior.tools == next.tools
        && loosened_filters(prior, next).is_none()
        && next
            .actions_baseline
            .iter()
            .filter(|action| !action.facade_only)
            .all(|action| prior.actions_baseline.contains(action))
        // Removing an override can turn a reviewed write into a server-labelled read.
        && (next.tools.is_none()
            || prior.actions_baseline.iter().all(|action| next.actions_baseline.contains(action)))
}

impl PlexusStore {
    pub(crate) fn is_cortexkit_catalog_connection(
        &self,
        principal: &str,
        connection_id: &str,
        key: &str,
    ) -> Result<bool, StoreError> {
        if principal != OWNER {
            return Ok(false);
        }
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM catalog_plugin_installs
                WHERE connection_id=?1 AND key=?2 AND package GLOB '@cortexkit/plugin-*')",
                (connection_id, key),
                |row| row.get(0),
            )
        })
    }

    pub(crate) fn is_catalog_plugin_connection(
        &self,
        principal: &str,
        connection_id: &str,
        key: &str,
    ) -> Result<bool, StoreError> {
        if principal != OWNER {
            return Ok(false);
        }
        self.inner.with_read(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_plugin_installs WHERE connection_id=?1 AND key=?2)",
            (connection_id, key), |row| row.get(0),
        ))
    }

    pub fn catalog_plugin_installs(&self) -> Result<Vec<Install>, StoreError> {
        self.inner.with_read(installs_on_conn)
    }

    pub(crate) fn has_catalog_plugin_install(
        &self,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM catalog_plugin_installs WHERE connection_id=?1)",
                [connection_id],
                |row| row.get(0),
            )
        })
    }

    pub fn catalog_plugin_sign_in_scopes(
        &self,
        provider: &str,
    ) -> Result<BTreeMap<String, BTreeSet<String>>, StoreError> {
        self.inner.with_read(|conn| {
            // Install review verifies this profile against the signed package's profile.
            let mut query = conn.prepare(
                "SELECT i.package, i.oauth_scopes FROM catalog_plugin_installs i
                 JOIN app_manifests m ON m.principal=?1 AND m.key=i.key AND m.plugin_package=i.package
                 WHERE i.package NOT GLOB '@local/*'
                   AND json_extract(m.manifest_json, '$.auth.mode')='oauth'
                   AND json_extract(m.manifest_json, '$.auth.oauth.profile_id')=?2",
            )?;
            let rows = query.query_map((CATALOG_PRINCIPAL, provider), |row| {
                Ok((row.get(0)?, map_scopes(row.get(1)?)?))
            })?;
            rows.collect()
        })
    }

    pub fn catalog_plugin_retired_tool_names(
        &self,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        self.inner.with_read(retired_names_on_conn)
    }

    pub fn backfill_catalog_plugin_capability(
        &self,
        install: &Install,
        capability: &PluginCapability,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE catalog_plugin_installs
                 SET capability_tag=?1, capability_title=?2, capability_summary=?3, capability_guide=?4
                 WHERE package=?5 AND manifest_sha256=?6
                   AND (capability_tag IS NULL OR (capability_tag=?1
                        AND (capability_title IS NULL OR capability_summary IS NULL)))",
                params![capability.tag, capability.title, capability.summary, capability.guide,
                    install.package, install.manifest_sha256],
            ).map(|changed| changed != 0)
        })
    }

    /// Store an offer beside the others under its digest. Offering the same
    /// plugins and manifests again renews that offer.
    pub fn save_catalog_plugin_pick_offer(
        &self,
        offer: &PluginPickOffer,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let id = offer.id()?;
            conn.execute(
                "DELETE FROM catalog_plugin_pick_offer_packages WHERE picks_digest=?1 AND offer_id=?2",
                (&offer.picks_digest, &id),
            )?;
            for section in &offer.sections {
                let options = serde_json::to_string(&section.option_ids)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
                for (package, manifest_sha256) in &section.packages {
                    conn.execute(
                        "INSERT INTO catalog_plugin_pick_offer_packages
                             (picks_digest, offer_id, package, manifest_sha256, section_key, option_ids, created_at_ms)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![offer.picks_digest, id, package, manifest_sha256, section.key,
                            options, offer.created_at_ms],
                    )?;
                }
            }
            // The offer just made never goes, whatever its age: its card is
            // about to be shown.
            conn.execute(
                "DELETE FROM catalog_plugin_pick_offer_packages
                 WHERE picks_digest=?1 AND offer_id IN (
                     SELECT offer_id FROM catalog_plugin_pick_offer_packages WHERE picks_digest=?1
                     GROUP BY offer_id
                     ORDER BY offer_id=?2 DESC, min(consumed) DESC, max(created_at_ms) DESC, offer_id
                     LIMIT -1 OFFSET ?3)",
                (&offer.picks_digest, &id, MAX_OFFERS_FOR_DIGEST),
            )?;
            Ok(())
        })
    }

    /// The offers under a digest that can still count for a plugin, newest first.
    pub fn catalog_plugin_pick_offers(
        &self,
        digest: &str,
    ) -> Result<Vec<PluginPickOffer>, StoreError> {
        let oldest = now_ms() - PICK_OFFER_LIFETIME_MS;
        self.inner.with_read(|conn| {
            let mut offers = Vec::<PluginPickOffer>::new();
            let mut statement = conn.prepare(
                "SELECT offer_id, section_key, option_ids, package, manifest_sha256, consumed, created_at_ms
                 FROM catalog_plugin_pick_offer_packages
                 WHERE picks_digest=?1 AND created_at_ms>=?2
                 ORDER BY created_at_ms DESC, offer_id, length(section_key), section_key, package",
            )?;
            let mut rows = statement.query((digest, oldest))?;
            let mut current = None;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                if current.as_ref() != Some(&id) {
                    offers.push(PluginPickOffer {
                        picks_digest: digest.into(),
                        sections: Vec::new(),
                        created_at_ms: row.get(6)?,
                    });
                    current = Some(id);
                }
                let sections = &mut offers.last_mut().expect("an offer was pushed").sections;
                let key: String = row.get(1)?;
                if sections.last().is_none_or(|section| section.key != key) {
                    sections.push(PluginPickSection {
                        key,
                        option_ids: parse_json_column(&row.get::<_, String>(2)?)?,
                        packages: BTreeMap::new(),
                    });
                }
                if !row.get::<_, bool>(5)? {
                    let section = sections.last_mut().expect("a section was pushed");
                    section.packages.insert(row.get(3)?, row.get(4)?);
                }
            }
            offers.retain(|offer| offer.sections.iter().any(|section| !section.packages.is_empty()));
            let older = conn.query_row(
                "SELECT package, manifest_sha256, option_ids, created_at_ms FROM catalog_plugin_pick_offers
                 WHERE picks_digest=?1 AND created_at_ms>=?2 AND option_ids!=?3",
                (digest, oldest, CONSUMED_PICK_OPTIONS),
                |row| Ok(PluginPickOffer {
                    picks_digest: digest.into(),
                    sections: vec![PluginPickSection {
                        key: FIRST_PICK_SECTION.into(),
                        option_ids: parse_json_column(&row.get::<_, String>(2)?)?,
                        packages: [(row.get(0)?, row.get(1)?)].into(),
                    }],
                    created_at_ms: row.get(3)?,
                }),
            ).optional()?;
            offers.extend(older);
            Ok(offers)
        })
    }

    pub fn prune_catalog_plugin_pick_offers(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let oldest = now_ms() - PICK_OFFER_LIFETIME_MS;
            for table in [
                "catalog_plugin_pick_offers",
                "catalog_plugin_pick_offer_packages",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE created_at_ms<?1"),
                    [oldest],
                )?;
            }
            Ok(())
        })
    }

    /// The Catalog's name of the plugin that this connection belongs to. `None`
    /// for a server that the person added, for a connection without a plugin,
    /// and when the store can't be read: a card only takes the logo from it.
    pub fn catalog_package_of(&self, connection_id: &str) -> Option<String> {
        let package: Option<String> = self
            .inner
            .with_read(|conn| {
                conn.query_row(
                    "SELECT package FROM catalog_plugin_installs WHERE connection_id=?1",
                    [connection_id],
                    |row| row.get(0),
                )
                .optional()
            })
            .ok()
            .flatten();
        package.filter(|package| !is_local_plugin(package))
    }

    pub fn catalog_plugin_key_taken(&self, package: &str, key: &str) -> Result<bool, StoreError> {
        self.catalog_plugin_key_owner(package, key)
            .map(|owner| owner.is_some())
    }

    /// `Some(None)` means a built-in name, rather than a name held by a plugin.
    pub fn catalog_plugin_key_owner(
        &self,
        package: &str,
        key: &str,
    ) -> Result<Option<Option<crate::causes::Thing>>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT m.plugin_package,
                        CASE WHEN json_valid(m.manifest_json) THEN
                            CASE WHEN json_type(m.manifest_json,'$.name')='text' THEN json_extract(m.manifest_json,'$.name') END
                        END
                   FROM app_manifests m WHERE m.principal=?1 AND m.key=?2 AND m.plugin_package IS NOT ?3",
                (CATALOG_PRINCIPAL, key, package),
                |row| {
                    let id = row.get::<_, Option<String>>(0)?;
                    let name = row.get::<_, Option<String>>(1)?;
                    Ok(id.map(|id| crate::causes::Thing { id, name }))
                },
            ).optional()
        })
    }

    /// Apply a complete target view. The caller has reviewed every new or
    /// changed plugin and names unchanged installs separately. Return the
    /// connection ids whose in-memory transport registration is now stale.
    pub fn apply_catalog_plugins(
        &self,
        generation: &str,
        reviewed: &[ReviewedPlugin],
        unchanged: &BTreeSet<&str>,
    ) -> Result<Vec<String>, StoreError> {
        self.apply_catalog_plugins_with_access(generation, reviewed, unchanged, &BTreeMap::new())
            .map(|applied| applied.changed_connections)
    }

    /// Apply reviewed plugin installs and approved picks together. Validation
    /// and staging must finish for every package before any grant is journaled.
    pub fn apply_catalog_plugins_with_access(
        &self,
        generation: &str,
        reviewed: &[ReviewedPlugin],
        unchanged: &BTreeSet<&str>,
        access: &BTreeMap<String, PluginPackageAccess>,
    ) -> Result<CatalogPluginApply, StoreError> {
        self.apply_catalog_plugins_with_skills(
            generation,
            reviewed,
            unchanged,
            access,
            &BTreeMap::new(),
        )
    }

    pub fn apply_catalog_plugins_with_skills(
        &self,
        generation: &str,
        reviewed: &[ReviewedPlugin],
        unchanged: &BTreeSet<&str>,
        access: &BTreeMap<String, PluginPackageAccess>,
        skills: &BTreeMap<String, PluginSkillIndex>,
    ) -> Result<CatalogPluginApply, StoreError> {
        self.apply_catalog_plugins_with_answer(
            generation, reviewed, unchanged, access, skills, None,
        )
    }

    /// Apply a target view together with what the person signed on its card, in one write: a
    /// permission for several computers counts here from the moment the plugin is installed.
    ///
    /// A ticked Fonso that a signed permission speaks about never gets one for this computer
    /// beside it, even if the signed one can't be checked yet or was removed since.
    pub fn apply_catalog_plugins_with_answer(
        &self,
        generation: &str,
        reviewed: &[ReviewedPlugin],
        unchanged: &BTreeSet<&str>,
        access: &BTreeMap<String, PluginPackageAccess>,
        skills: &BTreeMap<String, PluginSkillIndex>,
        answer: Option<&InstallAnswer<'_>>,
    ) -> Result<CatalogPluginApply, StoreError> {
        if reviewed.iter().any(|row| is_local_plugin(&row.package))
            || unchanged.iter().any(|package| is_local_plugin(package))
        {
            return Err(StoreError::Backend(
                "@local is reserved for added MCP servers".into(),
            ));
        }
        // Only a server the person added may name a program on this computer.
        if reviewed
            .iter()
            .any(|row| row.manifest.manifest.transport.kind == TransportKind::McpStdio)
        {
            return Err(StoreError::Backend(
                "catalog plugins cannot use the local MCP adapter".into(),
            ));
        }
        let applied = self.fleet_install_write(|conn| {
            let installed = installs_on_conn(conn)?;
            check_claims(conn, &installed, reviewed, unchanged, access)?;
            let journal = JournalIds::read(self)?;
            let guard = Guard {
                conn,
                journal: &journal,
            };
            let now = now_ms();
            let mut changed_connections = Vec::new();
            let mut packages = BTreeMap::new();
            let mut before = PairInstances::new();
            let mut plans = Vec::new();
            let mut removals = Vec::new();
            // Plugins with an answer, by the place of their plan, and whether the answer also
            // says who may not use them. An update that keeps access asks only about more.
            let mut answered = Vec::new();
            for plugin in reviewed {
                let prior = installed.iter().find(|row| row.package == plugin.package);
                if prior.is_some_and(|row| row.manifest_sha256 == plugin.manifest_sha256) {
                    continue;
                }
                let old_manifest = prior.map(|row| installed_manifest(conn, row)).transpose()?;
                let id = install_on_conn(conn, generation, plugin, prior)
                    .map_err(|error| plugin_error(&plugin.package, error))?
                    .expect("unchanged plugins were skipped");
                let reviewed_access = access.get(&plugin.package);
                set_capability_on_conn(
                    conn,
                    &plugin.package,
                    reviewed_access.map(|row| &row.capability),
                )?;
                skills::set_on_conn(conn, &plugin.package, skills.get(&plugin.package))?;
                if let (Some(prior), Some(old_manifest)) = (prior, &old_manifest) {
                    retire_names(
                        conn,
                        prior,
                        old_manifest,
                        reviewed_access.map(|row| &row.tool_names),
                    )?;
                }

                let grants = Grants::read(conn, &id, false)?;
                let old_served = old_manifest.as_ref().and_then(Served::new);
                before.extend(grants.pairs(&plugin.package, old_served.as_ref(), now));
                let mut plan = GrantPlan::new(&id, grants);
                let next = &plugin.manifest.manifest;
                let served = Served::new(next);
                let mut still_accepted = None;
                let mut keeps_access = false;
                if let (Some(prior), Some(old_manifest)) = (prior, old_manifest.as_ref()) {
                    let preserve = preserves_plugin_authority(
                        old_manifest,
                        next,
                        prior.key_provider.as_deref(),
                        plugin.key_provider.as_deref(),
                        &prior.scopes,
                        &plugin.scopes,
                    );
                    keeps_access = preserve;
                    if preserve {
                        still_accepted = crate::fleet_guard::reach_digest(
                            old_manifest,
                            prior.key_provider.as_deref(),
                            &prior.scopes,
                        );
                    }
                    plan.upgrade(
                        &guard,
                        old_served.as_ref().filter(|_| preserve),
                        served.as_ref(),
                        now,
                    )?;
                }
                accept_reach_on_conn(
                    conn,
                    &plugin.package,
                    still_accepted.as_deref(),
                    crate::fleet_guard::reach_digest(
                        next,
                        plugin.key_provider.as_deref(),
                        &plugin.scopes,
                    )
                    .as_deref(),
                )?;
                if let Some(picks) = reviewed_access.and_then(|row| row.picks.as_ref()) {
                    let served = served.ok_or(rusqlite::Error::InvalidQuery)?;
                    answered.push((plans.len(), &plugin.package, picks, served, !keeps_access));
                }
                plans.push((plugin.manifest.manifest.key.clone(), plan));
                packages.insert(id.clone(), plugin.package.clone());
                changed_connections.push(id);
            }
            let taken = match answer {
                Some(answer) if !answered.is_empty() => self
                    .take_signed_answer_on_conn(conn, answer)?
                    .zip(Some(answer)),
                _ => None,
            };
            let mut unticked = BTreeMap::new();
            for (plan, package, picks, served, names_everyone) in answered {
                for agent in &picks.agent_ids {
                    if taken
                        .as_ref()
                        .is_some_and(|(taken, _)| taken.covers(agent, package))
                    {
                        continue;
                    }
                    plans[plan].1.pair(
                        &guard,
                        &served,
                        now,
                        Source::InstallReview(&picks.review_id),
                        agent,
                    )?;
                }
                let offered = answer.and_then(|answer| answer.offered.get(package));
                if let Some(offered) = offered.filter(|_| names_everyone) {
                    let unticked_agents = offered - &picks.agent_ids;
                    for agent in &unticked_agents {
                        super::fleet_guard::moving::forget_on_conn(
                            conn,
                            Some(package),
                            Some(agent),
                        )?;
                    }
                    unticked.insert(package.clone(), unticked_agents);
                }
            }
            for prior in &installed {
                if is_local_plugin(&prior.package)
                    || unchanged.contains(prior.package.as_str())
                    || reviewed
                        .iter()
                        .any(|plugin| plugin.package == prior.package)
                {
                    continue;
                }
                self.remove_plugin_on_conn(conn, prior, false, now)
                    .map_err(|error| plugin_error(&prior.package, error))?;
                let manifest = installed_manifest(conn, prior)?;
                retire_names(conn, prior, &manifest, None)?;
                let grants = Grants::read(conn, &prior.connection_id, true)?;
                before.extend(grants.pairs(&prior.package, Served::new(&manifest).as_ref(), now));
                let mut plan = GrantPlan::new(&prior.connection_id, grants);
                plan.revoke_all();
                plans.push((prior.key.clone(), plan));
                packages.insert(prior.connection_id.clone(), prior.package.clone());
                changed_connections.push(prior.connection_id.clone());
                removals.push(prior);
            }
            for package in packages.values() {
                conn.execute(
                    "UPDATE catalog_plugin_pick_offers SET option_ids=?2 WHERE package=?1",
                    (package, CONSUMED_PICK_OPTIONS),
                )?;
                conn.execute(
                    "UPDATE catalog_plugin_pick_offer_packages SET consumed=1 WHERE package=?1",
                    [package],
                )?;
            }
            if !packages.is_empty() {
                self.plugin_recovery.begin(packages.clone(), before.clone());
            }
            for (_, plan) in &mut plans {
                plan.journal_and_revoke(self, conn, "catalog", now)?;
            }
            for (key, plan) in &plans {
                plan.mint(conn, key)?;
            }
            for prior in removals {
                self.remove_plugin_on_conn(conn, prior, true, now)
                    .map_err(|error| plugin_error(&prior.package, error))?;
            }
            let mut pair_changes_elsewhere = Vec::new();
            if let Some((taken, answer)) = taken {
                // Last, when the grants above are written: a Fonso that has access from both
                // then has it from the record, so that a removal elsewhere reaches it.
                let followed = self.follow_signed_answer_on_conn(conn, taken, &unticked, answer)?;
                pair_changes_elsewhere = followed.pair_changes;
                pair_changes_elsewhere
                    .retain(|change| !packages.values().any(|name| *name == change.package));
            }
            let after = current_pairs(conn, packages.values(), now)?;
            // A removed install keeps the name it had; a kept one reports its
            // name after this apply.
            let mut names = labels(&installed);
            names.extend(labels_on_conn(conn, packages.values())?);
            let mut pair_changes = pair_changes(&before, &after, &names);
            pair_changes.extend(pair_changes_elsewhere);
            Ok(CatalogPluginApply {
                changed_connections,
                pair_changes,
                // Retained grants need an invalidation too: the package's pins changed.
                skill_agents: before
                    .keys()
                    .chain(after.keys())
                    .map(|(_, agent)| agent.clone())
                    .collect(),
            })
        })?;
        if !applied.changed_connections.is_empty() {
            // A signed permission can speak about what is installed now.
            self.wake_fleet_recheck();
        }
        Ok(applied)
    }

    fn remove_plugin_on_conn(
        &self,
        conn: &Connection,
        prior: &Install,
        apply: bool,
        now: i64,
    ) -> rusqlite::Result<()> {
        let owned: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM app_manifests WHERE principal=?1 AND key=?2 AND plugin_package=?3)
             AND NOT EXISTS(SELECT 1 FROM connections WHERE principal=?4 AND connection_id=?5 AND app_key<>?2)",
            params![CATALOG_PRINCIPAL, prior.key, prior.package, OWNER, prior.connection_id],
            |row| row.get(0),
        )?;
        if !owned {
            return Err(rusqlite::Error::InvalidParameterName(
                "plugin does not own its recorded connector".into(),
            ));
        }
        match self.delete_connection_on_conn(conn, OWNER, &prior.connection_id, apply, now)? {
            DeleteConnectionOutcome::Deleted { .. } | DeleteConnectionOutcome::NotFound => {}
            // A dry run may see live grants: the caller revokes them before
            // calling again to delete the connection.
            DeleteConnectionOutcome::WouldDelete { .. }
            | DeleteConnectionOutcome::HasLiveGrants { .. }
                if !apply => {}
            outcome => {
                return Err(rusqlite::Error::InvalidParameterName(format!(
                    "cannot delete connection: {outcome:?}"
                )))
            }
        }
        if !apply {
            return Ok(());
        }
        super::fleet_guard::moving::forget_on_conn(conn, Some(&prior.package), None)?;
        retire_manifest_on_conn(conn, CATALOG_PRINCIPAL, &prior.key)?;
        forget_reach_on_conn(conn, &prior.package)?;
        conn.execute(
            "DELETE FROM catalog_plugin_installs WHERE package=?1",
            [&prior.package],
        )?;
        Ok(())
    }

    /// Apply a complete provider listing to the connection this install owns.
    /// Operator-stopped connections do not participate in automatic recovery.
    pub fn set_catalog_plugin_credential(
        &self,
        install: &Install,
        credential_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        let binding = credential_id
            .map(encode_reference_binding)
            .transpose()
            .map_err(StoreError::Backend)?;
        self.inner.with_overview_write(|conn| {
            let status = if binding.is_some() { "active" } else { "auth_required" };
            let changed = conn.execute(
                "UPDATE connections SET status=?1, credential_binding=?2, generation=generation+1, updated_at_ms=?3
                 WHERE principal=?4 AND connection_id=?5 AND app_key=?6
                   AND status IN ('active', 'auth_required', 'degraded')
                   AND (credential_binding IS NOT ?2 OR (status<>?1 AND NOT (status='degraded' AND ?1='active')))
                   AND EXISTS (SELECT 1 FROM catalog_plugin_installs WHERE package=?7 AND key=?6
                               AND connection_id=?5 AND manifest_sha256=?8 AND credential_id IS ?9
                               AND (?10 IS NULL OR credential_id IS NULL OR credential_id=?10))",
                params![status, binding, now_ms(), OWNER, install.connection_id, install.key,
                    install.package, install.manifest_sha256, install.credential_id, credential_id],
            )?;
            if changed != 0 {
                invalidate_plugin_reservations(conn, &install.connection_id)?;
                if let Some(id) = credential_id {
                    // Clearing the live binding must not let another vendor
                    // account take its place on the next vault snapshot.
                    conn.execute(
                        "UPDATE catalog_plugin_installs SET credential_id=?1 WHERE package=?2 AND credential_id IS NULL",
                        (id, &install.package),
                    )?;
                }
            }
            Ok(changed != 0)
        })
    }
}

fn set_capability_on_conn(
    conn: &Connection,
    package: &str,
    capability: Option<&PluginCapability>,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE catalog_plugin_installs
         SET capability_tag=?1, capability_title=?2, capability_summary=?3, capability_guide=?4
         WHERE package=?5",
        params![
            capability.map(|cap| &cap.tag),
            capability.map(|cap| &cap.title),
            capability.map(|cap| &cap.summary),
            capability.map(|cap| &cap.guide),
            package
        ],
    )?;
    Ok(())
}

fn retired_names_on_conn(conn: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut statement =
        conn.prepare("SELECT name, package FROM catalog_plugin_retired_tool_names ORDER BY name")?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

fn owned_tool_names(install: &Install, manifest: &AppManifest) -> BTreeSet<String> {
    if install.capability_tag.is_none() || manifest.tools.is_some() {
        return BTreeSet::new();
    }
    let unscoped = install
        .package
        .rsplit('/')
        .next()
        .unwrap_or(&install.package);
    let prefix = unscoped
        .strip_prefix("plugin-")
        .unwrap_or(unscoped)
        .replace('-', "_");
    manifest
        .actions_baseline
        .iter()
        .filter(|action| !action.facade_only)
        .map(|action| format!("{prefix}_{}", action.name))
        .collect()
}

fn retire_names(
    conn: &Connection,
    install: &Install,
    manifest: &AppManifest,
    kept: Option<&BTreeSet<String>>,
) -> rusqlite::Result<()> {
    for name in owned_tool_names(install, manifest) {
        if kept.is_some_and(|kept| kept.contains(&name)) {
            continue;
        }
        conn.execute(
            "INSERT INTO catalog_plugin_retired_tool_names (name, package) VALUES (?1, ?2)
             ON CONFLICT(name) DO NOTHING",
            (name, &install.package),
        )?;
    }
    Ok(())
}

fn check_claims(
    conn: &Connection,
    installed: &[Install],
    reviewed: &[ReviewedPlugin],
    unchanged: &BTreeSet<&str>,
    access: &BTreeMap<String, PluginPackageAccess>,
) -> rusqlite::Result<()> {
    if access.is_empty() {
        return Ok(());
    }
    let mut names = retired_names_on_conn(conn)?;
    let mut tags = BTreeMap::new();
    for prior in installed
        .iter()
        .filter(|prior| prior.capability_tag.is_some())
    {
        for name in owned_tool_names(prior, &installed_manifest(conn, prior)?) {
            names.insert(name, prior.package.clone());
        }
        if is_local_plugin(&prior.package)
            || unchanged.contains(prior.package.as_str())
            || reviewed.iter().any(|row| row.package == prior.package)
        {
            tags.insert(
                prior
                    .capability_tag
                    .as_deref()
                    .expect("filtered capability tags"),
                prior.package.as_str(),
            );
        }
    }
    for plugin in reviewed {
        let Some(access) = access.get(&plugin.package) else {
            continue;
        };
        let tag = access.capability.tag.as_str();
        if tags
            .insert(tag, &plugin.package)
            .is_some_and(|owner| owner != plugin.package)
        {
            return Err(plugin_error(
                &plugin.package,
                rusqlite::Error::InvalidParameterName(format!(
                    "capability tag {tag} belongs to another plugin"
                )),
            ));
        }
        for name in &access.tool_names {
            if names
                .insert(name.clone(), plugin.package.clone())
                .is_some_and(|owner| owner != plugin.package)
            {
                return Err(plugin_error(
                    &plugin.package,
                    rusqlite::Error::InvalidParameterName(format!(
                        "tool name {name} belongs to another plugin"
                    )),
                ));
            }
        }
    }
    Ok(())
}

fn install_on_conn(
    conn: &Connection,
    generation: &str,
    plugin: &ReviewedPlugin,
    prior: Option<&Install>,
) -> rusqlite::Result<Option<String>> {
    if prior.is_some_and(|row| row.manifest_sha256 == plugin.manifest_sha256) {
        return Ok(None);
    }
    let key = &plugin.manifest.manifest.key;
    let connection_id = format!("plugin-{key}");
    let source: Option<(String, Option<String>, String)> = conn
        .query_row(
            "SELECT status, plugin_package, manifest_json
         FROM app_manifests WHERE principal=?1 AND key=?2",
            (CATALOG_PRINCIPAL, key),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if source.as_ref().is_some_and(|(status, owner, _)| {
        owner.as_deref() != Some(&plugin.package) || (prior.is_none() && status != "retired")
    }) || prior.is_some_and(|row| {
        row.key != *key || row.connection_id != connection_id || source.is_none()
    }) {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "connector key {key} is already in use"
        )));
    }
    let collision: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM connections WHERE connection_id=?1
                       AND (?2=0 OR principal<>?3 OR app_key<>?4))",
        params![connection_id, prior.is_some(), OWNER, key],
        |row| row.get(0),
    )?;
    if collision {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "connection id {connection_id} is already in use"
        )));
    }

    let previous_manifest = source
        .as_ref()
        .map(|(_, _, source)| parse_json_column::<Value>(source))
        .transpose()?;
    upsert_manifest_on_conn(
        conn,
        CATALOG_PRINCIPAL,
        &plugin.manifest,
        Some(&plugin.package),
    )?;
    let auth = &plugin.manifest.manifest.auth;
    let status = if auth.mode == AuthMode::None {
        "active"
    } else {
        "auth_required"
    };
    let now = now_ms();
    let filters = &plugin.manifest.manifest.resource_filters;
    let resource_filters = super::connections_store::resource_filter_document(
        &filters.required,
        filters.write_enabling.iter().map(String::as_str),
        None,
    )
    .to_string();
    let has_connection = if prior.is_none() {
        // Installing adds a connection only. No module or agent gets a grant
        // or a label that could confer authority to use it.
        conn.execute(
            "INSERT INTO connections (principal, connection_id, app_key, status, resource_filters, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![OWNER, connection_id, key, status, resource_filters, now],
        )?;
        true
    } else {
        let next = &plugin.manifest.manifest;
        let url_changed = previous_manifest
            .as_ref()
            .and_then(|manifest| manifest["transport"]["url"].as_str())
            != Some(next.transport.url.as_str());
        // The new transport can be used before the next vault listing, so the
        // live binding goes now. The remembered account usually stays, so that
        // no other account takes its place without the person.
        let previous_auth = previous_manifest.as_ref().map(|manifest| &manifest["auth"]);
        let next_auth = &plugin.manifest.json["auth"];
        let mcp_resource_changed = url_changed && next.mcp_oauth_resource().is_some();
        let kind_changed =
            previous_auth.is_some_and(|previous| previous["mode"] != next_auth["mode"]);
        if mcp_resource_changed || kind_changed {
            // A general MCP sign-in is for one server address, and a key is no
            // sign-in. The old one can never match again, and while it is
            // remembered the person's next one would never be used.
            conn.execute(
                "UPDATE catalog_plugin_installs SET credential_id=NULL WHERE package=?1",
                [&plugin.package],
            )?;
        }
        if previous_auth != Some(next_auth)
            || prior.and_then(|row| row.key_provider.as_ref()) != plugin.key_provider.as_ref()
            || mcp_resource_changed
        {
            conn.execute(
                "UPDATE connections SET status=?1, credential_binding=NULL
                 WHERE principal=?2 AND connection_id=?3 AND status IN ('active', 'auth_required', 'degraded')",
                (status, OWNER, &connection_id),
            )?;
        }
        if url_changed && next.tools == Some(Tools::FromServer) {
            conn.execute(
                "UPDATE connections SET tool_listing='pending' WHERE principal=?1 AND connection_id=?2",
                (OWNER, &connection_id),
            )?;
            hold_tools_for_url_change(conn, OWNER, &connection_id, now)?;
        }
        if next.tools == Some(Tools::FromServer) {
            hold_tools_for_updated_policy(conn, &connection_id, next)?;
        }
        let resource_filters =
            updated_filters(conn, &connection_id, previous_manifest.as_ref(), next)?.to_string();
        let updated = conn.execute(
            "UPDATE connections SET generation=generation+1, resource_filters=?1, updated_at_ms=?2
             WHERE principal=?3 AND connection_id=?4",
            (resource_filters, now, OWNER, &connection_id),
        )?;
        invalidate_plugin_reservations(conn, &connection_id)?;
        updated != 0
    };
    if has_connection {
        seed_catalog_plugin_from_manifest_on_conn(
            conn,
            OWNER,
            &connection_id,
            key,
            previous_manifest.as_ref(),
        )?;
    }
    let scopes = (!plugin.scopes.is_empty())
        .then(|| serde_json::to_string(&plugin.scopes))
        .transpose()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
    conn.execute(
        "INSERT INTO catalog_plugin_installs (package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id, key_provider, oauth_scopes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(package) DO UPDATE SET version=excluded.version, manifest_sha256=excluded.manifest_sha256,
             archive_sha256=excluded.archive_sha256, generation_id=excluded.generation_id,
             key_provider=excluded.key_provider, oauth_scopes=excluded.oauth_scopes",
        params![plugin.package, plugin.version, plugin.manifest_sha256, plugin.archive_sha256, key, connection_id, generation, plugin.key_provider, scopes],
    )?;
    Ok(Some(connection_id))
}

/// The filters of a plugin's connection after an update: those of the new
/// version, with what the person had limited further. The values allowed for a
/// filter that the new version doesn't have are gone, and [`loosened_filters`]
/// makes such an update ask.
fn updated_filters(
    conn: &Connection,
    connection_id: &str,
    previous_manifest: Option<&Value>,
    next: &AppManifest,
) -> rusqlite::Result<Value> {
    let stored: Value = conn
        .query_row(
            "SELECT resource_filters FROM connections WHERE principal=?1 AND connection_id=?2",
            (OWNER, connection_id),
            |row| parse_json_column(&row.get::<_, String>(0)?),
        )
        .optional()?
        .unwrap_or_default();
    let filters = &next.resource_filters;
    // An empty list where the old version had filters is how a person switches
    // off the writes that a manifest lists itself. A connection from before
    // filters were stored has no list at all.
    let writes_off = next.tools.is_none()
        && stored["write_enabling"]
            .as_array()
            .is_some_and(Vec::is_empty)
        && previous_manifest
            .and_then(|manifest| manifest["resource_filters"]["write_enabling"].as_array())
            .is_some_and(|keys| !keys.is_empty());
    let write_enabling: &[String] = if writes_off {
        &[]
    } else {
        &filters.write_enabling
    };
    let values: serde_json::Map<String, Value> = stored["values"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, _)| filters.declares(key))
        .map(|(key, allowed)| (key.clone(), allowed.clone()))
        .collect();
    Ok(super::connections_store::resource_filter_document(
        &filters.required,
        write_enabling.iter().map(String::as_str),
        (!values.is_empty()).then_some(&values),
    ))
}

fn hold_tools_for_updated_policy(
    conn: &Connection,
    connection_id: &str,
    manifest: &AppManifest,
) -> rusqlite::Result<()> {
    // An update can grant Fonsos access before the next discovery. Evaluate
    // new holds against the last observed schema in the install transaction.
    let mut read = conn.prepare_cached(
        "SELECT schema_json FROM catalog_actions
        WHERE principal=?1 AND connection_id=?2 AND name=?3 AND tool_annotations_hash IS NOT NULL",
    )?;
    let mut hold = conn.prepare_cached(
        "UPDATE catalog_actions SET
        status=CASE WHEN status='disabled' THEN status ELSE 'quarantined' END,
        quarantine_reason=?4, generation=generation+1
        WHERE principal=?1 AND connection_id=?2 AND name=?3
          AND quarantine_reason IS NOT ?4 AND quarantine_reason IS NOT ?5",
    )?;
    for action in &manifest.actions_baseline {
        if !action.returns_credential_material() && action.targets.is_none() {
            continue;
        }
        let schema = read
            .query_row((OWNER, connection_id, &action.name), |row| {
                parse_json_column::<Value>(&row.get::<_, String>(0)?)
            })
            .optional()?;
        if let Some(reason) = schema
            .as_ref()
            .and_then(|schema| action.server_hold(schema))
        {
            hold.execute((
                OWNER,
                connection_id,
                &action.name,
                reason,
                crate::manifest::CREDENTIAL_TOOL_HOLD,
            ))?;
        }
    }
    Ok(())
}

fn invalidate_plugin_reservations(conn: &Connection, connection_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE reservations SET status='invalidated' WHERE principal=?1 AND connection_id=?2 AND status='reserved'",
        (OWNER, connection_id),
    )?;
    Ok(())
}

fn plugin_error(package: &str, error: rusqlite::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(
        std::io::Error::other(format!("plugin {package}: {error}")).into(),
    )
}

#[cfg(test)]
#[path = "catalog_plugins/access_tests.rs"]
mod access_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_69_preserves_existing_manifests_and_adds_install_tracking() {
        let descriptor = plexus_store_descriptor(crate::test_scratch::store_path());
        let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
        let boundary = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 69)
            .unwrap();
        inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
        inner.with_conn_fenced(|conn| conn.execute_batch(
            "INSERT INTO app_manifests (principal, key, schema_version, content_hash, manifest_json, ingested_at_ms, status)
             VALUES ('system','boot',1,'old-hash','{}',1,'retired')",
        )).unwrap();
        assert_eq!(
            inner
                .migrate("plexus", &MIGRATIONS[..=boundary])
                .unwrap()
                .applied,
            1
        );
        inner.with_read(|conn| {
            let boot: (String, String, Option<String>) = conn.query_row(
                "SELECT content_hash, status, plugin_package FROM app_manifests WHERE key='boot'", [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(boot, ("old-hash".into(), "retired".into(), None));
            let installs: i64 = conn.query_row("SELECT count(*) FROM catalog_plugin_installs", [], |row| row.get(0))?;
            assert_eq!(installs, 0);
            Ok(())
        }).unwrap();
    }
}
