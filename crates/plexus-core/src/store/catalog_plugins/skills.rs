use super::*;
use serde::{Deserialize, Serialize};

/// Metadata and file pins accepted for an installed package, never skill bodies.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PluginSkillIndex {
    Ready {
        skills: BTreeMap<String, PluginSkill>,
        unavailable: BTreeMap<String, PluginSkillProblem>,
    },
    Unverified,
}

// Older inventories used the same gap for unreadable files and digest mismatches.
const NEEDS_BACKFILL: &str = "(skill_inventory_json IS NULL
    OR json_extract(skill_inventory_json, '$.status')='unverified'
    OR EXISTS (SELECT 1 FROM json_each(skill_inventory_json, '$.unavailable')
               WHERE value='skill_file_unverified'))";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSkill {
    pub name: String,
    pub description: String,
    pub title: Option<String>,
    pub guide: bool,
    pub files: BTreeMap<String, PluginSkillFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSkillFile {
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginSkillProblem {
    SkillMetadataInvalid,
    /// An older inventory did not distinguish a failed read from a bad digest.
    SkillFileUnverified,
    SkillFileDigestMismatch,
}

impl PluginSkillProblem {
    pub fn code(self) -> &'static str {
        match self {
            Self::SkillMetadataInvalid => "skill_metadata_invalid",
            Self::SkillFileUnverified | Self::SkillFileDigestMismatch => "skill_file_unverified",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GrantedSkillPackage {
    pub package: String,
    pub version: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub plugin_title: String,
    pub index: Option<PluginSkillIndex>,
}

pub(super) fn set_on_conn(
    conn: &Connection,
    package: &str,
    index: Option<&PluginSkillIndex>,
) -> rusqlite::Result<()> {
    let json = index.map(encode_json).transpose()?;
    conn.execute(
        "UPDATE catalog_plugin_installs SET skill_inventory_json=?2 WHERE package=?1",
        (package, json),
    )?;
    Ok(())
}

fn encode_json(index: &PluginSkillIndex) -> rusqlite::Result<String> {
    serde_json::to_string(index)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

impl PlexusStore {
    pub fn granted_catalog_skill_packages(
        &self,
        agent: &str,
    ) -> Result<Vec<GrantedSkillPackage>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT i.package, i.version, i.manifest_sha256, i.archive_sha256, i.connection_id,
                        m.manifest_json, i.skill_inventory_json
                 FROM catalog_plugin_installs i JOIN app_manifests m
                    ON m.principal=?1 AND m.key=i.key AND m.plugin_package=i.package
                 WHERE i.package NOT GLOB '@local/*' ORDER BY i.package",
            )?;
            let mut rows = query.query([CATALOG_PRINCIPAL])?;
            let mut granted = Vec::new();
            while let Some(row) = rows.next()? {
                let connection: String = row.get(4)?;
                if self.catalog_plugin_awaiting_recovery(&connection) {
                    continue;
                }
                let manifest: AppManifest = parse_json_column(&row.get::<_, String>(5)?)?;
                if access::access_for_manifest(conn, &connection, &manifest, agent)?
                    == PluginAccessState::Granted
                {
                    let index: Option<String> = row.get(6)?;
                    granted.push((
                        connection,
                        GrantedSkillPackage {
                            package: row.get(0)?,
                            version: row.get(1)?,
                            manifest_sha256: row.get(2)?,
                            archive_sha256: row.get(3)?,
                            plugin_title: manifest.name,
                            index: index.as_deref().map(parse_json_column).transpose()?,
                        },
                    ));
                }
            }
            Ok(granted
                .into_iter()
                .filter_map(|(connection, package)| {
                    (!self.catalog_plugin_awaiting_recovery(&connection)).then_some(package)
                })
                .collect())
        })
    }

    pub fn catalog_skill_packages_to_backfill(&self) -> Result<Vec<Install>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(&format!(
                "SELECT {INSTALL_COLUMNS} FROM catalog_plugin_installs
                  WHERE package NOT GLOB '@local/*' AND {NEEDS_BACKFILL}
                 ORDER BY package"
            ))?;
            let rows = query.query_map([], map_install)?;
            rows.collect()
        })
    }

    pub fn backfill_catalog_skill_index(
        &self,
        install: &Install,
        index: &PluginSkillIndex,
    ) -> Result<BTreeSet<String>, StoreError> {
        self.plugin_write(false, |conn| {
            let json = encode_json(index)?;
            let changed = conn.execute(
                &format!(
                    "UPDATE catalog_plugin_installs SET skill_inventory_json=?1
                 WHERE package=?2 AND version=?3 AND manifest_sha256=?4 AND archive_sha256=?5
                    AND skill_inventory_json IS NOT ?1
                     AND {NEEDS_BACKFILL}
                     AND (?6 OR skill_inventory_json IS NULL)"
                ),
                params![
                    json,
                    install.package,
                    install.version,
                    install.manifest_sha256,
                    install.archive_sha256,
                    matches!(index, PluginSkillIndex::Ready { .. })
                ],
            )?;
            if changed == 0 {
                return Ok(BTreeSet::new());
            }
            Ok(current_pairs(conn, [&install.package], now_ms())?
                .into_keys()
                .map(|(_, agent)| agent)
                .collect())
        })
    }
}
