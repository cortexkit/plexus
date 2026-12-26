//! Index metadata from accepted package members without storing skill bodies.

use super::{blobs, body, parse_plugin_manifest, Install, Package, Refusal};
use crate::{plugin_skills, ModuleState};
use plexus_core::storage::catalog_plugins::{
    PluginSkill, PluginSkillFile, PluginSkillIndex, PluginSkillProblem,
};
use serde_json::Value;
use serde_yaml_ng::Value as Yaml;
use std::collections::BTreeMap;

pub(crate) const FILE_LIMIT: u64 = 1024 * 1024;
const FRONTMATTER_LIMIT: usize = 16 * 1024;

pub(super) async fn index(
    package: &Package,
    manifest: &Value,
    verified_guide: Option<&str>,
    peer: &impl blobs::CatalogPeer,
) -> Result<PluginSkillIndex, Refusal> {
    let files = body::files(manifest)?;
    let guide_path = manifest["body"]["capability"]["guide"].as_str();
    let mut skills = BTreeMap::new();
    let mut unavailable = BTreeMap::new();
    for (&path, file) in files.iter().filter(|(path, _)| body::is_skill(path)) {
        let guide = guide_path == Some(path);
        let metadata = if !plugin_skills::relative_path(path) || file.bytes > FILE_LIMIT {
            Err(PluginSkillProblem::SkillMetadataInvalid)
        } else if let Some(text) = verified_guide.filter(|_| guide) {
            frontmatter(text.as_bytes())
        } else {
            match blobs::read_member(package, file, FILE_LIMIT, peer).await {
                Ok(bytes) => frontmatter(&bytes),
                Err(error) if error.code == "sha_mismatch" => {
                    Err(PluginSkillProblem::SkillFileDigestMismatch)
                }
                Err(error) => return Err(error),
            }
        };
        let (name, description, title) = match metadata {
            Ok(metadata) => metadata,
            Err(problem) => {
                unavailable.insert(path.to_owned(), problem);
                continue;
            }
        };
        let prefix = path.strip_suffix("SKILL.md").expect("skill path suffix");
        let members = files
            .range(prefix..)
            .take_while(|(path, _)| path.starts_with(prefix))
            .filter_map(|(path, file)| {
                let relative = path.strip_prefix(prefix)?;
                (plugin_skills::relative_path(relative) && blobs::valid_digest(file.sha256)).then(
                    || {
                        (
                            relative.to_owned(),
                            PluginSkillFile {
                                sha256: file.sha256.to_owned(),
                                bytes: file.bytes,
                            },
                        )
                    },
                )
            })
            .collect();
        skills.insert(
            path.to_owned(),
            PluginSkill {
                name,
                description,
                title,
                guide,
                files: members,
            },
        );
    }
    Ok(PluginSkillIndex::Ready {
        skills,
        unavailable,
    })
}

fn frontmatter(bytes: &[u8]) -> Result<(String, String, Option<String>), PluginSkillProblem> {
    let invalid = PluginSkillProblem::SkillMetadataInvalid;
    let text = std::str::from_utf8(bytes).map_err(|_| invalid)?;
    let (begin, text) = text.split_once('\n').ok_or(invalid)?;
    if begin.trim_end_matches('\r') != "---" {
        return Err(invalid);
    }
    let mut len = 0;
    let mut end = None;
    for line in text.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']) == "---" {
            end = Some(len);
            break;
        }
        len += line.len();
        if len > FRONTMATTER_LIMIT {
            return Err(invalid);
        }
    }
    let frontmatter: Yaml =
        serde_yaml_ng::from_str(&text[..end.ok_or(invalid)?]).map_err(|_| invalid)?;
    let fields = frontmatter.as_mapping().ok_or(invalid)?;
    let string = |value: &Yaml| {
        value
            .as_str()
            .filter(|text| !text.trim().is_empty())
            .map(str::to_owned)
            .ok_or(invalid)
    };
    Ok((
        string(fields.get("name").ok_or(invalid)?)?,
        string(fields.get("description").ok_or(invalid)?)?,
        fields.get("title").map(string).transpose()?,
    ))
}

async fn backfill_index(
    install: &Install,
    peer: &impl blobs::CatalogPeer,
) -> Result<PluginSkillIndex, Refusal> {
    let package = Package::from_install(install);
    let bytes = blobs::manifest(&package, peer).await?;
    let manifest = parse_plugin_manifest(&bytes, &package, Some(&install.version))?;
    body::parse(&manifest)?;
    index(&package, &manifest, None, peer).await
}

pub(super) async fn backfill(
    state: &ModuleState,
    peer: &impl blobs::CatalogPeer,
) -> Result<(), cortexkit_store::StoreError> {
    let store = state.store();
    let installs = crate::blocking_section(|| store.catalog_skill_packages_to_backfill())?;
    for install in installs {
        let index = backfill_index(&install, peer)
            .await
            .unwrap_or(PluginSkillIndex::Unverified);
        let agents =
            crate::blocking_section(|| store.backfill_catalog_skill_index(&install, &index))?;
        plugin_skills::publish_changes(state, agents);
    }
    Ok(())
}

pub(crate) async fn read_file(
    state: &ModuleState,
    archive: &str,
    path: &str,
    pin: &PluginSkillFile,
) -> Result<Vec<u8>, Refusal> {
    let file = body::File {
        path,
        sha256: &pin.sha256,
        bytes: pin.bytes,
    };
    #[cfg(test)]
    if let Some(peer) = &state.runtime.plugin_skill_peer {
        return blobs::read_archive_member(archive, &file, FILE_LIMIT, peer).await;
    }
    let peer = blobs::Entorhinal::new(state.runtime.catalog_consumer_connection_file.as_deref());
    blobs::read_archive_member(archive, &file, FILE_LIMIT, &peer).await
}

#[cfg(test)]
pub(crate) struct FixturePeer(
    pub Box<dyn Fn(&'static str, Value) -> Result<Value, Refusal> + Send + Sync>,
);

#[cfg(test)]
impl blobs::CatalogPeer for FixturePeer {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        (self.0)(method, params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::json;

    #[tokio::test]
    async fn an_unreadable_skill_waits_but_a_digest_mismatch_is_a_real_gap() {
        let path = "skills/cedar/SKILL.md";
        let text = b"---\nname: cedar\ndescription: A sample skill\n---\n";
        let package = Package {
            name: "@cortexkit/plugin-cedar".into(),
            kind: "plugin".into(),
            version: json!("1.0.0"),
            manifest_sha256: "1".repeat(64),
            archive_sha256: "2".repeat(64),
        };
        let mut manifest = json!({"files":[{"path":path,"sha256":plexus_core::jcs::sha256_hex(text),"bytes":text.len()}]});
        let unavailable = FixturePeer(Box::new(|_, _| {
            Err(Refusal::new("catalog_read_failed", "try later"))
        }));
        assert_eq!(
            index(&package, &manifest, None, &unavailable)
                .await
                .unwrap_err()
                .code,
            "catalog_read_failed"
        );
        let available = FixturePeer(Box::new(move |_, _| {
            Ok(json!({"bytes":STANDARD.encode(text),"offset":0,"total":text.len()}))
        }));
        assert!(
            matches!(index(&package, &manifest, None, &available).await.unwrap(),
            PluginSkillIndex::Ready { skills, unavailable } if skills.contains_key(path) && unavailable.is_empty())
        );
        manifest["files"][0]["sha256"] = json!("3".repeat(64));
        assert!(
            matches!(index(&package, &manifest, None, &available).await.unwrap(),
            PluginSkillIndex::Ready { skills, unavailable } if skills.is_empty() && unavailable[path].code() == "skill_file_unverified")
        );
    }
}
