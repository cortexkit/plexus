//! Durable state for connectors on Entorhinal's computer install target.

use super::catalog_store::{
    retire_manifest_on_conn, seed_catalog_plugin_from_manifest_on_conn, upsert_manifest_on_conn,
};
use super::*;
use crate::manifest::{AuthMode, IngestedManifest};
use rusqlite::{params, Connection};
use std::collections::BTreeSet;

pub const OWNER: &str = "direct";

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
    pub credential_id: Option<String>,
}

pub struct ReviewedPlugin {
    pub package: String,
    pub version: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub key_provider: Option<String>,
    pub manifest: IngestedManifest,
}

fn installs_on_conn(conn: &Connection) -> rusqlite::Result<Vec<Install>> {
    let mut statement = conn.prepare(
        "SELECT package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id, key_provider, credential_id
         FROM catalog_plugin_installs ORDER BY package",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(Install {
            package: row.get(0)?,
            version: row.get(1)?,
            manifest_sha256: row.get(2)?,
            archive_sha256: row.get(3)?,
            key: row.get(4)?,
            connection_id: row.get(5)?,
            generation_id: row.get(6)?,
            key_provider: row.get(7)?,
            credential_id: row.get(8)?,
        })
    })?;
    rows.collect()
}

impl PlexusStore {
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

    pub fn catalog_plugin_key_taken(&self, package: &str, key: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM app_manifests WHERE principal=?1 AND key=?2
                               AND plugin_package IS NOT ?3)",
                (CATALOG_PRINCIPAL, key, package),
                |row| row.get(0),
            )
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
        self.inner.with_conn_fenced(|conn| {
            let installed = installs_on_conn(conn)?;
            let mut changed = Vec::new();
            for plugin in reviewed {
                let prior = installed.iter().find(|row| row.package == plugin.package);
                if let Some(id) = install_on_conn(conn, generation, plugin, prior)
                    .map_err(|error| plugin_error(&plugin.package, error))?
                {
                    changed.push(id);
                }
            }
            for prior in installed {
                if unchanged.contains(prior.package.as_str())
                    || reviewed
                        .iter()
                        .any(|plugin| plugin.package == prior.package)
                {
                    continue;
                }
                self.remove_plugin_on_conn(conn, &prior)
                    .map_err(|error| plugin_error(&prior.package, error))?;
                changed.push(prior.connection_id);
            }
            Ok(changed)
        })
    }

    fn remove_plugin_on_conn(&self, conn: &Connection, prior: &Install) -> rusqlite::Result<()> {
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
        match self.delete_connection_on_conn(conn, OWNER, &prior.connection_id, true, now_ms())? {
            DeleteConnectionOutcome::Deleted { .. } | DeleteConnectionOutcome::NotFound => {}
            outcome => {
                return Err(rusqlite::Error::InvalidParameterName(format!(
                    "cannot delete connection: {outcome:?}"
                )))
            }
        }
        retire_manifest_on_conn(conn, CATALOG_PRINCIPAL, &prior.key)?;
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
        self.inner.with_conn_fenced(|conn| {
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
    let has_connection = if prior.is_none() {
        // Installing adds a connection only. No module or agent gets a grant
        // or a label that could confer authority to use it.
        conn.execute(
            "INSERT INTO connections (principal, connection_id, app_key, status, resource_filters, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, '{}', ?5, ?5)",
            params![OWNER, connection_id, key, status, now],
        )?;
        true
    } else {
        if previous_manifest.as_ref().map(|manifest| &manifest["auth"])
            != Some(&plugin.manifest.json["auth"])
            || prior.and_then(|row| row.key_provider.as_ref()) != plugin.key_provider.as_ref()
        {
            conn.execute(
                "UPDATE connections SET status=?1, credential_binding=NULL
                 WHERE principal=?2 AND connection_id=?3 AND status IN ('active', 'auth_required', 'degraded')",
                (status, OWNER, &connection_id),
            )?;
        }
        let updated = conn.execute(
            "UPDATE connections SET generation=generation+1, updated_at_ms=?1
             WHERE principal=?2 AND connection_id=?3",
            (now, OWNER, &connection_id),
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
    conn.execute(
        "INSERT INTO catalog_plugin_installs (package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id, key_provider)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(package) DO UPDATE SET version=excluded.version, manifest_sha256=excluded.manifest_sha256,
             archive_sha256=excluded.archive_sha256, generation_id=excluded.generation_id, key_provider=excluded.key_provider",
        params![plugin.package, plugin.version, plugin.manifest_sha256, plugin.archive_sha256, key, connection_id, generation, plugin.key_provider],
    )?;
    Ok(Some(connection_id))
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
            assert!(installs_on_conn(conn)?.is_empty());
            Ok(())
        }).unwrap();
    }
}
