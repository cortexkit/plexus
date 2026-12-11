//! Built-in search grants, bounded by the same label and connection gates as operator grants.

use super::*;
use rusqlite::params;

pub(super) const LABEL: &str = "web-search";
const OWNER: &str = "direct";
const ACTIONS: &str = r#"["search","searchGitHub"]"#;

// Match the principals the daemon stamps at route bind. Replace this list
// when the daemon's module supervisor publishes the `first_party: true` catalog
// mark on installed modules. Grants cover only direct-owned connections to
// reviewed web search providers and grep.app.
const DEFAULT_SEARCH_GRANTS: &[(&str, &str)] = &[
    ("reserved:prefrontal", "lg_default-search:prefrontal"),
    ("reserved:broca", "lg_default-search:broca"),
    // Keep the deployed ID so past revocations also apply to the default.
    ("reserved:thalamus", "lg_e205e510e4e54e63edbe0ae6"),
    ("reserved:basal", "lg_default-search:basal"),
    ("reserved:striatum", "lg_default-search:striatum"),
];

pub(super) fn reviewed_search_action(
    conn: &Connection,
    owner: &str,
    app: &str,
) -> rusqlite::Result<Option<&'static str>> {
    if owner != OWNER {
        return Ok(None);
    }
    let action = if app == crate::code_search::BACKEND {
        crate::code_search::ACTION
    } else if crate::web_search::providers::PROVIDER_NAMES
        .iter()
        .any(|provider| provider.app_key == app && provider.action == "search")
    {
        "search"
    } else {
        return Ok(None);
    };
    let reviewed = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM app_manifests m, json_each(m.manifest_json,'$.actions_baseline') a
                       WHERE m.principal=?1 AND m.key=?2 AND m.status='active'
                         AND a.value->>'name'=?3 AND a.value->>'risk'='read')",
        (CATALOG_PRINCIPAL, app, action),
        |row| row.get::<_, bool>(0),
    )?;
    Ok(reviewed.then_some(action))
}

pub(super) fn ensure_membership(conn: &Connection, id: &str, action: &str) -> rusqlite::Result<()> {
    if !connections_store::bot_connection_on_conn(conn, OWNER, id)? {
        labels::add_label_on_conn(conn, OWNER, id, LABEL)?;
        conn.execute(
            "UPDATE connection_labels SET default_search_action=?4
             WHERE principal=?1 AND connection_id=?2 AND label=?3 AND default_search_action IS NOT ?4",
            (OWNER, id, LABEL, action),
        )?;
    }
    Ok(())
}

fn ensure_memberships(conn: &Connection) -> rusqlite::Result<()> {
    let mut statement = conn.prepare(
        "SELECT connection_id,app_key FROM connections WHERE principal=?1 AND status<>'revoked'",
    )?;
    let connections = statement
        .query_map([OWNER], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(statement);
    for (id, app) in connections {
        if let Some(action) = reviewed_search_action(conn, OWNER, &app)? {
            ensure_membership(conn, &id, action)?;
        } else {
            // A withdrawn reviewed search action must not inherit the default
            // from an earlier startup. Any ordinary membership is untouched.
            conn.execute(
                "UPDATE connection_labels SET default_search_action=NULL
                 WHERE principal=?1 AND connection_id=?2 AND label=?3 AND default_search_action IS NOT NULL",
                (OWNER, id, LABEL),
            )?;
        }
    }
    Ok(())
}

fn seed_grant(conn: &Connection, grantee: &str, grant_id: &str) -> rusqlite::Result<bool> {
    let exists_or_revoked: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM label_grants WHERE principal=?1 AND grant_id=?2 AND is_default_search=1)
             OR EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
        (OWNER, grant_id), |row| row.get(0),
    )?;
    if exists_or_revoked {
        return Ok(false);
    }

    let adopted = conn.execute(
        "UPDATE label_grants SET is_default_search=1,generation=generation+1
         WHERE principal=?1 AND grant_id=?2 AND grantee_principal=?3 AND label=?4
           AND authority_kind='invoke' AND expires_at IS NULL
           AND json_array_length(action_selectors)=2
           AND EXISTS(SELECT 1 FROM json_each(action_selectors) WHERE value='search')
           AND EXISTS(SELECT 1 FROM json_each(action_selectors) WHERE value='searchGitHub')",
        (OWNER, grant_id, grantee, LABEL),
    )? != 0;
    if !adopted {
        conn.execute(
            "INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,
                 action_selectors,created_at_ms,is_default_search) VALUES (?1,?2,?3,?4,'invoke',?5,?6,1)",
            params![grant_id, OWNER, grantee, LABEL, ACTIONS, now_ms()],
        )?;
    }
    Ok(true)
}

impl PlexusStore {
    /// Seed after journal replay and catalog ingestion, before serving routes.
    pub fn ensure_default_search_grants(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            ensure_memberships(conn)?;
            for &(grantee, id) in DEFAULT_SEARCH_GRANTS {
                if seed_grant(conn, grantee, id)? {
                    // Perform the cutover once, atomically with the creation or
                    // adoption of the default. Later operator grants stay put.
                    self.retire_redundant_search_grants(conn, grantee, id)?;
                }
            }
            Ok(())
        })
    }

    /// Built-in holders that will already be covered when this app enrolls.
    pub fn default_search_grantees(
        &self,
        owner: &str,
        app: &str,
        id: Option<&str>,
    ) -> Result<BTreeSet<String>, StoreError> {
        self.inner.with_read(|conn| {
            let Some(action) = reviewed_search_action(conn, owner, app)? else {
                return Ok(BTreeSet::new());
            };
            let mut query = conn.prepare(
                "SELECT g.grantee_principal FROM label_grants g WHERE g.principal=?1 AND g.is_default_search=1
                   AND (?2 IS NULL OR EXISTS (SELECT 1 FROM call_grants projected, json_each(projected.action_selectors) a
                        WHERE projected.principal=g.principal AND projected.grant_id=g.grant_id
                          AND projected.connection_id=?2 AND projected.label_priority=1 AND a.value=?3))",
            )?;
            let rows = query.query_map((owner, id, action), |row| row.get(0))?;
            rows.collect()
        })
    }

    /// Do not turn an explicit grant on a single connection into access to
    /// more providers for a built-in holder, even after its default is revoked.
    pub fn has_default_search_history(
        &self,
        owner: &str,
        grantee: &str,
    ) -> Result<bool, StoreError> {
        let Some((_, id)) = DEFAULT_SEARCH_GRANTS
            .iter()
            .find(|(holder, _)| *holder == grantee)
        else {
            return Ok(false);
        };
        if owner != OWNER {
            return Ok(false);
        }
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM label_grants WHERE principal=?1 AND grant_id=?2 AND is_default_search=1)
                     OR EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
                (owner, *id), |row| row.get(0),
            )
        })
    }

    fn retire_redundant_search_grants(
        &self,
        conn: &Connection,
        grantee: &str,
        id: &str,
    ) -> rusqlite::Result<()> {
        let mut query = conn.prepare(
            "SELECT g.grant_id, g.expires_at IS NULL AND g.agent_id IS NULL AND g.risk_ceiling='read'
                      AND c.resource_filters='{}' AND json_array_length(g.action_selectors)=1
                      AND EXISTS(SELECT 1 FROM json_each(g.action_selectors) WHERE value=l.default_search_action)
                      AND NOT EXISTS(SELECT 1 FROM plugin_grant_sources p WHERE p.grant_id=g.grant_id)
                      AND EXISTS(SELECT 1 FROM call_grants projected, json_each(projected.action_selectors) a
                                 WHERE projected.principal=g.principal AND projected.connection_id=g.connection_id
                                   AND projected.grant_id=?4 AND projected.label_priority=1
                                   AND a.value=l.default_search_action)
             FROM grants g JOIN connections c ON c.principal=g.principal AND c.connection_id=g.connection_id
             JOIN connection_labels l ON l.principal=g.principal AND l.connection_id=g.connection_id
             WHERE g.principal=?1 AND g.grantee_principal=?2 AND l.label=?3 AND l.default_search_action IS NOT NULL
               AND g.authority_kind='invoke'
               AND EXISTS(SELECT 1 FROM json_each(g.action_selectors) WHERE value IN ('search','searchGitHub','*'))
             ORDER BY g.grant_id",
        )?;
        let grants = query
            .query_map((OWNER, grantee, LABEL, id), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(query);
        let mut kept = Vec::new();
        for (grant_id, redundant) in grants {
            if redundant {
                self.revoke_grant_on_conn(
                    conn,
                    OWNER,
                    &grant_id,
                    "system",
                    Some(&|row| {
                        let mut audit = AuditRecord::ceremony(
                            OWNER,
                            None,
                            Some(&row.connection_id),
                            "revoke_grant",
                            &row.risk_ceiling,
                            None,
                        );
                        audit.acting_principal = "system".into();
                        audit
                    }),
                )?;
            } else {
                kept.push(grant_id);
            }
        }
        let mut audit =
            AuditRecord::ceremony(OWNER, None, None, "grant_default_search", "read", None);
        audit.acting_principal = "system".into();
        audit.args_redaction_summary = Some(
            serde_json::json!({"actor":"system", "grantee":grantee,
            "grant_id":id, "retained_grant_ids":kept})
            .to_string(),
        );
        append_audit_on_conn(conn, &audit, None, None, None, None)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "default_search_tests.rs"]
mod tests;
