//! Built-in search grants, bounded by the same label and connection gates as operator grants.

use super::*;
use default_grants::{DefaultGrant, Target};

pub(super) const LABEL: &str = "web-search";
const OWNER: &str = "direct";
const ACTIONS: &str = r#"["search","searchGitHub"]"#;
/// The database trigger `default_search_permission_ended` deletes grants with
/// this prefix together with the built-in permission they belong to.
const EXTENSION_PREFIX: &str = "default-search:";

// Match the principals the daemon stamps at route bind. Replace this list
// when the daemon's module supervisor publishes the `first_party: true` catalog
// mark on installed modules. Grants cover only direct-owned connections to
// reviewed web search providers and grep.app.
const DEFAULT_SEARCH_GRANTS: &[(&str, &str)] = &[
    ("reserved:prefrontal", "lg_default-search:prefrontal"),
    ("reserved:broca", "lg_default-search:broca"),
    // Third-Party Harnesses registers as `thalamus-harness`; `thalamus` was
    // its retired gateway module and gets nothing.
    (
        "reserved:thalamus-harness",
        "lg_default-search:thalamus-harness",
    ),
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
    Ok(reviewed_as_read(conn, app, action)?.then_some(action))
}

fn reviewed_as_read(conn: &Connection, app: &str, action: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM app_manifests m, json_each(m.manifest_json,'$.actions_baseline') a
                       WHERE m.principal=?1 AND m.key=?2 AND m.status='active'
                         AND a.value->>'name'=?3 AND a.value->>'risk'='read')",
        (CATALOG_PRINCIPAL, app, action),
        |row| row.get(0),
    )
}

/// Whether a grant on one connection belongs to the built-in search permission
/// (see [`PlexusStore::extend_default_search`]). It has no row of its own on the
/// Permissions page, because it ends with the built-in permission's row.
pub(crate) fn extends_default(owner: &str, grant_id: &str) -> bool {
    owner == OWNER && grant_id.starts_with(EXTENSION_PREFIX)
}

/// Whether `caller` may use `action` on every connected search service. The
/// permission belongs to the label, so it holds before any service is
/// connected, when no per-connection grant can exist yet.
pub(super) fn permitted_by_label(
    conn: &Connection,
    caller: &str,
    action: &str,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM label_grants g, json_each(g.action_selectors) a
         WHERE g.principal=?1 AND g.grantee_principal=?2 AND g.label=?3
           AND g.authority_kind='invoke' AND a.value=?4
           AND (g.expires_at IS NULL OR g.expires_at>?5))",
        (OWNER, caller, LABEL, action, now_ms),
        |row| row.get(0),
    )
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

fn search_default<'a>(grantee: &'a str, id: &'a str) -> DefaultGrant<'a> {
    DefaultGrant {
        owner: OWNER,
        id,
        grantee,
        target: Target::SearchLabel,
    }
}

impl PlexusStore {
    /// Seed after journal replay and catalog ingestion, before serving routes.
    pub fn ensure_default_search_grants(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            ensure_memberships(conn)?;
            for &(grantee, id) in DEFAULT_SEARCH_GRANTS {
                if search_default(grantee, id).seed(conn, ACTIONS)? {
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

    /// Let every module that still holds the built-in search permission use the
    /// connection of a provider whose search action has another name, which the
    /// label's permission can't cover. Returns the modules that were added.
    ///
    /// The grants end with the built-in permission: a trigger in the database
    /// deletes them in the same step, whichever way the permission is removed.
    /// If the person removes only one of these grants, it isn't created again.
    pub fn extend_default_search(
        &self,
        provider: &crate::web_search::providers::ProviderName,
        connection_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let usable: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM connections c WHERE c.principal=?1 AND c.connection_id=?2
                   AND c.app_key=?3 AND c.status<>'revoked'
                   AND c.ceiling_risk IN ('read','write','destructive')
                   AND EXISTS(SELECT 1 FROM json_each(c.ceiling_selectors) s WHERE s.value IN (?4,'*')))",
                (OWNER, connection_id, provider.app_key, provider.action),
                |row| row.get(0),
            )?;
            if !usable
                || reviewed_search_action(conn, OWNER, provider.app_key)?.is_some()
                || !reviewed_as_read(conn, provider.app_key, provider.action)?
            {
                return Ok(Vec::new());
            }
            let holders = conn
                .prepare(
                    "SELECT grantee_principal FROM label_grants
                     WHERE principal=?1 AND is_default_search=1 ORDER BY grantee_principal",
                )?
                .query_map([OWNER], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            let actions = serde_json::json!([provider.action]).to_string();
            let mut added = Vec::new();
            for holder in holders {
                let module = holder.strip_prefix("reserved:").unwrap_or(&holder);
                let id = format!("{EXTENSION_PREFIX}{module}:{connection_id}");
                let grant = DefaultGrant {
                    owner: OWNER,
                    id: &id,
                    grantee: &holder,
                    target: Target::Handle(connection_id, "read"),
                };
                if grant.seed(conn, &actions)? {
                    added.push(holder);
                }
            }
            if !added.is_empty() {
                let mut audit = AuditRecord::ceremony(
                    OWNER,
                    None,
                    Some(connection_id),
                    "grant_default_search",
                    "read",
                    None,
                );
                audit.acting_principal = "system".into();
                audit.args_redaction_summary =
                    Some(serde_json::json!({"actor":"system", "grantees":added}).to_string());
                append_audit_on_conn(conn, &audit, None, None, None, None)?;
            }
            Ok(added)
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
        self.inner
            .with_read(|conn| search_default(grantee, id).has_history(conn))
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
                self.retire_module_grant(conn, OWNER, &grant_id)?;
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
