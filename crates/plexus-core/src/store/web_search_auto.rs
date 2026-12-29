//! Durable vault-key consent and the connection made for each key.

use super::{
    append_audit_on_conn, now_ms, revoke_connection_on_conn, AuditRecord, PlexusStore, SqliteStore,
};
use crate::label_journal::Narrowing;
use cortexkit_store::StoreError;
use rusqlite::{params, Connection, OptionalExtension};

const KEY_REJECTED_HEALTH: &str = r#"{"reason":"search_key_rejected"}"#;

pub(crate) fn search_key_refused(connection: &super::ConnectionRecord) -> bool {
    connection.status == "auth_required"
        && connection.health_state["reason"] == "search_key_rejected"
}

// A removed key is written down as the revocation of a grant that never existed, as
// `github_key_auto.rs` does for the GitHub key.
const REMOVED_SEARCH_KEY: &str = "lg_search-key:";

fn removal_id(provider: &str, incarnation: &str) -> String {
    format!("{REMOVED_SEARCH_KEY}{provider}:{incarnation}")
}

pub(super) fn restore_removed_search_keys(store: &SqliteStore) -> Result<(), StoreError> {
    let restored = store.with_read(|conn| {
        conn.prepare(&format!(
            "SELECT DISTINCT a.principal,a.connection_id FROM web_search_auto_connections a
             JOIN label_grant_revocations r ON r.principal=a.principal
                AND r.grant_id='{REMOVED_SEARCH_KEY}' || a.provider || ':' || a.incarnation
             WHERE a.ended_reason IS NOT 'person_removed'"
        ))?
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    if restored.is_empty() {
        return Ok(());
    }
    let now = now_ms();
    store.with_conn_fenced(|conn| {
        for (principal, id) in restored {
            revoke_connection_on_conn(conn, &principal, &id, now)?;
            conn.execute(
                "UPDATE web_search_auto_connections SET ended_reason='person_removed',
                 revoked_at_ms=COALESCE(revoked_at_ms,?3) WHERE principal=?1 AND connection_id=?2",
                (&principal, &id, now),
            )?;
        }
        Ok(())
    })
}

impl PlexusStore {
    pub(super) fn note_search_key_removal(
        &self,
        conn: &Connection,
        principal: &str,
        id: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        let keys = conn
            .prepare(
                "SELECT DISTINCT provider,incarnation FROM web_search_auto_connections
         WHERE principal=?1 AND connection_id=?2 AND ended_reason IS NOT 'person_removed'",
            )?
            .query_map((principal, id), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let changed = conn.execute(
            "UPDATE web_search_auto_connections SET ended_reason='person_removed',
        revoked_at_ms=COALESCE(revoked_at_ms,?3) WHERE principal=?1 AND connection_id=?2
        AND ended_reason IS NOT 'person_removed'",
            (principal, id, now),
        )?;
        if changed != 0 {
            let mut audit = AuditRecord::ceremony(
                principal,
                None,
                Some(id),
                "auto_person_revoked",
                "read",
                None,
            );
            audit.actor = "plexus".into();
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
        }
        for (provider, incarnation) in keys {
            self.journal_label_narrowing(
                conn,
                &Narrowing::RevokeGrant {
                    principal: principal.into(),
                    grant_id: removal_id(&provider, &incarnation),
                    at_ms: now,
                },
            )?;
        }
        Ok(())
    }

    pub fn auto_search_key_removed(
        &self,
        principal: &str,
        key: &SearchKey,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
            (principal, removal_id(&key.provider, &key.incarnation)), |row| row.get(0),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SearchKey {
    pub provider: String,
    pub credential_id: String,
    pub incarnation: String,
    pub record_version: u64,
}

#[derive(Debug, Clone)]
pub struct AutoSearchConnection {
    pub key: SearchKey,
    pub connection_id: String,
    pub appended_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
    pub ended_reason: Option<String>,
}

impl PlexusStore {
    /// Resolve a restore mark only when the vault actually lists the credential.
    /// This changes the snapshot of an existing association without enrolling it
    /// again or issuing any grant for the credential now in the vault.
    pub fn reconcile_restored_search_key(
        &self,
        principal: &str,
        key: &SearchKey,
    ) -> Result<(), StoreError> {
        if !self.restored_key_pending(&key.credential_id)? {
            return Ok(());
        }
        let version = i64::try_from(key.record_version)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        self.inner.with_conn_fenced(|conn| {
            if !super::restored_key_on_conn(conn, &key.credential_id)? { return Ok(()); }
            let latest: Option<(i64, String, String, bool)> = conn.query_row(
                "SELECT a.rowid, a.incarnation, a.connection_id,
                     a.ended_reason IS 'person_removed' OR c.status IS 'revoked' AND a.revoked_at_ms IS NULL
                 FROM web_search_auto_connections a LEFT JOIN connections c
                   ON c.principal=a.principal AND c.connection_id=a.connection_id
                 WHERE a.principal=?1 AND a.provider=?2 AND a.credential_id=?3
                 ORDER BY a.rowid DESC LIMIT 1",
                (principal, &key.provider, &key.credential_id),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).optional()?;
            let Some((id, old, connection, removed)) = latest else { return Ok(()); };
            if old == key.incarnation {
                conn.execute("DELETE FROM restored_keys WHERE credential_id=?1", [&key.credential_id])?;
                return Ok(());
            }
            let now = now_ms();
            let journaled: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id IN (?2,?3))",
                (principal, removal_id(&key.provider, &old), removal_id(&key.provider, &key.incarnation)), |row| row.get(0),
            )?;
            if removed || journaled {
                self.journal_label_narrowing(conn, &Narrowing::RevokeGrant {
                    principal: principal.into(), grant_id: removal_id(&key.provider, &key.incarnation), at_ms: now,
                })?;
                revoke_connection_on_conn(conn, principal, &connection, now)?;
                conn.execute(
                    "UPDATE web_search_auto_connections SET revoked_at_ms=COALESCE(revoked_at_ms,?2),
                       ended_reason='person_removed' WHERE rowid=?1", (id, now),
                )?;
            }
            conn.execute(
                "UPDATE OR REPLACE web_search_auto_connections SET incarnation=?2, record_version=?3,
                   appended_at_ms=COALESCE(appended_at_ms,?4) WHERE rowid=?1",
                (id, &key.incarnation, version, now),
            )?;
            conn.execute("DELETE FROM restored_keys WHERE credential_id=?1", [&key.credential_id])?;
            Ok(())
        })
    }

    pub fn auto_search_connections(
        &self,
        principal: &str,
    ) -> Result<Vec<AutoSearchConnection>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT provider, credential_id, incarnation, record_version, connection_id,
                        appended_at_ms, revoked_at_ms, ended_reason
                 FROM web_search_auto_connections WHERE principal = ?1 ORDER BY provider, credential_id, incarnation, record_version",
            )?;
            let rows = statement.query_map([principal], |row| {
                let version: i64 = row.get(3)?;
                Ok(AutoSearchConnection {
                    key: SearchKey {
                        provider: row.get(0)?, credential_id: row.get(1)?,
                        incarnation: row.get(2)?, record_version: u64::try_from(version)
                            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, version))?,
                    },
                    connection_id: row.get(4)?, appended_at_ms: row.get(5)?, revoked_at_ms: row.get(6)?,
                    ended_reason: row.get(7)?,
                })
            })?.collect();
            rows
        })
    }

    /// Keep the connection of a key that the person replaced in place: the vault
    /// gives it a higher version and leaves its incarnation. So everything the
    /// person set on the connection stays, such as a block or a permission they
    /// took away. What the old key had been refused for no longer counts.
    pub fn auto_search_key_replaced(
        &self,
        principal: &str,
        key: &SearchKey,
    ) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            let version = i64::try_from(key.record_version)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            let id: Option<String> = conn
                .query_row(
                    "UPDATE OR REPLACE web_search_auto_connections SET record_version=?5
                     WHERE principal=?1 AND provider=?2 AND credential_id=?3 AND incarnation=?4
                       AND record_version<>?5 AND revoked_at_ms IS NULL
                     RETURNING connection_id",
                    params![
                        principal,
                        key.provider,
                        key.credential_id,
                        key.incarnation,
                        version
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(id) = id else { return Ok(()) };
            conn.execute(
                "UPDATE connections SET status='active', health_state='{}',
                    generation=generation+1, updated_at_ms=?3
                 WHERE principal=?1 AND connection_id=?2 AND status IN ('auth_required','degraded')",
                (principal, &id, now_ms()),
            )?;
            let mut audit = AuditRecord::ceremony(
                principal,
                None,
                Some(&id),
                "auto_key_replaced",
                "read",
                None,
            );
            audit.actor = "plexus".into();
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
            Ok(())
        })
    }

    /// Save the association before issuing the credential-binding ticket so a
    /// restart can resume incomplete discovery or remove the inert connection
    /// if the key vanishes.
    pub fn remember_auto_search_connection(
        &self,
        principal: &str,
        key: &SearchKey,
        connection_id: &str,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let version = i64::try_from(key.record_version)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            conn.execute(
                "INSERT INTO web_search_auto_connections
                    (principal, provider, credential_id, incarnation, record_version, connection_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
                params![
                    principal,
                    key.provider,
                    key.credential_id,
                    key.incarnation,
                    version,
                    connection_id
                ],
            )?;
            Ok(())
        })
    }

    /// Record once per key that its connection is complete, with the audit row
    /// that names the key.
    pub fn complete_auto_search_connection(
        &self,
        principal: &str,
        key: &SearchKey,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let version = i64::try_from(key.record_version)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            let id: Option<String> = conn.query_row(
                "SELECT a.connection_id FROM web_search_auto_connections a
                 JOIN connections c ON c.principal=a.principal AND c.connection_id=a.connection_id
                 WHERE a.principal=?1 AND a.provider=?2 AND a.credential_id=?3
                   AND a.incarnation=?4 AND a.record_version=?5
                   AND a.appended_at_ms IS NULL AND a.revoked_at_ms IS NULL
                   AND c.status NOT IN ('revoked','pending','disabled')",
                params![principal, key.provider, key.credential_id, key.incarnation, version],
                |row| row.get(0),
            ).optional()?;
            let Some(id) = id else { return Ok(false) };
            conn.execute(
                "UPDATE web_search_auto_connections SET appended_at_ms=?6
                 WHERE principal=?1 AND provider=?2 AND credential_id=?3 AND incarnation=?4 AND record_version=?5",
                params![principal, key.provider, key.credential_id, key.incarnation, version, now_ms()],
            )?;
            let mut audit = AuditRecord::ceremony(principal, None, Some(&id), "auto_connected", "read", None);
            audit.actor = "plexus".into();
            audit.gate = Some("stored_search_key_consent".into());
            audit.args_redaction_summary = Some(serde_json::json!({
                "source":"auto_connected", "provider":key.provider, "credential_id":key.credential_id,
                "incarnation":key.incarnation, "record_version":key.record_version,
            }).to_string());
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
            Ok(true)
        })
    }

    /// Use the normal connection-revoke transaction. A person's already
    /// committed revoke is recorded separately from Plexus removing a key.
    pub fn revoke_auto_search_connection(
        &self,
        principal: &str,
        key: &SearchKey,
        key_removed: bool,
    ) -> Result<Option<String>, StoreError> {
        self.inner.with_overview_write(|conn| {
            let version = i64::try_from(key.record_version)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            let id: Option<String> = conn.query_row(
                "SELECT connection_id FROM web_search_auto_connections
                 WHERE principal=?1 AND provider=?2 AND credential_id=?3 AND incarnation=?4
                   AND record_version=?5 AND revoked_at_ms IS NULL",
                params![principal, key.provider, key.credential_id, key.incarnation, version],
                |row| row.get(0),
            ).optional()?;
            let Some(id) = id else { return Ok(None) };
            let now = now_ms();
            let already_revoked = conn.query_row(
                "SELECT status='revoked' FROM connections WHERE principal=?1 AND connection_id=?2",
                params![principal, id], |row| row.get::<_, bool>(0),
            ).optional()?.unwrap_or(false);
            if key_removed { revoke_connection_on_conn(conn, principal, &id, now)?; }
            let (operation, reason) = if key_removed && !already_revoked {
                ("auto_key_removed", "key_removed")
            } else {
                ("auto_person_revoked", "person_removed")
            };
            conn.execute(
                "UPDATE web_search_auto_connections SET revoked_at_ms=?6, ended_reason=?7
                 WHERE principal=?1 AND provider=?2 AND credential_id=?3 AND incarnation=?4 AND record_version=?5",
                 params![principal, key.provider, key.credential_id, key.incarnation, version, now, reason],
            )?;
            let mut audit = AuditRecord::ceremony(principal, None, Some(&id), operation, "read", None);
            audit.actor = "plexus".into();
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
            Ok(Some(id))
        })
    }

    /// Recover only a surviving connection whose old revocation was known to be
    /// automatic. A new revocation or a person's recorded removal is final.
    pub fn restore_legacy_auto_search_connection(
        &self,
        principal: &str,
        id: &str,
    ) -> Result<bool, StoreError> {
        use super::connections_store::ENDED_CONNECTION;
        self.inner.with_overview_write(|conn| {
            let changed = conn.execute(&format!("UPDATE connections AS c SET status=CASE WHEN EXISTS (
                    SELECT 1 FROM web_search_auto_connections a WHERE a.principal=?1 AND a.connection_id=?2
                    AND ended_reason='legacy_key_removed' AND appended_at_ms IS NOT NULL)
                    THEN 'active' ELSE 'pending' END,
                health_state='{{}}',generation=generation+1,updated_at_ms=?3
                WHERE principal=?1 AND connection_id=?2 AND status='revoked'
                AND EXISTS (SELECT 1 FROM web_search_auto_connections a WHERE a.principal=?1
                    AND a.connection_id=?2 AND ended_reason='legacy_key_removed')
                AND NOT EXISTS (SELECT 1 FROM label_grant_revocations r WHERE r.principal=?1
                    AND r.grant_id={ENDED_CONNECTION})"), (principal,id,now_ms()))?;
            if changed == 0 { return Ok(false); }
            conn.execute("UPDATE web_search_auto_connections SET revoked_at_ms=NULL,ended_reason=NULL
                WHERE principal=?1 AND connection_id=?2 AND ended_reason='legacy_key_removed'", (principal,id))?;
            Ok(true)
        })
    }

    /// Mark a refusal observed in the vault list, without treating it as removal.
    /// An active key clears only the health state this observation set.
    pub fn set_auto_search_key_refused(
        &self,
        principal: &str,
        id: &str,
        refused: bool,
    ) -> Result<(), StoreError> {
        let (status, health, condition) = if refused {
            (
                "auth_required",
                KEY_REJECTED_HEALTH,
                "status IN ('active','degraded')",
            )
        } else {
            ("active", "{}", "status='auth_required' AND health_state=?6")
        };
        self.inner.with_overview_write(|conn| {
            let sql = format!(
                "UPDATE connections SET status=?3, health_state=?4,
                generation=generation+1,updated_at_ms=?5 WHERE principal=?1 AND connection_id=?2
                AND {condition} AND EXISTS (SELECT 1 FROM web_search_auto_connections a
                    WHERE a.principal=?1 AND a.connection_id=?2 AND a.revoked_at_ms IS NULL)"
            );
            if refused {
                conn.execute(&sql, (principal, id, status, health, now_ms()))?;
            } else {
                conn.execute(
                    &sql,
                    (principal, id, status, health, now_ms(), KEY_REJECTED_HEALTH),
                )?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
#[path = "web_search_auto_tests.rs"]
mod tests;
