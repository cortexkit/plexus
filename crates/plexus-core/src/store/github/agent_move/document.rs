//! The versioned projection names every column explicitly. In particular it
//! never selects a connection's generic credential binding or transport config.

use super::super::PlexusStore;
use crate::storage::restrictions::{is_import_default, policy_entry, record};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) const MAGIC: &[u8] = b"ck-plexus-agent/1\n";
pub const FORMAT: &str = "plexus-agent/1";
/// Who revokes a bot's grants when its Fonso moves.
pub(in crate::storage) const MOVE_ACTOR: &str = "reserved:entorhinal";

macro_rules! move_row {
    ($name:ident, $table:literal, { $($column:ident: $ty:ty),+ $(,)? }) => {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name { $($column: $ty),+ }

        impl $name {
            fn select(conn: &Connection, suffix: &str, values: impl rusqlite::Params)
                -> rusqlite::Result<Vec<Self>> {
                let columns = [$(stringify!($column)),+].join(",");
                let mut query = conn.prepare(&format!("SELECT {columns} FROM {} {suffix}", $table))?;
                let rows = query.query_map(values, |row| Ok(Self {
                    $($column: row.get(stringify!($column))?),+
                }))?;
                rows.collect()
            }

            fn insert(&self, conn: &Connection) -> rusqlite::Result<()> {
                self.write(conn, &[])
            }

            fn write(&self, conn: &Connection, keys: &[&str]) -> rusqlite::Result<()> {
                let names = [$(stringify!($column)),+];
                let columns = names.join(",");
                let placeholders = vec!["?"; names.len()].join(",");
                let update = if keys.is_empty() {
                    String::new()
                } else {
                    let changes = names.into_iter().filter(|name| !keys.contains(name))
                        .map(|column| format!("{column}=excluded.{column}"))
                        .collect::<Vec<_>>().join(",");
                    format!(" ON CONFLICT ({}) DO UPDATE SET {changes}", keys.join(","))
                };
                conn.execute(&format!("INSERT INTO {} ({columns}) VALUES ({placeholders}){update}", $table),
                    params![$(&self.$column),+])?;
                Ok(())
            }
        }
    };
}

move_row!(Handle, "github_app_handle", {
    app_handle_id: String,
    agent_id: String,
    app_id: i64,
    installation_id: Option<i64>,
    credential_reference: String,
    credential_generation: i64,
    status: String,
    proven_at: Option<i64>,
    app_handle_generation: i64,
    connection_principal: String,
    connection_id: String,
});

move_row!(BotConnection, "connections", {
    principal: String, connection_id: String, app_key: String, status: String,
    generation: i64, created_at_ms: i64, updated_at_ms: i64,
    ceiling_risk: Option<String>, ceiling_selectors: Option<String>, tool_listing: String, resource_filters: String,
});

move_row!(CatalogAction, "catalog_actions", {
    connection_id: String, principal: String, name: String, title: Option<String>,
    schema_json: String, schema_hash: String, risk: String, severity: String, status: String,
    quarantine_reason: Option<String>, reconciliation_json: Option<String>,
    first_seen_at_ms: i64, last_seen_at_ms: i64, generation: i64, ask_first: i64,
    reviewed_schema_json: Option<String>, tool_label: Option<String>, tool_tags_json: Option<String>,
    tool_annotations_json: Option<String>, tool_label_source: Option<String>,
    tool_description: Option<String>, tool_annotations_hash: Option<String>,
    tool_pinned_schema_hash: Option<String>, tool_pinned_annotations_hash: Option<String>,
    tool_read_ask_first: Option<i64>, tool_output_schema_json: Option<String>,
    tool_answer_shape_json: Option<String>, tool_answer_shape_pins: Option<String>,
});

move_row!(Grant, "grants", {
    grant_id: String, principal: String, connection_id: String, grantee_principal: String,
    risk_ceiling: String, action_selectors: String, authority_kind: String, expires_at: Option<i64>,
    generation: i64, created_at_ms: i64, agent_id: Option<String>,
});

move_row!(Policy, "policies", {
    policy_id: String, principal: String, connection_id: String, action_selector: String,
    effect: String, expires_at: Option<i64>, generation: i64, updated_at_ms: i64,
});

/// The signed policy that an older version had applied to a bot.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyApplied {
    service: String,
    agent: String,
    policy_version: i64,
    policy_sha256: String,
    manifest_version: i64,
    grant_ids: String,
    applied_at_ms: i64,
}

move_row!(PackageDecision, "github_bot_package_decision", {
    agent_id: String, decision: String, version: i64, generation: i64, acked: i64,
    last_code: Option<String>, updated_at_ms: i64,
});

move_row!(Receipt, "github_bot_receipt", {
    agent_id: String, request_nonce: String, request_fingerprint: String, state: String,
    authority_baseline: Option<String>, effects: String, outcome: Option<String>,
    refusal_code: Option<String>, created_at: i64, updated_at: i64,
});

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDecision {
    nonce: String,
    request_id: String,
    expires_at: i64,
}

impl Receipt {
    fn project_approval(
        &mut self,
        conn: &Connection,
        owner: &str,
        connection: &str,
        now: i64,
    ) -> rusqlite::Result<Option<ApprovalDecision>> {
        let terminal: Option<(String, String, i64)> = conn.query_row(
            "SELECT a.request_id,a.status,a.expires_at FROM action_requests a JOIN github_bot_receipt r
             ON r.agent_id=a.agent_id AND r.action_request_id=a.request_id
             WHERE a.principal=?1 AND a.connection_id=?2 AND r.agent_id=?3 AND r.request_nonce=?4
               AND (a.status IN ('denied','expired') OR a.expires_at<=?5)",
            params![owner, connection, self.agent_id, self.request_nonce, now],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        Ok(terminal.map(|(request_id, status, expires_at)| {
            // A recorded denial does not change just because its deadline
            // passed while the receipt was on another computer.
            let code = if status == "denied" { "approval_denied" } else { "approval_expired" };
            self.state = "refused".into();
            // Terminal replay needs neither authority nor planned effects.
            self.authority_baseline = None;
            self.effects = "[]".into();
            self.refusal_code = Some(code.into());
            self.outcome = Some(serde_json::json!({"status":"refused","refusal_code":code,"retry_same_nonce":false}).to_string());
            ApprovalDecision { nonce: self.request_nonce.clone(), request_id, expires_at }
        }))
    }
}

fn same_json(a: Option<&str>, b: Option<&str>) -> bool {
    a == b
        || a.zip(b).is_some_and(|(a, b)| {
            serde_json::from_str::<Value>(a)
                .ok()
                .zip(serde_json::from_str::<Value>(b).ok())
                .is_some_and(|(a, b)| a == b)
        })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub key_live: bool,
    handle: Handle,
    connection: BotConnection,
    catalog: Vec<CatalogAction>,
    pub repositories: Vec<String>,
    grants: Vec<Grant>,
    default_grant_revoked_at_ms: Option<i64>,
    policies: Vec<Policy>,
    /// Read and checked, but never used, and always written as `null`. Packages
    /// of archived Fonsos have it, and are kept for a long time. A package
    /// counts only if writing it again gives the same bytes, here and in an
    /// older version, so the member can't be left out either.
    policy_applied: Option<PolicyApplied>,
    package_decision: Option<PackageDecision>,
    receipts: Vec<Receipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    approval_decisions: Vec<ApprovalDecision>,
}

#[derive(Debug)]
pub enum DocumentError {
    Version(String),
    Invalid,
}

impl Document {
    pub fn app_id(&self) -> i64 {
        self.handle.app_id
    }
    pub fn handle_id(&self) -> &str {
        &self.handle.app_handle_id
    }
    pub fn agent_id(&self) -> &str {
        &self.handle.agent_id
    }
    pub(in crate::storage) fn credential_reference(&self) -> &str {
        &self.handle.credential_reference
    }

    pub(super) fn connection_key(&self) -> (&str, &str) {
        (
            &self.handle.connection_principal,
            &self.handle.connection_id,
        )
    }

    pub(super) fn receipt_conflict(&self, conn: &Connection) -> rusqlite::Result<Option<String>> {
        if self.receipts.is_empty() || super::restored::unused(conn, self.agent_id())? {
            return Ok(None);
        }
        let (owner, connection) = self.connection_key();
        let now = crate::storage::now_ms();
        for mut local in Receipt::select(
            conn,
            "WHERE agent_id=?1 ORDER BY request_nonce",
            [self.agent_id()],
        )? {
            let Ok(i) = self
                .receipts
                .binary_search_by(|row| row.request_nonce.cmp(&local.request_nonce))
            else {
                continue;
            };
            let incoming = &self.receipts[i];
            if local.state == "pending_approval" {
                local.project_approval(conn, owner, connection, now)?;
            }
            if local.request_fingerprint != incoming.request_fingerprint
                || local.state != incoming.state
                || !same_json(local.outcome.as_deref(), incoming.outcome.as_deref())
                || local.refusal_code != incoming.refusal_code
                || !same_json(Some(&local.effects), Some(&incoming.effects))
            {
                return Ok(Some(
                    "The destination has a different record of something that this GitHub bot wrote.".into(),
                ));
            }
        }
        Ok(None)
    }

    pub fn encode(&self) -> Result<Vec<u8>, DocumentError> {
        let value = serde_json::to_value(self).map_err(|_| DocumentError::Invalid)?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend(crate::jcs::canonicalize(&value).map_err(|_| DocumentError::Invalid)?);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], agent: &str) -> Result<Self, DocumentError> {
        let body = bytes.strip_prefix(MAGIC).ok_or_else(|| {
            if let Some(version) = bytes
                .get(..bytes.len().min(128))
                .and_then(|prefix| prefix.split(|b| *b == b'\n').next())
                .and_then(|line| std::str::from_utf8(line).ok())
                .and_then(|line| line.strip_prefix("ck-plexus-agent/"))
                .filter(|version| {
                    !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
                })
            {
                DocumentError::Version(format!("plexus-agent/{version}"))
            } else {
                DocumentError::Invalid
            }
        })?;
        let document: Self = serde_json::from_slice(body).map_err(|_| DocumentError::Invalid)?;
        if !document.valid_for(agent) || document.encode()?.as_slice() != bytes {
            return Err(DocumentError::Invalid);
        }
        Ok(document)
    }

    fn valid_for(&self, agent: &str) -> bool {
        let handle = &self.handle;
        let (owner, connection) = (&handle.connection_principal, &handle.connection_id);
        let scoped = |principal: &str, id: &str| principal == owner && id == connection;
        let mut repository_owner = None;
        let valid_repositories = self.repositories.iter().all(|repository| {
            let Some((owner, name)) = repository.split_once('/') else {
                return false;
            };
            let valid_part = |part: &str| {
                !part.is_empty()
                    && part.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'-' | b'_' | b'.')
                    })
            };
            valid_part(owner) && valid_part(name) && *repository_owner.get_or_insert(owner) == owner
        });
        !agent.is_empty()
            && agent == handle.agent_id
            && !handle.app_handle_id.is_empty()
            && handle.app_id > 0
            && handle.app_handle_generation > 0
            && handle.credential_generation >= 0
            && handle.credential_reference
                == crate::github::credential::app_reference(&handle.app_handle_id)
            && matches!(handle.status.as_str(), "enabled" | "disabled")
            && !owner.is_empty()
            && connection == &format!("github-handle-{}", handle.app_handle_id)
            && scoped(&self.connection.principal, &self.connection.connection_id)
            && self.connection.app_key == "github_rest"
            && matches!(
                self.connection.status.as_str(),
                "pending" | "active" | "degraded" | "auth_required" | "disabled" | "revoked"
            )
            && matches!(
                self.connection.tool_listing.as_str(),
                "pending" | "listed" | "failed"
            )
            && self
                .connection
                .ceiling_selectors
                .as_deref()
                .is_none_or(is_selector_list)
            && serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
                &self.connection.resource_filters,
            )
            .is_ok()
            && valid_repositories
            && ascending(self.repositories.iter().map(String::as_str))
            && ascending(self.catalog.iter().map(|row| row.name.as_str()))
            && self.catalog.iter().all(|row| {
                scoped(&row.principal, &row.connection_id)
                    && matches!(row.risk.as_str(), "read" | "write" | "destructive")
                    && matches!(row.status.as_str(), "active" | "quarantined" | "disabled")
                    && serde_json::from_str::<serde_json::Value>(&row.schema_json).is_ok()
            })
            && ascending(self.grants.iter().map(|row| row.grant_id.as_str()))
            && ascending(
                self.approval_decisions
                    .iter()
                    .map(|decision| decision.nonce.as_str()),
            )
            && self.approval_decisions.iter().all(|decision| {
                !decision.request_id.is_empty()
                    && decision.expires_at > 0
                    && self
                        .receipts
                        .binary_search_by(|row| row.request_nonce.cmp(&decision.nonce))
                        .is_ok_and(|i| {
                            self.receipts[i].state == "refused"
                                && matches!(
                                    self.receipts[i].refusal_code.as_deref(),
                                    Some("approval_denied" | "approval_expired")
                                )
                        })
            })
            && self.default_grant_revoked_at_ms.is_none_or(|revoked| {
                revoked > 0 && owner == "direct" && stable_default_id(connection).is_some()
            })
            && self.grants.iter().all(|row| {
                scoped(&row.principal, &row.connection_id)
                    && row.agent_id.as_deref().is_none_or(|id| id == agent)
                    && !row.grantee_principal.is_empty()
                    && matches!(row.risk_ceiling.as_str(), "read" | "write" | "destructive")
                    && matches!(
                        row.authority_kind.as_str(),
                        "invoke" | "connection_admin" | "poll" | "events_consume"
                    )
                    && is_selector_list(&row.action_selectors)
            })
            && self.policies.windows(2).all(|rows| {
                (&rows[0].principal, &rows[0].policy_id) < (&rows[1].principal, &rows[1].policy_id)
            })
            && self.policies.iter().all(|row| {
                row.connection_id == *connection
                    && (row.principal == *owner || row.principal == agent)
                    && matches!(row.effect.as_str(), "allow" | "ask_first" | "block")
            })
            && self.policy_applied.as_ref().is_none_or(|row| {
                row.agent == agent
                    && row.service == "github"
                    && row.policy_version > 0
                    && row.manifest_version > 0
                    && is_selector_list(&row.grant_ids)
            })
            && self.package_decision.as_ref().is_none_or(|row| {
                row.agent_id == agent
                    && matches!(row.decision.as_str(), "ensure" | "remove")
                    && row.version > 0
                    && row.generation > 0
                    && matches!(row.acked, 0 | 1)
            })
            && ascending(self.receipts.iter().map(|row| row.request_nonce.as_str()))
            && self.receipts.iter().all(|row| {
                row.agent_id == agent
                    && matches!(
                        row.state.as_str(),
                        "completed" | "refused" | "outcome_unknown"
                    )
                    && serde_json::from_str::<Vec<crate::github::receipt::Effect>>(&row.effects)
                        .is_ok()
                    && (row.state != "refused" || valid_refusal(row))
            })
    }

    pub(super) fn snapshot(conn: &Connection, agent: &str) -> rusqlite::Result<Option<Self>> {
        let Some(handle) = Handle::select(
            conn,
            "WHERE agent_id=?1 AND NOT EXISTS (SELECT 1 FROM agent_moves m
             WHERE m.step='released' AND m.app_handle_id=github_app_handle.app_handle_id)",
            [agent],
        )?
        .pop() else {
            return Ok(None);
        };
        let (principal, id) = (&handle.connection_principal, &handle.connection_id);
        let connection = BotConnection::select(
            conn,
            "WHERE principal=?1 AND connection_id=?2 AND credential_binding IS NULL
             AND transport_config='{}' AND instance_url IS NULL",
            params![principal, id],
        )?
        .pop()
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        let catalog = CatalogAction::select(
            conn,
            "WHERE principal=?1 AND connection_id=?2 ORDER BY name",
            params![principal, id],
        )?;
        let grants = Grant::select(
            conn,
            "WHERE principal=?1 AND connection_id=?2 ORDER BY grant_id",
            params![principal, id],
        )?;
        let default_grant_revoked_at_ms = if principal == "direct" {
            stable_default_id(id)
                .map(|id| default_revoked_at(conn, principal, &id))
                .transpose()?
                .flatten()
        } else {
            None
        };
        let policies = Policy::select(
            conn,
            "WHERE connection_id=?1 AND principal IN (?2,?3) ORDER BY principal,policy_id",
            params![id, principal, agent],
        )?;
        let package_decision = PackageDecision::select(conn, "WHERE agent_id=?1", [agent])?.pop();
        let now = crate::storage::now_ms();
        let mut receipts = Receipt::select(conn,
            "WHERE agent_id=?1 AND (state IN ('completed','refused','outcome_unknown') OR
              (state='pending_approval' AND EXISTS (SELECT 1 FROM action_requests a WHERE a.principal=?2 AND a.connection_id=?3
               AND a.agent_id=?1 AND a.request_id=github_bot_receipt.action_request_id
               AND (a.status IN ('denied','expired') OR a.expires_at<=?4)))) ORDER BY request_nonce",
            params![agent, principal, id, now])?;
        let mut approval_decisions = Vec::new();
        for receipt in receipts
            .iter_mut()
            .filter(|row| row.state == "pending_approval")
        {
            approval_decisions.push(
                receipt
                    .project_approval(conn, principal, id, now)?
                    .ok_or(rusqlite::Error::QueryReturnedNoRows)?,
            );
        }
        let mut query = conn.prepare(
            "SELECT repository FROM github_repo_binding WHERE app_handle_id=?1 ORDER BY repository",
        )?;
        let repositories = query
            .query_map([&handle.app_handle_id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        let snapshot = Self {
            key_live: false,
            handle,
            connection,
            catalog,
            repositories,
            grants,
            default_grant_revoked_at_ms,
            policies,
            policy_applied: None,
            package_decision,
            receipts,
            approval_decisions,
        };
        if !snapshot.valid_for(agent) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Some(snapshot))
    }

    pub(super) fn install(
        mut self,
        store: &PlexusStore,
        conn: &Connection,
        cut: &str,
        without_key: bool,
    ) -> rusqlite::Result<()> {
        let agent = self.handle.agent_id.as_str();
        let owner = self.handle.connection_principal.as_str();
        let connection = self.handle.connection_id.as_str();
        let handle_id = self.handle.app_handle_id.as_str();
        // What a restored bot had written by the time of the backup arrives with
        // its outcome from the computer where the Fonso has lived since.
        if super::restored::unused(conn, agent)? {
            for receipt in &self.receipts {
                conn.execute(
                    "DELETE FROM github_bot_receipt WHERE agent_id=?1 AND request_nonce=?2",
                    params![agent, receipt.request_nonce],
                )?;
            }
            conn.execute("DELETE FROM restored_bots WHERE agent_id=?1", [agent])?;
        }
        // The restrictions that arrive with the bot replace the ones it had
        // here. Without these entries, the next start would put back what the
        // person lifted on the other computer.
        let mut restrictions = Vec::new();
        if let Some(old) = Handle::select(conn, "WHERE agent_id=?1", [agent])?.pop() {
            for policy in Policy::select(
                conn,
                "WHERE connection_id=?1 AND principal IN (?2,?3) AND effect<>'allow'
                 ORDER BY principal,policy_id",
                params![old.connection_id, old.connection_principal, agent],
            )? {
                restrictions.push(policy_entry(
                    conn,
                    &policy.principal,
                    &policy.connection_id,
                    &policy.action_selector,
                    None,
                )?);
            }
            // The handle identity and generation come from the cut. Inserting
            // rather than updating avoids the local generation update trigger.
            remove_bot(
                store,
                conn,
                &BotKey {
                    handle: &old.app_handle_id,
                    agent,
                    owner: &old.connection_principal,
                    connection: &old.connection_id,
                },
                MOVE_ACTOR,
            )?;
            if old.connection_id != connection || old.connection_principal != owner {
                conn.execute("UPDATE connections SET status='disabled',generation=generation+1 WHERE principal=?1 AND connection_id=?2",
                    params![old.connection_principal, old.connection_id])?;
            }
        }
        if without_key {
            self.handle.status = "disabled".into();
            self.connection.status = "disabled".into();
        }
        let connection_exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM connections WHERE principal=?1 AND connection_id=?2)",
            params![owner, connection],
            |row| row.get(0),
        )?;
        if connection_exists {
            self.connection
                .write(conn, &["principal", "connection_id"])?;
        } else {
            self.connection.insert(conn)?;
        }
        self.handle.insert(conn)?;
        if let (Some(revoked_at_ms), Some(grant_id)) = (
            self.default_grant_revoked_at_ms,
            stable_default_id(connection),
        ) {
            if default_revoked_at(conn, owner, &grant_id)?.is_none() {
                let entry = crate::grant_journal::Revocation {
                    principal: owner.into(),
                    grant_id,
                    revoked_at_ms,
                };
                if let Some(path) = &store.grant_journal {
                    crate::grant_journal::append(path, &entry)?;
                }
                super::super::super::default_github::remember_handle_revocation(conn, &entry)?;
            }
        }
        conn.execute(
            "DELETE FROM catalog_actions WHERE principal=?1 AND connection_id=?2",
            params![owner, connection],
        )?;
        for action in &self.catalog {
            action.insert(conn)?;
        }
        // The receiver's review governs the installed actions. Refresh only
        // those rows, leaving their schema pins and operator status intact.
        let installed: Vec<_> = self
            .catalog
            .iter()
            .map(|action| action.name.clone())
            .collect();
        crate::storage::seed_catalog_actions_from_manifest_on_conn(
            conn,
            owner,
            connection,
            &self.connection.app_key,
            crate::storage::SeedMode::AddMissing,
            Some(&installed),
        )?;
        if !without_key {
            for repo in &self.repositories {
                // Since the backup the repository can have changed from another
                // Fonso's bot to this one.
                conn.execute(
                    "DELETE FROM github_repo_binding WHERE repository=?1 AND app_handle_id IN (
                         SELECT h.app_handle_id FROM github_app_handle h
                         JOIN restored_bots r USING(agent_id))",
                    [repo],
                )?;
                conn.execute(
                    "INSERT INTO github_repo_binding(repository,app_handle_id) VALUES (?1,?2)",
                    params![repo, handle_id],
                )?;
            }
        }
        if without_key || self.repositories.is_empty() {
            bump_binding_generation(conn)?;
        }

        if !without_key {
            for (index, grant) in self.grants.iter_mut().enumerate() {
                grant.grant_id = format!("agent-move:{cut}:grant:{index}");
                grant.insert(conn)?;
            }
        }
        for (index, policy) in self.policies.iter_mut().enumerate() {
            // Keep the sign of an import default in the new id. The next
            // computer the bot moves to must not take it for the person's.
            let origin = if is_import_default(&policy.policy_id, policy.generation) {
                "import-policy"
            } else {
                "policy"
            };
            policy.policy_id = format!("agent-move:{cut}:{origin}:{index}");
            policy.insert(conn)?;
            if policy.effect != "allow" && origin == "policy" {
                restrictions.push(policy_entry(
                    conn,
                    &policy.principal,
                    &policy.connection_id,
                    &policy.action_selector,
                    Some((&policy.effect, policy.expires_at)),
                )?);
            }
        }
        conn.execute(
            "DELETE FROM github_bot_package_decision WHERE agent_id=?1",
            [agent],
        )?;
        if let Some(decision) = self.package_decision {
            decision.insert(conn)?;
        }
        for receipt in &self.receipts {
            // Import checked equality against the local effective decision.
            // Materialize it now so a later deadline cannot change the replay.
            conn.execute("DELETE FROM github_bot_receipt WHERE agent_id=?1 AND request_nonce=?2 AND state='pending_approval'",
                params![agent, receipt.request_nonce])?;
            let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM github_bot_receipt WHERE agent_id=?1 AND request_nonce=?2)", params![agent, receipt.request_nonce], |row| row.get(0))?;
            if !exists {
                receipt.insert(conn)?;
            }
        }
        conn.execute("INSERT INTO audit_journal
            (ts,principal,actor,acting_principal,connection_id,app_key,app_handle_id,agent_id,action,decision,reason_code,gate,request_id)
            VALUES (?1,?2,'reserved:entorhinal','reserved:entorhinal',?3,'github_rest',?4,?5,'agent_move_in','allow','allowed','ceremony',?6)",
            params![crate::storage::now_ms(), owner, connection, handle_id, agent, cut])?;
        record(store.restriction_journal().as_deref(), &restrictions)?;
        Ok(())
    }

    pub(super) fn release(&self, store: &PlexusStore, conn: &Connection) -> rusqlite::Result<()> {
        let handle = self.handle_id();
        let owner = &self.handle.connection_principal;
        let connection = &self.handle.connection_id;
        remove_bindings(conn, handle)?;
        super::super::rewrite_filters(conn, handle)?;
        revoke_connection_grants(store, conn, owner, connection, MOVE_ACTOR)?;
        conn.execute(
            "UPDATE github_app_handle SET status='disabled' WHERE app_handle_id=?1",
            [handle],
        )?;
        conn.execute(
            "UPDATE connections SET status='disabled' WHERE principal=?1 AND connection_id=?2",
            params![owner, connection],
        )?;
        Ok(())
    }
}

fn valid_refusal(receipt: &Receipt) -> bool {
    let has_code = receipt
        .refusal_code
        .as_deref()
        .is_some_and(|code| !code.is_empty());
    receipt.outcome.as_deref().map_or(has_code, |outcome| {
        serde_json::from_str::<Value>(outcome).is_ok_and(|value| has_code || !value.is_null())
    })
}

fn stable_default_id(connection: &str) -> Option<String> {
    super::super::super::default_github::handle_grant_id(connection)
}

fn default_revoked_at(
    conn: &Connection,
    principal: &str,
    id: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row("SELECT MAX(revoked_at_ms) FROM (
        SELECT revoked_at_ms FROM grant_revocations WHERE principal=?1 AND grant_id=?2
        UNION ALL SELECT revoked_at_ms FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)", params![principal, id], |row| row.get(0))
}

fn bump_binding_generation(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE github_repo_binding_generation SET generation=generation+1 WHERE singleton=1",
        [],
    )?;
    Ok(())
}

fn remove_bindings(conn: &Connection, handle: &str) -> rusqlite::Result<()> {
    if conn.execute(
        "DELETE FROM github_repo_binding WHERE app_handle_id=?1",
        [handle],
    )? == 0
    {
        bump_binding_generation(conn)?;
    }
    Ok(())
}

/// The names under which one bot's rows are stored.
pub(in crate::storage) struct BotKey<'a> {
    pub handle: &'a str,
    pub agent: &'a str,
    pub owner: &'a str,
    pub connection: &'a str,
}

/// Take a bot off this computer: its repositories, its grants, its rules and
/// its handle row. The revocations are journaled before the grants go, so an
/// older database can't bring them back. The connection row stays, because the
/// audit trail, the requests and the receipts name it; the caller decides its
/// status.
pub(in crate::storage) fn remove_bot(
    store: &PlexusStore,
    conn: &Connection,
    bot: &BotKey<'_>,
    actor: &str,
) -> rusqlite::Result<()> {
    remove_bindings(conn, bot.handle)?;
    revoke_connection_grants(store, conn, bot.owner, bot.connection, actor)?;
    conn.execute(
        "DELETE FROM policies WHERE connection_id=?1 AND principal IN (?2,?3)",
        params![bot.connection, bot.owner, bot.agent],
    )?;
    conn.execute(
        "UPDATE agent_moves SET app_handle_id=NULL,app_id=NULL,holder=NULL,holder_box=NULL,
        archive_id=NULL,released_at_ms=NULL WHERE step='released' AND app_handle_id=?1",
        [bot.handle],
    )?;
    conn.execute(
        "DELETE FROM github_app_handle WHERE app_handle_id=?1",
        [bot.handle],
    )?;
    Ok(())
}

/// Revoke every grant on a connection. All of them carry the same time. A start
/// with an older database applies the journal, which doesn't know who revoked,
/// and the common time still tells that no person took back a single one.
fn revoke_connection_grants(
    store: &PlexusStore,
    conn: &Connection,
    owner: &str,
    connection: &str,
    actor: &str,
) -> rusqlite::Result<()> {
    let revoked_at_ms = crate::storage::now_ms();
    let entries: Vec<_> = Grant::select(
        conn,
        "WHERE principal=?1 AND connection_id=?2 ORDER BY grant_id",
        params![owner, connection],
    )?
    .into_iter()
    .map(|grant| crate::grant_journal::Revocation {
        principal: owner.into(),
        grant_id: grant.grant_id,
        revoked_at_ms,
    })
    .collect();
    if let Some(path) = &store.grant_journal {
        crate::grant_journal::append_all(path, &entries)?;
    }
    for entry in &entries {
        crate::grant_journal::apply_as(conn, entry, actor)?;
    }
    if !entries.is_empty() {
        crate::storage::access_requests::follow_grants_on_conn(conn)?;
    }
    Ok(())
}

fn is_selector_list(text: &str) -> bool {
    serde_json::from_str::<Vec<String>>(text).is_ok()
}

fn ascending<'a>(mut values: impl Iterator<Item = &'a str>) -> bool {
    let mut previous = values.next();
    values.all(|value| {
        let ordered = previous.is_none_or(|prior| prior < value);
        previous = Some(value);
        ordered
    })
}
