//! Operator label changes and the snapshots their confirmations authorize.

use super::*;
use crate::label_journal::Narrowing;
use crate::manifest::valid_connection_label;
use rusqlite::params;
use std::collections::BTreeMap;

#[cfg(test)]
#[path = "labels_tests.rs"]
mod tests;

#[derive(Debug)]
pub enum LabelRefusal {
    Invalid(&'static str),
    Ceremony(CeremonyRefusal),
    BotConnection,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelGrant {
    pub grant_id: String,
    pub principal: String,
    pub grantee_principal: String,
    pub label: String,
    pub authority_kind: String,
    pub action_selectors: Vec<String>,
    pub expires_at: Option<i64>,
    pub generation: i64,
    pub created_at_ms: i64,
    pub connection_count: i64,
}

impl LabelGrant {
    pub fn module_id(&self) -> &str {
        self.grantee_principal
            .strip_prefix("reserved:")
            .unwrap_or(&self.grantee_principal)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelGrantSpec {
    pub grantee_principal: String,
    pub authority_kind: String,
    pub actions: Vec<String>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelChange {
    pub label: String,
    pub label_connections: BTreeSet<String>,
    pub widen: BTreeMap<String, Vec<String>>,
    pub grant: Option<LabelGrantSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LabelPlan {
    principal: String,
    change: LabelChange,
    added_labels: Vec<String>,
    ceiling_plans: Vec<Value>,
    existing_grants: Vec<LabelGrant>,
    connection_versions: BTreeMap<String, ConnectionVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ConnectionVersion {
    generation: i64,
    created_at_ms: i64,
}

impl LabelPlan {
    pub fn change(&self) -> &LabelChange {
        &self.change
    }
    pub fn added_labels(&self) -> &[String] {
        &self.added_labels
    }
    pub fn ceiling_plans(&self) -> &[Value] {
        &self.ceiling_plans
    }
    pub fn existing_grants(&self) -> &[LabelGrant] {
        &self.existing_grants
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BindingLabels {
    pub labels: BTreeSet<String>,
    pub grants: Vec<LabelGrant>,
}

/// What ends when a label leaves a connection: the live permissions that modules
/// have there only through the label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelRemoval {
    membership_id: String,
    pub grants: Vec<LabelGrant>,
}

const LABEL_GRANT_SELECT: &str = "SELECT g.grant_id,g.principal,g.grantee_principal,g.label,
    g.authority_kind,g.action_selectors,g.expires_at,g.generation,g.created_at_ms,
    (SELECT count(*) FROM connection_labels l JOIN connections c
       ON c.principal=l.principal AND c.connection_id=l.connection_id
        WHERE l.principal=g.principal AND l.label=g.label AND c.status='active'
        AND (g.is_default_search=0 OR l.default_search_action IS NOT NULL)
       AND c.connection_id NOT GLOB 'github-handle-*'
       AND NOT EXISTS (SELECT 1 FROM github_app_handle h
                       WHERE h.connection_principal=c.principal AND h.connection_id=c.connection_id))
    + (SELECT count(*) FROM grants d JOIN connections c
         ON c.principal=d.principal AND c.connection_id=d.connection_id
        WHERE g.is_default_search=1 AND d.principal=g.principal
          AND d.grantee_principal=g.grantee_principal
          AND d.grant_id GLOB 'default-search:*' AND c.status='active')
    FROM label_grants g";

fn map_label_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<LabelGrant> {
    Ok(LabelGrant {
        grant_id: row.get(0)?,
        principal: row.get(1)?,
        grantee_principal: row.get(2)?,
        label: row.get(3)?,
        authority_kind: row.get(4)?,
        action_selectors: parse_string_list(&row.get::<_, String>(5)?)?,
        expires_at: row.get(6)?,
        generation: row.get(7)?,
        created_at_ms: row.get(8)?,
        connection_count: row.get(9)?,
    })
}

fn read_grants(
    conn: &Connection,
    principal: Option<&str>,
    live_at: Option<i64>,
    include_defaults: bool,
) -> rusqlite::Result<Vec<LabelGrant>> {
    let mut query = conn.prepare(&format!(
        "{LABEL_GRANT_SELECT} WHERE (?1 IS NULL OR g.principal=?1)
         AND (?2 IS NULL OR g.expires_at IS NULL OR g.expires_at>?2)
          AND (?3 OR (g.is_default_search=0 AND g.is_default_github=0))
         ORDER BY g.principal,g.label,g.grant_id"
    ))?;
    let rows = query.query_map((principal, live_at, include_defaults), map_label_grant)?;
    rows.collect()
}

/// What modules may do on this connection through its labels.
fn grants_through_labels(
    conn: &Connection,
    owner: &str,
    id: &str,
) -> rusqlite::Result<Vec<LabelGrant>> {
    let mut query = conn.prepare(&format!(
        "{LABEL_GRANT_SELECT} JOIN connection_labels l ON l.principal=g.principal AND l.label=g.label
         WHERE g.principal=?1 AND l.connection_id=?2
           AND (g.is_default_search=0 OR l.default_search_action IS NOT NULL)
         ORDER BY g.label,g.grant_id"
    ))?;
    let rows = query.query_map((owner, id), map_label_grant)?;
    rows.collect()
}

/// The same without permissions that have ended. A revoked connection has none.
pub(super) fn live_grants_through_labels(
    conn: &Connection,
    owner: &str,
    id: &str,
    now: i64,
) -> rusqlite::Result<Vec<LabelGrant>> {
    let revoked: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM connections
             WHERE principal=?1 AND connection_id=?2 AND status='revoked')",
        (owner, id),
        |row| row.get(0),
    )?;
    if revoked {
        return Ok(Vec::new());
    }
    let mut grants = grants_through_labels(conn, owner, id)?;
    grants.retain(|grant| grant.expires_at.is_none_or(|end| end > now));
    Ok(grants)
}

fn membership_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
    label: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT membership_id FROM connection_labels
             WHERE principal=?1 AND connection_id=?2 AND label=?3",
        (owner, id, label),
        |row| row.get(0),
    )
    .optional()
}

fn labels_on_conn(conn: &Connection, owner: &str, id: &str) -> rusqlite::Result<BTreeSet<String>> {
    let mut query = conn
        .prepare("SELECT label FROM connection_labels WHERE principal=?1 AND connection_id=?2")?;
    let rows = query.query_map((owner, id), |row| row.get(0))?;
    rows.collect()
}

fn encode(value: &impl Serialize) -> rusqlite::Result<String> {
    serde_json::to_string(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
}

pub(super) fn add_label_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
    label: &str,
) -> rusqlite::Result<()> {
    let inserted = conn.execute(
        "INSERT INTO connection_labels(principal,connection_id,label,membership_id) VALUES (?1,?2,?3,?4)
         ON CONFLICT(principal,connection_id,label) DO NOTHING",
        params![owner, id, label, new_id("membership")],
    )?;
    if inserted != 0 {
        conn.execute(
            "UPDATE connections SET generation=generation+1, updated_at_ms=?3
                      WHERE principal=?1 AND connection_id=?2",
            (owner, id, now_ms()),
        )?;
    }
    Ok(())
}

fn validate_change(change: &LabelChange) -> Result<(), LabelRefusal> {
    if !valid_connection_label(&change.label) {
        return Err(LabelRefusal::Invalid(
            "label must match ^[a-z][a-z0-9-]{1,31}$",
        ));
    }
    if let Some(grant) = &change.grant {
        if !grant
            .grantee_principal
            .strip_prefix("reserved:")
            .is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(LabelRefusal::Invalid(
                "grantee must name one module principal",
            ));
        }
        if !matches!(
            grant.authority_kind.as_str(),
            "invoke" | "poll" | "events_consume"
        ) {
            return Err(LabelRefusal::Invalid(
                "kind must be invoke, poll or events_consume",
            ));
        }
        if let Some(refusal) = ceiling_store::unnamed_actions_refusal(&grant.actions) {
            return Err(LabelRefusal::Ceremony(refusal));
        }
    }
    for actions in change.widen.values() {
        if let Some(refusal) = ceiling_store::unnamed_actions_refusal(actions) {
            return Err(LabelRefusal::Ceremony(refusal));
        }
    }
    Ok(())
}

fn plan_on_conn(
    conn: &Connection,
    owner: &str,
    change: &LabelChange,
) -> rusqlite::Result<Result<LabelPlan, LabelRefusal>> {
    let mut ids: BTreeSet<String> = change
        .label_connections
        .iter()
        .chain(change.widen.keys())
        .cloned()
        .collect();
    if change.grant.is_some() {
        // A new grant reaches all current memberships, not just the connections
        // included in this change. A new membership must stale the preview too.
        let mut query = conn.prepare(
            "SELECT connection_id FROM connection_labels WHERE principal=?1 AND label=?2",
        )?;
        let memberships = query.query_map((owner, &change.label), |row| row.get::<_, String>(0))?;
        for id in memberships {
            let id = id?;
            if !connections_store::bot_connection_on_conn(conn, owner, &id)? {
                ids.insert(id);
            }
        }
    }
    let mut relevant_labels = BTreeSet::from([change.label.clone()]);
    let mut added_labels = Vec::new();
    let mut connection_versions = BTreeMap::new();
    for id in &ids {
        if connections_store::bot_connection_on_conn(conn, owner, id)? {
            return Ok(Err(LabelRefusal::BotConnection));
        }
        let row: Option<(i64, i64, String)> = conn
            .query_row(
                "SELECT generation,created_at_ms,status FROM connections WHERE principal=?1 AND connection_id=?2",
                (owner, id),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((generation, created_at_ms, status)) = row else {
            return Ok(Err(LabelRefusal::Ceremony(
                CeremonyRefusal::ConnectionNotFound,
            )));
        };
        if status == "revoked"
            && (change.label_connections.contains(id) || change.widen.contains_key(id))
        {
            return Ok(Err(LabelRefusal::Ceremony(
                CeremonyRefusal::ConnectionRevoked,
            )));
        }
        let labels = labels_on_conn(conn, owner, id)?;
        if change.label_connections.contains(id) && !labels.contains(&change.label) {
            added_labels.push(id.clone());
        }
        if change.widen.contains_key(id) {
            relevant_labels.extend(labels);
        }
        connection_versions.insert(
            id.clone(),
            ConnectionVersion {
                generation,
                created_at_ms,
            },
        );
    }
    let mut ceiling_plans = Vec::new();
    for (id, actions) in &change.widen {
        match ceiling_store::widen_connection_ceiling_on_conn(conn, owner, id, actions, true)? {
            Ok(plan) => ceiling_plans.push(plan),
            Err(error) => return Ok(Err(LabelRefusal::Ceremony(error))),
        }
    }
    let existing_grants = read_grants(conn, Some(owner), Some(now_ms()), true)?
        .into_iter()
        .filter(|grant| relevant_labels.contains(&grant.label))
        .collect();
    Ok(Ok(LabelPlan {
        principal: owner.into(),
        change: change.clone(),
        added_labels,
        ceiling_plans,
        existing_grants,
        connection_versions,
    }))
}

pub(super) fn binding_labels_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
    app: &str,
) -> rusqlite::Result<BindingLabels> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM connections WHERE principal=?1 AND connection_id=?2)",
        (owner, id),
        |row| row.get(0),
    )?;
    let labels = if exists {
        labels_on_conn(conn, owner, id)?
    } else {
        let raw: Option<String> = conn.query_row(
            "SELECT manifest_json FROM app_manifests WHERE principal=?1 AND key=?2 AND status='active'",
            (CATALOG_PRINCIPAL, app), |row| row.get(0),
        ).optional()?;
        let mut labels: BTreeSet<String> = raw
            .map(|raw| -> rusqlite::Result<_> {
                let value: Value = parse_json_column(&raw)?;
                let manifest = crate::manifest::validated_manifest(&value)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
                Ok(manifest.labels.into_iter().collect())
            })
            .transpose()?
            .unwrap_or_default();
        if default_search::reviewed_search_action(conn, owner, app)?.is_some() {
            labels.insert(default_search::LABEL.into());
        }
        if !labels.is_empty() && connections_store::bot_connection_on_conn(conn, owner, id)? {
            return Err(rusqlite::Error::ToSqlConversionFailure(
                "bot connections cannot carry labels".into(),
            ));
        }
        labels
    };
    let grants = if labels.is_empty() {
        Vec::new()
    } else {
        // Built-in grants need no operator approval. Save ordinary label
        // grants in the binding ticket so redemption cannot widen access
        // beyond what the operator approved at enrollment.
        read_grants(conn, Some(owner), Some(now_ms()), false)?
            .into_iter()
            .filter(|grant| labels.contains(&grant.label))
            .collect()
    };
    Ok(BindingLabels { labels, grants })
}

pub(super) fn seed_binding_labels(
    conn: &Connection,
    owner: &str,
    id: &str,
    app: &str,
    labels: &BindingLabels,
) -> rusqlite::Result<()> {
    for label in &labels.labels {
        add_label_on_conn(conn, owner, id, label)?;
    }
    if let Some(action) = default_search::reviewed_search_action(conn, owner, app)? {
        default_search::ensure_membership(conn, id, action)?;
    }
    Ok(())
}

impl BindingLabels {
    pub(super) fn grant_pins(&self) -> BTreeMap<String, i64> {
        self.grants
            .iter()
            .map(|grant| (grant.grant_id.clone(), grant.generation))
            .collect()
    }
}

impl PlexusStore {
    pub fn connection_labels(&self, owner: &str, id: &str) -> Result<BTreeSet<String>, StoreError> {
        self.inner.with_read(|conn| labels_on_conn(conn, owner, id))
    }

    pub fn binding_labels(
        &self,
        owner: &str,
        id: &str,
        app: &str,
    ) -> Result<BindingLabels, StoreError> {
        self.inner
            .with_read(|conn| binding_labels_on_conn(conn, owner, id, app))
    }

    pub fn plan_label_change(
        &self,
        owner: &str,
        change: &LabelChange,
    ) -> Result<Result<LabelPlan, LabelRefusal>, StoreError> {
        if let Err(refusal) = validate_change(change) {
            return Ok(Err(refusal));
        }
        self.inner
            .with_read(|conn| plan_on_conn(conn, owner, change))
    }

    pub fn apply_label_change(
        &self,
        plan: &LabelPlan,
        by: history_reports::PressBy,
    ) -> Result<Result<Option<String>, LabelRefusal>, StoreError> {
        let (applied, reported) = self.inner.with_conn_fenced(|conn| {
            let owner = &plan.principal;
            let change = &plan.change;
            let current = plan_on_conn(conn, owner, change)?;
            if !matches!(current, Ok(refreshed) if &refreshed == plan) {
                return Ok((Err(LabelRefusal::Stale), false));
            }
            let now = now_ms();
            let before = change.grant.as_ref().and_then(|_| {
                history_reports::snapshot(|| {
                    crate::permissions::ListedBefore::read(self, conn, now)
                })
            });
            for id in &plan.added_labels {
                add_label_on_conn(conn, owner, id, &change.label)?;
            }
            for (id, ceiling) in change.widen.keys().zip(&plan.ceiling_plans) {
                // The widening validator just checked these actions in this
                // transaction; write the same update as standalone widening.
                let selectors = |key| serde_json::from_value::<Vec<String>>(ceiling[key].clone())
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()));
                ceiling_store::extend_connection_ceiling_on_conn(conn, owner, id,
                    &selectors("current_ceiling")?, &selectors("added_actions")?, now_ms())?;
            }
            let grant_id = if let Some(grant) = &change.grant {
                let id = new_id("lg");
                conn.execute(
                    "INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,
                     action_selectors,expires_at,created_at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![id, owner, grant.grantee_principal, change.label, grant.authority_kind,
                        encode(&grant.actions)?, grant.expires_at, now_ms()],
                )?;
                Some(id)
            } else { None };
            let mut audit = AuditRecord::ceremony(owner, None, None,
                if change.grant.is_some() { "grant_label" } else { "label_add" }, "", None);
            audit.risk = None;
            audit.args_redaction_summary = Some(encode(&serde_json::json!({"change": change,
                "added_labels": plan.added_labels, "ceilings":plan.ceiling_plans, "grant_id": grant_id}))?);
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
            let reported = history_reports::enqueue_given_by_command(self, conn, before, now, by)?;
            Ok((Ok(grant_id), reported))
        })?;
        self.wake_history_reports(reported);
        Ok(applied)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn remove_connection_label(
        &self,
        owner: &str,
        id: &str,
        label: &str,
    ) -> Result<bool, StoreError> {
        self.inner
            .with_conn_fenced(|conn| match membership_on_conn(conn, owner, id, label)? {
                Some(membership) => self.remove_label_on_conn(conn, owner, id, label, membership),
                None => Ok(false),
            })
    }

    /// Take a label off a connection. When a module has a permission there only
    /// through the label, this needs the removal that the person `confirmed`.
    /// `Written(false)` when the connection doesn't have the label.
    pub fn remove_connection_label_checked(
        &self,
        owner: &str,
        id: &str,
        label: &str,
        confirmed: Option<&LabelRemoval>,
    ) -> Result<LooseningWrite<bool, LabelRemoval>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let Some(membership) = membership_on_conn(conn, owner, id, label)? else {
                return Ok(LooseningWrite::Written(false));
            };
            let removal = LabelRemoval {
                membership_id: membership.clone(),
                grants: live_grants_through_labels(conn, owner, id, now_ms())?
                    .into_iter()
                    .filter(|grant| grant.label == label)
                    .collect(),
            };
            let ends = !removal.grants.is_empty();
            if let Some(refusal) = LooseningWrite::refusal(Some(removal), confirmed, ends) {
                return Ok(refusal);
            }
            self.remove_label_on_conn(conn, owner, id, label, membership)
                .map(LooseningWrite::Written)
        })
    }

    fn remove_label_on_conn(
        &self,
        conn: &Connection,
        owner: &str,
        id: &str,
        label: &str,
        membership_id: String,
    ) -> rusqlite::Result<bool> {
        let entry = Narrowing::RemoveLabel {
            principal: owner.into(),
            connection_id: id.into(),
            label: label.into(),
            membership_id,
            at_ms: now_ms(),
        };
        let mut audit = AuditRecord::ceremony(owner, None, Some(id), "label_remove", "", None);
        audit.risk = None;
        audit.args_redaction_summary = Some(format!("removed label {label}"));
        self.narrow_label_authority(conn, entry, &audit)
    }

    pub fn revoke_label_grant(
        &self,
        owner: &str,
        id: &str,
        audit: &AuditRecord,
    ) -> Result<bool, StoreError> {
        self.inner
            .with_conn_fenced(|conn| self.revoke_label_grant_on_conn(conn, owner, id, audit))
    }

    pub fn revoke_label_grant_for_command(
        &self,
        owner: &str,
        id: &str,
        audit: &AuditRecord,
        by: history_reports::PressBy,
    ) -> Result<bool, StoreError> {
        use super::history_reports::Press;
        let (applied, reported) = self.inner.with_conn_fenced(|conn| {
            let now = now_ms();
            let rows = history_reports::snapshot(|| {
                crate::permissions::grant_removal_rows(self, conn, owner, id, now)
            });
            let applied = self.revoke_label_grant_on_conn(conn, owner, id, audit)?;
            let reported = if applied {
                history_reports::enqueue(
                    conn,
                    now,
                    Press::CommandTook,
                    by,
                    false,
                    rows.unwrap_or_default(),
                )?
            } else {
                false
            };
            Ok((applied, reported))
        })?;
        self.wake_history_reports(reported);
        Ok(applied)
    }

    pub(crate) fn revoke_label_grant_on_conn(
        &self,
        conn: &Connection,
        owner: &str,
        id: &str,
        audit: &AuditRecord,
    ) -> rusqlite::Result<bool> {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM label_grants WHERE principal=?1 AND grant_id=?2)",
            (owner, id),
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(false);
        }
        let entry = Narrowing::RevokeGrant {
            principal: owner.into(),
            grant_id: id.into(),
            at_ms: now_ms(),
        };
        self.narrow_label_authority(conn, entry, audit)
    }

    fn narrow_label_authority(
        &self,
        conn: &Connection,
        entry: Narrowing,
        audit: &AuditRecord,
    ) -> rusqlite::Result<bool> {
        let applied = self.journal_label_narrowing(conn, &entry)?;
        if applied {
            append_audit_on_conn(conn, audit, None, None, None, None)?;
        }
        Ok(applied)
    }

    /// Journal a narrowing beside the database, then apply it, so that a store
    /// restored from an older backup replays it. Returns whether a row changed.
    pub(super) fn journal_label_narrowing(
        &self,
        conn: &Connection,
        entry: &Narrowing,
    ) -> rusqlite::Result<bool> {
        if let Some(path) = &self.grant_journal {
            crate::label_journal::append(
                &path.with_file_name(crate::label_journal::NAME),
                std::slice::from_ref(entry),
            )?;
        }
        Ok(entry.apply(conn)? != 0)
    }

    pub fn list_label_grants(
        &self,
        owner: Option<&str>,
        live_at: Option<i64>,
    ) -> Result<Vec<LabelGrant>, StoreError> {
        self.inner
            .with_read(|conn| Self::label_grants_on(conn, owner, live_at))
    }

    pub(crate) fn label_grants_on(
        conn: &Connection,
        owner: Option<&str>,
        live_at: Option<i64>,
    ) -> rusqlite::Result<Vec<LabelGrant>> {
        read_grants(conn, owner, live_at, true)
    }

    pub fn list_label_grants_for_connection(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Vec<LabelGrant>, StoreError> {
        self.inner
            .with_read(|conn| grants_through_labels(conn, owner, id))
    }
}
