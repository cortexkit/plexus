//! Durable checks and metadata-only auditing for the assigned-mail authority.

use super::*;
use crate::governance::assigned_mail::{AssignedMailRefusal, MailAction, GMAIL_PACKAGE};
use crate::governance::{catalog_policy_effect, connection_denial, PolicySetting};

pub(crate) struct Pins {
    pub connection: ConnectionRecord,
    pub action: CatalogAction,
    install_generation: String,
    policy: Option<(String, i64)>,
}

impl Pins {
    fn matches(&self, current: &Self) -> bool {
        self.connection.connection_id == current.connection.connection_id
            && self.connection.generation == current.connection.generation
            && self.install_generation == current.install_generation
            && self.action.generation == current.action.generation
            && self.action.schema_hash == current.action.schema_hash
            && self.policy == current.policy
    }
}

pub(crate) fn connection_on_conn(
    conn: &Connection,
) -> rusqlite::Result<Option<(ConnectionRecord, String)>> {
    let Some(install) = catalog_plugins::install_for_package(conn, GMAIL_PACKAGE)? else {
        return Ok(None);
    };
    Ok(
        PlexusStore::connection_on_conn(conn, catalog_plugins::OWNER, &install.connection_id)?
            .filter(|connection| connection.app_key == install.key)
            .map(|connection| (connection, install.generation_id)),
    )
}

impl PlexusStore {
    pub(crate) fn assigned_mail_connection(&self) -> Result<Option<ConnectionRecord>, StoreError> {
        self.inner
            .with_read(|conn| Ok(connection_on_conn(conn)?.map(|(connection, _)| connection)))
    }

    pub(crate) fn check_assigned_mail(
        &self,
        action: MailAction,
        now: &dyn Fn() -> i64,
        expected: Option<&Pins>,
        decision: Option<&AuditRecord>,
        account_matches: bool,
    ) -> Result<Pins, AssignedMailRefusal> {
        use AssignedMailRefusal::{PermissionMissing, SignInNeeded, Temporary};

        self.inner
            .with_conn_fenced(|conn| {
                if !account_matches {
                    return Ok(Err(AssignedMailRefusal::AccountGone));
                }
                let Some((connection, install_generation)) = connection_on_conn(conn)? else {
                    return Ok(Err(PermissionMissing));
                };
                if connection.status == "auth_required" {
                    return Ok(Err(SignInNeeded));
                }
                if connection_denial(&connection).is_some() {
                    return Ok(Err(PermissionMissing));
                }
                let owner = &connection.principal;
                let id = &connection.connection_id;
                let name = action.name();
                let Some(action) = Self::catalog_action_on_conn(conn, owner, id, name)? else {
                    return Ok(Err(PermissionMissing));
                };
                let now = now();
                let explicitly_denied: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM policies
                 WHERE principal=?1 AND connection_id=?2 AND action_selector IN (?3, '*')
                   AND effect IN ('block', 'ask_first') AND (expires_at IS NULL OR expires_at>?4))",
                    (owner, id, name, now),
                    |row| row.get(0),
                )?;
                let policy = grants_store::governing_policy(conn, owner, id, name, now)?;
                let setting = policy
                    .as_ref()
                    .map(|p| PolicySetting::new(&p.action_selector, &p.effect));
                if action.status != "active"
                    || action.risk != "read"
                    || action.switched_off
                    || explicitly_denied
                    || catalog_policy_effect(&action, setting, None) != "allow"
                {
                    return Ok(Err(PermissionMissing));
                }
                let pins = Pins {
                    connection,
                    action,
                    install_generation,
                    policy: policy.map(|row| (row.policy_id, row.generation)),
                };
                if expected.is_some_and(|expected| !expected.matches(&pins)) {
                    return Ok(Err(PermissionMissing));
                }
                if let Some(decision) = decision {
                    audit_store::append_audit_on_conn(conn, decision, None, None, None, None)?;
                }
                Ok(Ok(pins))
            })
            .map_err(|_| Temporary)?
    }

    pub(crate) fn audit_assigned_mail(
        &self,
        row: &AuditRecord,
        count: Option<i64>,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            audit_store::append_audit_on_conn(conn, row, None, count, None, None)
        })
    }
}
