//! Seed built-in grants once, using stable IDs and the ordinary revocation paths.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum Target<'a> {
    SearchLabel,
    GithubLabel(&'a str),
    Handle(&'a str, &'a str),
}

pub(super) struct DefaultGrant<'a> {
    pub owner: &'a str,
    pub id: &'a str,
    pub grantee: &'a str,
    pub target: Target<'a>,
}

impl DefaultGrant<'_> {
    pub(super) fn has_history(&self, conn: &Connection) -> rusqlite::Result<bool> {
        let live_or_revoked = match self.target {
            Target::SearchLabel => {
                "SELECT 1 FROM label_grants WHERE principal=?1 AND grant_id=?2 AND is_default_search=1"
            }
            Target::GithubLabel(_) => {
                "SELECT 1 FROM label_grants WHERE principal=?1 AND grant_id=?2 AND is_default_github=1"
            }
            Target::Handle(..) => {
                "SELECT 1 FROM grants WHERE principal=?1 AND grant_id=?2
                 UNION ALL SELECT 1 FROM grant_revocations WHERE principal=?1 AND grant_id=?2"
            }
        };
        conn.query_row(
            &format!(
                "SELECT EXISTS({live_or_revoked}) OR EXISTS(
                SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)"
            ),
            (self.owner, self.id),
            |row| row.get(0),
        )
    }

    /// Return true only on first creation, so the caller retires old grants
    /// in the same transaction and never removes a later operator grant.
    pub(super) fn seed(&self, conn: &Connection, actions: &str) -> rusqlite::Result<bool> {
        if self.has_history(conn)? {
            return Ok(false);
        }
        match self.target {
            Target::SearchLabel | Target::GithubLabel(_) => {
                let (label, kind, search, github) = match self.target {
                    Target::SearchLabel => (default_search::LABEL, "invoke", true, false),
                    Target::GithubLabel(kind) => ("github", kind, false, true),
                    Target::Handle(..) => unreachable!(),
                };
                conn.execute(
                    "INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,
                        action_selectors,created_at_ms,is_default_search,is_default_github)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    rusqlite::params![self.id, self.owner, self.grantee, label, kind, actions, now_ms(), search, github],
                )?;
            }
            Target::Handle(connection, risk) => {
                conn.execute(
                    "INSERT INTO grants(grant_id,principal,grantee_principal,connection_id,risk_ceiling,
                        action_selectors,authority_kind,created_at_ms,generation)
                     VALUES (?1,?2,?3,?4,?5,?6,'invoke',?7,1)",
                    (self.id, self.owner, self.grantee, connection, risk, actions, now_ms()),
                )?;
            }
        }
        Ok(true)
    }
}

impl PlexusStore {
    pub(super) fn retire_module_grant(
        &self,
        conn: &Connection,
        owner: &str,
        grant_id: &str,
    ) -> rusqlite::Result<bool> {
        self.revoke_grant_on_conn(
            conn,
            owner,
            grant_id,
            "system",
            Some(&|row| {
                let mut audit = AuditRecord::ceremony(
                    owner,
                    None,
                    Some(&row.connection_id),
                    "revoke_grant",
                    &row.risk_ceiling,
                    None,
                );
                audit.acting_principal = "system".into();
                audit
            }),
        )
    }
}
