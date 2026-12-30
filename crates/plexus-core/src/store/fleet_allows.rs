//! "Always allow" that a person signed for several computers, as this computer keeps it.
//!
//! The document in `fleet_guard` is what counts. This table is worked out from it in the same
//! transaction, like `fleet_denies`, so that the check of a call can read it in the transaction
//! that claims the call. It holds only what counts here: while the records are paused it's empty,
//! and the Fonso asks.
//!
//! A row alone allows nothing. The check of each call compares it with the tool, the account and
//! the address of that call, so a tool that its service changed asks again at once, before any
//! step of the guard has run.

use std::collections::BTreeMap;

use cortexkit_fleet_guard::Row;
use sha2::{Digest, Sha256};

use super::catalog_plugins::{described_for_call_on_conn, OWNER};
use super::fleet_denies::packages_on_conn;
use super::target_rules::{
    self, destructive_tool_allow_forbidden_on, RevokeReason, RuleEffect, RuleHolder, RuleMatch,
    PLEXUS_ACTOR,
};
use super::*;
use crate::email::{Account, Recipients};
use crate::fleet_guard::unasked::{account_key, Unasked, What};
use crate::fleet_guard::PluginRules;
use crate::manifest::TargetKind;
use crate::rule_journal;
use crate::targets::Target;

/// What the id of a shared "Always allow" begins with, as a rule and as a row of a page.
pub(crate) const ID_PREFIX: &str = "fleet-allow:";

/// One "Always allow" and the record that gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SharedAllow {
    pub unasked: Unasked,
    pub grant_id: String,
    pub record_digest: String,
    pub row_key: String,
}

impl SharedAllow {
    pub(super) fn note(&self) -> rusqlite::Result<String> {
        serde_json::to_string(&to_row(self))
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
    }

    pub(super) fn from_note(data: &str) -> Option<Self> {
        from_row(serde_json::from_str(data).ok()?)
    }

    /// The action is in it because access to the plugin and each of its tools have the same row
    /// key.
    pub fn id(&self) -> String {
        let action = self.unasked.what.action_id();
        let hash = hex::encode(Sha256::digest(format!("{}\n{action}", self.row_key)));
        format!("{ID_PREFIX}{}:{}", self.grant_id, &hash[..16])
    }

    fn rule_match(&self) -> RuleMatch {
        RuleMatch {
            rule_id: self.id(),
            effect: RuleEffect::Allow,
        }
    }
}

/// Every "Always allow" in these rows of the guard, one for each record that gives it. `counts`
/// says whether that record says something here.
pub(super) fn allows_in(
    rows: &[Row],
    counts: impl Fn(&str, &str) -> bool,
) -> Vec<(SharedAllow, bool)> {
    let mut allows = Vec::new();
    for row in rows {
        let read = Unasked::read(
            &row.holder,
            &row.subject,
            row.resource.as_ref(),
            &row.actions,
        );
        let Ok((unasked, _)) = read else {
            continue;
        };
        for grant in &row.grants {
            if counts(&grant.id, &row.row_key) {
                let allow = SharedAllow {
                    unasked: unasked.clone(),
                    grant_id: grant.id.clone(),
                    record_digest: grant.digest.clone(),
                    row_key: row.row_key.clone(),
                };
                allows.push((allow, row.paused));
            }
        }
    }
    allows
}

/// A row of the table: package, agent, action, account and key of the place, definition digest,
/// grant, record digest, row key.
type StoredRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    String,
    String,
);

const COLUMNS: &str = "package, agent_id, action, account, resource_key, definition_digest, \
                       grant_id, record_digest, row_key";

fn stored_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    ))
}

fn to_row(allow: &SharedAllow) -> StoredRow {
    let place = allow.unasked.what.place();
    (
        allow.unasked.package.clone(),
        allow.unasked.agent_id.clone(),
        allow.unasked.what.action_id(),
        place.as_ref().map(|(account, _)| (*account).to_owned()),
        place.map(|(_, key)| key),
        allow.unasked.definition_digest.clone(),
        allow.grant_id.clone(),
        allow.record_digest.clone(),
        allow.row_key.clone(),
    )
}

/// `None` for a row that can't be read: it allows nothing then.
fn from_row(row: StoredRow) -> Option<SharedAllow> {
    let (package, agent_id, action, account, key, digest, grant_id, record_digest, row_key) = row;
    let place = account.as_deref().zip(key.as_deref());
    if place.is_none() && (account.is_some() || key.is_some()) {
        return None;
    }
    Some(SharedAllow {
        unasked: Unasked {
            agent_id,
            package,
            what: What::from_parts(&action, place)?,
            definition_digest: digest,
        },
        grant_id,
        record_digest,
        row_key,
    })
}

fn stored_rows_on_conn(conn: &Connection) -> rusqlite::Result<BTreeSet<StoredRow>> {
    conn.prepare_cached(&format!("SELECT {COLUMNS} FROM fleet_allows"))?
        .query_map([], stored_row)?
        .collect()
}

/// Every shared "Always allow" that counts here, by grant.
pub(crate) fn read_on_conn(conn: &Connection) -> rusqlite::Result<Vec<SharedAllow>> {
    let mut allows: Vec<_> = stored_rows_on_conn(conn)?
        .into_iter()
        .filter_map(from_row)
        .collect();
    allows.sort_by(|a, b| (&a.grant_id, &a.row_key).cmp(&(&b.grant_id, &b.row_key)));
    Ok(allows)
}

/// The same with one row for each permission. Of several records that give it, the one with the
/// smallest id is named.
pub(crate) fn permissions_on_conn(conn: &Connection) -> rusqlite::Result<Vec<SharedAllow>> {
    Ok(one_for_each(read_on_conn(conn)?))
}

/// The first row for each permission.
pub(super) fn one_for_each(allows: Vec<SharedAllow>) -> Vec<SharedAllow> {
    let mut permissions = Vec::<SharedAllow>::new();
    for allow in allows {
        if !permissions
            .iter()
            .any(|other| other.unasked.same_permission(&allow.unasked))
        {
            permissions.push(allow);
        }
    }
    permissions
}

/// Let the table hold exactly what the records allow here now, and let go of the same
/// permissions that are stored on this computer alone: a removal on all computers would
/// otherwise leave them here.
pub(super) fn follow_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    rows: &[Row],
    rules: &PluginRules,
    retired: &BTreeSet<String>,
    now: i64,
) -> rusqlite::Result<()> {
    let allows: Vec<_> = allows_in(rows, |grant, row_key| rules.counts_here(grant, row_key))
        .into_iter()
        .filter(|(allow, paused)| !paused && !retired.contains(&allow.unasked.agent_id))
        .map(|(allow, _)| allow)
        .collect();
    write_on_conn(conn, allows.iter().map(to_row).collect())?;
    fold_twins_on_conn(store, conn, &allows, now)
}

/// Nothing from records can be checked any more, so it doesn't count.
pub(super) fn end_on_conn(conn: &Connection) -> rusqlite::Result<()> {
    write_on_conn(conn, BTreeSet::new())
}

fn write_on_conn(conn: &Connection, wanted: BTreeSet<StoredRow>) -> rusqlite::Result<()> {
    // The apps are told about every change of this table, and most steps change nothing here.
    if stored_rows_on_conn(conn)? == wanted {
        return Ok(());
    }
    conn.execute("DELETE FROM fleet_allows", [])?;
    let mut insert = conn.prepare_cached(&format!(
        "INSERT INTO fleet_allows ({COLUMNS}, resource_kind)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9, CASE WHEN ?5 IS NOT NULL THEN 'email' END)"
    ))?;
    for row in &wanted {
        insert.execute(rusqlite::params![
            row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8
        ])?;
    }
    Ok(())
}

/// The connection of each plugin that a record can speak about, by package.
pub(crate) fn connections_on_conn(conn: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    Ok(packages_on_conn(conn, OWNER, None)?
        .into_iter()
        .map(|(connection, package)| (package, connection))
        .collect())
}

impl PlexusStore {
    /// The digest that a person signs for an "Always allow" from the card of a call of `tool`, and
    /// whether the tool only reads. `None` when it can't count on several computers.
    pub(crate) fn definition_to_sign(
        &self,
        connection: &str,
        package: &str,
        tool: &str,
        what: &What,
    ) -> Result<Option<(String, bool)>, StoreError> {
        self.inner.with_read(|conn| {
            // Whoever calls a tool destructive here wants to be asked.
            if destructive_tool_allow_forbidden_on(conn, OWNER, connection, tool)? {
                return Ok(None);
            }
            Ok(
                described_for_call_on_conn(conn, package, tool)?.and_then(|plugin| {
                    let (digest, reads) = plugin.definition(what)?;
                    Some((digest.to_owned(), reads))
                }),
            )
        })
    }
}

/// Record that a person removed this one. A call that was reserved with it is judged again.
pub(super) fn record_removal_on_conn(
    conn: &Connection,
    allow: &SharedAllow,
    actor: AuditActor<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    let connections = connections_on_conn(conn)?;
    let Some(connection) = connections.get(&allow.unasked.package) else {
        return Ok(());
    };
    target_rules::record_rule_change(
        conn,
        target_rules::RuleChange {
            owner: OWNER,
            actor,
            connection,
            agent_id: Some(&allow.unasked.agent_id),
            rule_id: &allow.id(),
            operation: "rule_revoke",
            applied: true,
            applied_reason: RevokeReason::Requested.applied_code(),
            now,
        },
    )
}

/// Revoke what is stored here for the same Fonso, connection and tool, or account and address.
pub(super) fn fold_twins_on_conn(
    store: &PlexusStore,
    conn: &Connection,
    allows: &[SharedAllow],
    now: i64,
) -> rusqlite::Result<()> {
    if allows.is_empty() {
        return Ok(());
    }
    let connections = connections_on_conn(conn)?;
    let journal = store
        .grant_journal
        .as_ref()
        .map(|path| path.with_file_name(rule_journal::NAME));
    for allow in allows {
        let unasked = &allow.unasked;
        let Some(connection) = connections.get(&unasked.package) else {
            continue;
        };
        match &unasked.what {
            What::Tool(tool) => {
                let twins: Vec<String> = conn
                    .prepare_cached(
                        "SELECT rule_id FROM target_rules WHERE owner=?1 AND connection_id=?2
                           AND holder_kind='agent' AND holder_id=?3 AND action=?4 AND kind IS NULL
                           AND effect='allow' AND revoked_at_ms IS NULL",
                    )?
                    .query_map((OWNER, connection, &unasked.agent_id, tool), |row| {
                        row.get(0)
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                for rule_id in twins {
                    target_rules::revoke_target_rule_on_conn(
                        conn,
                        OWNER,
                        &rule_id,
                        now,
                        journal.as_deref(),
                        PLEXUS_ACTOR,
                        RevokeReason::BecameShared,
                    )?;
                }
            }
            What::Email { account, to } => {
                let twins = email_rules::live_rules_on_conn(conn, OWNER, Some(&unasked.agent_id))?;
                for twin in twins.iter().filter(|rule| {
                    rule.effect == RuleEffect::Allow
                        && rule.connection_id == *connection
                        && account_key(&rule.account.address) == *account
                        && rule.recipients == *to
                }) {
                    email_rules::revoke_email_rule_on_conn(
                        conn,
                        OWNER,
                        &twin.rule_id,
                        now,
                        PLEXUS_ACTOR,
                        RevokeReason::BecameShared,
                    )?;
                    if let Some(journal) = &journal {
                        rule_journal::append(
                            journal,
                            &[rule_journal::Revocation {
                                rule_id: twin.rule_id.clone(),
                                revoked_at_ms: now,
                            }],
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// The shared "Always allow" that fit one call, read in the caller's transaction.
#[derive(Default)]
pub(super) struct CallAllows(Vec<SharedAllow>);

impl CallAllows {
    /// Those for a call of this tool without an email. Only a Fonso of this computer has any:
    /// records name nobody else.
    pub fn of_tool_on_conn(
        conn: &Connection,
        owner: &str,
        connection: &str,
        tool: &str,
        holder: &RuleHolder,
    ) -> rusqlite::Result<Self> {
        Self::read_on_conn(
            conn,
            owner,
            connection,
            tool,
            holder,
            |what| matches!(what, What::Tool(name) if name == tool),
        )
    }

    /// Those for an email that this tool sends from this account.
    pub fn of_email_on_conn(
        conn: &Connection,
        owner: &str,
        connection: &str,
        tool: &str,
        holder: &RuleHolder,
        sender: &Account,
    ) -> rusqlite::Result<Self> {
        let sender = account_key(&sender.address);
        Self::read_on_conn(
            conn,
            owner,
            connection,
            tool,
            holder,
            |what| matches!(what, What::Email { account, .. } if *account == sender),
        )
    }

    fn read_on_conn(
        conn: &Connection,
        owner: &str,
        connection: &str,
        tool: &str,
        holder: &RuleHolder,
        wanted: impl Fn(&What) -> bool,
    ) -> rusqlite::Result<Self> {
        let RuleHolder::Agent(agent_id) = holder else {
            return Ok(Self::default());
        };
        let Some(package) = packages_on_conn(conn, owner, Some(connection))?.remove(connection)
        else {
            return Ok(Self::default());
        };
        let mut allows: Vec<_> = conn
            .prepare_cached(&format!(
                "SELECT {COLUMNS} FROM fleet_allows WHERE package=?1 AND agent_id=?2
                   AND NOT EXISTS (SELECT 1 FROM fleet_guard WHERE awaits_book=1)
                 ORDER BY grant_id, row_key, action"
            ))?
            .query_map((&package, agent_id), stored_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter_map(from_row)
            .filter(|allow| wanted(&allow.unasked.what))
            .collect();
        // Such a tool asks each time, also when only this computer's person calls it destructive.
        if allows.is_empty() || destructive_tool_allow_forbidden_on(conn, owner, connection, tool)?
        {
            return Ok(Self::default());
        }
        let Some(plugin) = described_for_call_on_conn(conn, &package, tool)? else {
            return Ok(Self::default());
        };
        allows.retain(|allow| plugin.still_fits(&allow.unasked));
        Ok(Self(allows))
    }

    pub fn for_tool(&self) -> Option<RuleMatch> {
        self.0.first().map(SharedAllow::rule_match)
    }

    /// The narrowest one that covers this address.
    pub fn for_recipient(&self, recipient: &Target) -> Option<RuleMatch> {
        if recipient.kind != TargetKind::Email {
            return None;
        }
        let rank = |allow: &SharedAllow| match &allow.unasked.what {
            What::Email { to, .. } => to.rank(&recipient.value),
            What::Tool(_) => None,
        };
        self.0
            .iter()
            .filter_map(|allow| Some((rank(allow)?, allow)))
            .reduce(|best, next| if next.0 > best.0 { next } else { best })
            .map(|(_, allow)| allow.rule_match())
    }
}

/// The same permission as an email rule of this computer states it.
pub(crate) fn email_parts(allow: &SharedAllow) -> Option<(&str, &Recipients)> {
    match &allow.unasked.what {
        What::Email { account, to } => Some((account, to)),
        What::Tool(_) => None,
    }
}

#[cfg(test)]
#[path = "fleet_allows_tests.rs"]
mod tests;
