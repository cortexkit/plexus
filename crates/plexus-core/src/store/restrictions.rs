//! Keep what a person forbade across the restore of an older database.
//!
//! Every write that sets or lifts a restriction records it in
//! `restriction_journal` first. The start compares the last recorded state of
//! each subject with the store, puts back what the store lacks, and records
//! what the store holds that the journal doesn't know yet.

use super::*;
use crate::governance::PolicyEffect;
use crate::manifest::{AppManifest, Risk};
use crate::restriction_journal::{
    self as journal, EmailRestriction, EmailSubject, Entry, LastWords, PolicyRestriction,
    PolicySubject, TargetRestriction, TargetSubject, ToolLabel, ToolOff, ToolSubject,
};
use rusqlite::params;

#[cfg(test)]
#[path = "restrictions_tests.rs"]
mod tests;

/// When the connection that `?1`'s policies on `?2` govern was made. A GitHub
/// bot's policies belong to its agent, not to the owner of the connection. A bot
/// that another one replaced leaves a disabled connection without a handle. Its
/// restrictions moved to the new bot, so nothing is put back for it.
const POLICY_CONNECTION_CREATED: &str = "SELECT c.created_at_ms FROM connections c
     WHERE c.connection_id=?2 AND (c.principal=?1 OR EXISTS(
        SELECT 1 FROM github_app_handle h WHERE h.connection_principal=c.principal
          AND h.connection_id=c.connection_id AND h.agent_id=?1))
       AND NOT (c.status='disabled' AND c.connection_id GLOB 'github-handle-*' AND NOT EXISTS(
          SELECT 1 FROM github_app_handle h WHERE h.connection_principal=c.principal
            AND h.connection_id=c.connection_id))
     ORDER BY c.principal=?1 DESC LIMIT 1";

/// Persist the entries before the caller's transaction commits. A failed append
/// fails the change, so the person hears that it wasn't saved. If the commit
/// fails afterwards, a new restriction comes into force at the next start, and
/// a lifted one is still in the store: both err on the strict side.
pub(super) fn record(path: Option<&Path>, entries: &[Entry]) -> rusqlite::Result<()> {
    match path {
        Some(path) => journal::append(path, entries),
        None => Ok(()),
    }
}

impl PlexusStore {
    pub(super) fn restriction_journal(&self) -> Option<PathBuf> {
        self.grant_journal
            .as_ref()
            .map(|path| path.with_file_name(journal::NAME))
    }

    /// Put on a connection that Plexus has just made by itself what the person
    /// forbade on the one that had its id in a lost database.
    ///
    /// Nobody was asked before this connection was made, so nobody could forbid
    /// it again. A person who connects a service themselves starts anew. So does
    /// a connection whose predecessor went from this very database: somebody
    /// removed that one, together with its restrictions.
    pub(super) fn carry_restrictions_over(
        &self,
        conn: &Connection,
        principal: &str,
        connection_id: &str,
    ) -> rusqlite::Result<()> {
        let Some(path) = self.restriction_journal() else {
            return Ok(());
        };
        let (created_at_ms, had_another): (i64, bool) = conn.query_row(
            "SELECT c.created_at_ms,
                    EXISTS(SELECT 1 FROM grant_revocations r
                        WHERE r.principal=c.principal AND r.connection_id=c.connection_id)
                 OR EXISTS(SELECT 1 FROM audit_journal a WHERE a.principal=c.principal
                        AND a.connection_id=c.connection_id AND a.action='delete_connection')
             FROM connections c WHERE c.principal=?1 AND c.connection_id=?2",
            (principal, connection_id),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if had_another {
            return Ok(());
        }
        let unreadable = |error: String| rusqlite::Error::ToSqlConversionFailure(error.into());
        let mut last = LastWords::default();
        journal::scan(&path, |mut entry| {
            if move_to_connection(&mut entry, connection_id, created_at_ms) {
                last.add(entry);
            }
            Ok(())
        })
        .map_err(unreadable)?;
        let now = now_ms();
        let carried = missing(conn, &last, now)?;
        if carried.is_empty() {
            return Ok(());
        }
        carried
            .iter()
            .try_for_each(|item| item.put_back(conn, now))?;
        let recorded = LastWords::read(&path).map_err(|error| unreadable(error.message))?;
        record(Some(&path), &unrecorded(conn, &recorded, now)?)?;
        tracing::info!(
            target: "governance",
            %connection_id,
            restriction_count = carried.len(),
            "a connection made automatically keeps what the person had forbidden for it in an earlier database"
        );
        Ok(())
    }

    /// The same for a connection made with a binding ticket, which a person uses
    /// as well. Plexus notes which one it's about to make before it does so.
    pub(super) fn carry_restrictions_over_to_own(
        &self,
        conn: &Connection,
        principal: &str,
        connection_id: &str,
    ) -> rusqlite::Result<()> {
        let own: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM web_search_auto_connections
                 WHERE principal=?1 AND connection_id=?2 AND revoked_at_ms IS NULL)
                 OR (?1=?3 AND EXISTS(SELECT 1 FROM built_in_connections WHERE connection_id=?2))",
            (principal, connection_id, built_in_connections::OWNER),
            |row| row.get(0),
        )?;
        if own {
            self.carry_restrictions_over(conn, principal, connection_id)?;
        }
        Ok(())
    }
}

/// Make a journal line about any connection with this id one about the
/// connection that was made at `created_at_ms`. So the latest line says whether a
/// restriction is in force, whichever connection it was about. `false` for a line
/// about another id.
fn move_to_connection(entry: &mut Entry, connection_id: &str, created_at_ms: i64) -> bool {
    let (id, created) = match entry {
        Entry::Policy { subject, .. } => {
            let ours = subject.connection_id == connection_id;
            if ours {
                subject.connection_created_at_ms = Some(created_at_ms);
            }
            return ours;
        }
        Entry::DenyRule { subject, .. } => (
            &subject.connection_id,
            &mut subject.connection_created_at_ms,
        ),
        Entry::EmailBlock { subject, .. } => (
            &subject.connection_id,
            &mut subject.connection_created_at_ms,
        ),
        Entry::ToolOff { subject, .. } | Entry::ToolLabel { subject, .. } => (
            &subject.connection_id,
            &mut subject.connection_created_at_ms,
        ),
    };
    let ours = id == connection_id;
    if ours {
        *created = created_at_ms;
    }
    ours
}

/// Whether Plexus wrote this policy when it imported a GitHub bot and nobody
/// has changed it since. A change raises the generation and keeps the id.
pub(super) fn is_import_default(policy_id: &str, generation: i64) -> bool {
    generation == 1
        && (policy_id.starts_with("github-import:")
            || (policy_id.starts_with("agent-move:") && policy_id.contains(":import-policy:")))
}

/// The policy state after a write: `block` and `ask_first` are restrictions,
/// and `allow` or no policy lifts one.
pub(super) fn policy_entry(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    action_selector: &str,
    policy: Option<(&str, Option<i64>)>,
) -> rusqlite::Result<Entry> {
    Ok(Entry::Policy {
        subject: PolicySubject {
            principal: principal.into(),
            connection_id: connection_id.into(),
            connection_created_at_ms: conn
                .query_row(
                    POLICY_CONNECTION_CREATED,
                    (principal, connection_id),
                    |row| row.get(0),
                )
                .optional()?,
            action_selector: action_selector.into(),
        },
        restriction: policy
            .filter(|(effect, _)| *effect != "allow")
            .map(|(effect, expires_at)| PolicyRestriction {
                effect: effect.into(),
                expires_at,
            }),
        at_ms: now_ms(),
    })
}

/// Lift the policies that were set before this connection existed. They go
/// with the connection, and no entry names it, so they would otherwise come
/// back for the next connection under this id.
pub(super) fn policies_set_before_connection(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
) -> rusqlite::Result<Vec<Entry>> {
    let at_ms = now_ms();
    conn.prepare(
        "SELECT action_selector FROM policies
         WHERE principal=?1 AND connection_id=?2 AND effect<>'allow' ORDER BY action_selector",
    )?
    .query_map((principal, connection_id), |row| {
        Ok(Entry::Policy {
            subject: PolicySubject {
                principal: principal.into(),
                connection_id: connection_id.into(),
                connection_created_at_ms: None,
                action_selector: row.get(0)?,
            },
            restriction: None,
            at_ms,
        })
    })?
    .collect()
}

/// One deny rule by id, or every live one.
pub(super) fn deny_rule_entries(
    conn: &Connection,
    rule_id: Option<&str>,
    in_force: bool,
) -> rusqlite::Result<Vec<Entry>> {
    let at_ms = now_ms();
    conn.prepare(
        "SELECT r.owner,r.connection_id,c.created_at_ms,r.action,r.holder_kind,r.holder_id,
                r.kind,r.scope,r.value,r.rule_id,r.made_by,r.created_at_ms
         FROM target_rules r JOIN connections c
           ON c.principal=r.owner AND c.connection_id=r.connection_id
         WHERE r.effect='deny' AND CASE WHEN ?1 IS NULL THEN r.revoked_at_ms IS NULL
                                        ELSE r.rule_id=?1 END
         ORDER BY r.rule_id",
    )?
    .query_map([rule_id], |row| {
        let rule = TargetRestriction {
            rule_id: row.get(9)?,
            made_by: row.get(10)?,
            created_at_ms: row.get(11)?,
        };
        Ok(Entry::DenyRule {
            subject: TargetSubject {
                owner: row.get(0)?,
                connection_id: row.get(1)?,
                connection_created_at_ms: row.get(2)?,
                action: row.get(3)?,
                holder_kind: row.get(4)?,
                holder_id: row.get(5)?,
                kind: row.get(6)?,
                scope: row.get(7)?,
                value: row.get(8)?,
            },
            restriction: in_force.then_some(rule),
            at_ms,
        })
    })?
    .collect()
}

/// Record that this rule was added or revoked. An allow rule isn't a
/// restriction and writes nothing here.
pub(super) fn record_deny_rule(
    conn: &Connection,
    path: Option<&Path>,
    rule_id: &str,
    in_force: bool,
) -> rusqlite::Result<()> {
    record(path, &deny_rule_entries(conn, Some(rule_id), in_force)?)
}

/// One blocking email rule by id, or every live one.
pub(super) fn email_block_entries(
    conn: &Connection,
    rule_id: Option<&str>,
    in_force: bool,
) -> rusqlite::Result<Vec<Entry>> {
    let at_ms = now_ms();
    conn.prepare(
        "SELECT r.owner,r.connection_id,c.created_at_ms,r.agent_id,r.credential_id,r.account_id,
                r.address,r.actions_json,r.recipient_kind,r.recipient_value,r.rule_id,r.created_at_ms
         FROM email_rules r JOIN connections c
           ON c.principal=r.owner AND c.connection_id=r.connection_id
         WHERE r.effect='block' AND CASE WHEN ?1 IS NULL THEN r.revoked_at_ms IS NULL
                                         ELSE r.rule_id=?1 END
         ORDER BY r.rule_id",
    )?
    .query_map([rule_id], |row| {
        let rule = EmailRestriction {
            rule_id: row.get(10)?,
            created_at_ms: row.get(11)?,
        };
        Ok(Entry::EmailBlock {
            subject: EmailSubject {
                owner: row.get(0)?,
                connection_id: row.get(1)?,
                connection_created_at_ms: row.get(2)?,
                agent_id: row.get(3)?,
                credential_id: row.get(4)?,
                account_id: row.get(5)?,
                address: row.get(6)?,
                actions: parse_json_column(&row.get::<_, String>(7)?)?,
                recipient_kind: row.get(8)?,
                recipient_value: row.get(9)?,
            },
            restriction: in_force.then_some(rule),
            at_ms,
        })
    })?
    .collect()
}

/// Record that this email rule was added or revoked. A rule that allows
/// sending isn't a restriction and writes nothing here.
pub(super) fn record_email_block(
    conn: &Connection,
    path: Option<&Path>,
    rule_id: &str,
    in_force: bool,
) -> rusqlite::Result<()> {
    record(path, &email_block_entries(conn, Some(rule_id), in_force)?)
}

/// Whether the last word about what this rule forbids is that it was lifted.
/// Only a restored store still holds such a rule.
pub(super) fn deny_rule_is_lifted(
    conn: &Connection,
    last: &LastWords,
    rule_id: &str,
) -> rusqlite::Result<bool> {
    let entries = deny_rule_entries(conn, Some(rule_id), true)?;
    Ok(entries.iter().any(|entry| {
        matches!(entry, Entry::DenyRule { subject, .. }
            if last.deny_rules.get(subject) == Some(&None))
    }))
}

/// The same for a blocking email rule.
pub(super) fn email_block_is_lifted(
    conn: &Connection,
    last: &LastWords,
    rule_id: &str,
) -> rusqlite::Result<bool> {
    let entries = email_block_entries(conn, Some(rule_id), true)?;
    Ok(entries.iter().any(|entry| {
        matches!(entry, Entry::EmailBlock { subject, .. }
            if last.email_blocks.get(subject) == Some(&None))
    }))
}

/// Order labels by how much they hold back. A tool that its service doesn't
/// describe is `unclassified` and runs like one that writes.
fn label_rank(label: &str) -> u8 {
    match label {
        "read" => 0,
        "destructive" => 2,
        _ => 1,
    }
}

/// The tool's label without the person's choice. Once they choose one, the
/// catalog row shows their label, so the service's is derived again from what
/// it said about the tool. `None` when the catalog doesn't have the tool.
fn own_label_rank(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    action: &str,
) -> rusqlite::Result<Option<u8>> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let row: Option<Row> = conn
        .query_row(
            "SELECT a.tool_label,a.tool_label_source,a.tool_annotations_json,m.manifest_json,i.package
             FROM catalog_actions a
             JOIN connections c ON c.principal=a.principal AND c.connection_id=a.connection_id
             LEFT JOIN app_manifests m ON m.principal=?4 AND m.key=c.app_key
             LEFT JOIN catalog_plugin_installs i
                ON c.principal=?5 AND i.connection_id=c.connection_id AND i.key=c.app_key
             WHERE a.principal=?1 AND a.connection_id=?2 AND a.name=?3",
            (
                principal,
                connection_id,
                action,
                CATALOG_PRINCIPAL,
                catalog_plugins::OWNER,
            ),
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    let Some((Some(label), source, annotations, manifest, package)) = row else {
        return Ok(None);
    };
    if source.as_deref() != Some("you") {
        return Ok(Some(label_rank(&label)));
    }
    let annotations = annotations
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or(Value::Null);
    let manifest = manifest.and_then(|json| serde_json::from_str::<AppManifest>(&json).ok());
    let reviewed = manifest.as_ref().and_then(|manifest| {
        manifest
            .actions_baseline
            .iter()
            .find(|baseline| baseline.name == action)
    });
    let only_tightens = package
        .as_deref()
        .is_some_and(catalog_plugins::is_from_another_publisher);
    let (_, label, _): (Risk, _, _) =
        crate::catalog::server_label(reviewed, &annotations, only_tightens);
    Ok(Some(label_rank(label)))
}

/// What a person's choices for one tool restrict. A label counts only when it
/// is stricter than the tool's own; any other label lifts an earlier one.
pub(super) fn tool_choice_entries(
    conn: &Connection,
    (principal, connection_id, action): (&str, &str, &str),
    off: Option<bool>,
    label: Option<&str>,
    set_by: &str,
) -> rusqlite::Result<Vec<Entry>> {
    let subject = ToolSubject {
        principal: principal.into(),
        connection_id: connection_id.into(),
        connection_created_at_ms: conn.query_row(
            "SELECT created_at_ms FROM connections WHERE principal=?1 AND connection_id=?2",
            (principal, connection_id),
            |row| row.get(0),
        )?,
        action: action.into(),
    };
    let at_ms = now_ms();
    let mut entries = Vec::new();
    if let Some(off) = off {
        entries.push(Entry::ToolOff {
            subject: subject.clone(),
            restriction: off.then(|| ToolOff {
                set_by: set_by.into(),
            }),
            at_ms,
        });
    }
    if let Some(label) = label {
        // For a tool the catalog doesn't have, only the strictest label is
        // sure to be stricter than its own.
        let own = own_label_rank(conn, principal, connection_id, action)?.unwrap_or(1);
        entries.push(Entry::ToolLabel {
            subject,
            restriction: (label_rank(label) > own).then(|| ToolLabel {
                label: label.into(),
                set_by: set_by.into(),
            }),
            at_ms,
        });
    }
    Ok(entries)
}

/// The entry for a label that Plexus dropped because the service changed the
/// tool into something stricter than the person's label.
pub(super) fn dropped_label_entry(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    action: &str,
) -> rusqlite::Result<Entry> {
    Ok(Entry::ToolLabel {
        subject: ToolSubject {
            principal: principal.into(),
            connection_id: connection_id.into(),
            connection_created_at_ms: conn.query_row(
                "SELECT created_at_ms FROM connections WHERE principal=?1 AND connection_id=?2",
                (principal, connection_id),
                |row| row.get(0),
            )?,
            action: action.into(),
        },
        restriction: None,
        at_ms: now_ms(),
    })
}

/// One restriction the journal has in force and the store lacks.
enum Missing<'a> {
    Policy {
        subject: &'a PolicySubject,
        /// The row for this selector that has to change, when there is one.
        policy_id: Option<String>,
        effect: &'static str,
        expires_at: Option<i64>,
    },
    DenyRule(&'a TargetSubject, &'a TargetRestriction),
    EmailBlock(&'a EmailSubject, &'a EmailRestriction),
    ToolOff(&'a ToolSubject, &'a ToolOff),
    ToolLabel(&'a ToolSubject, &'a ToolLabel),
}

/// Put back every recorded restriction the store lacks, then record the ones
/// in the store that the journal has never heard of: those from before the
/// journal existed, and those an older program version wrote after a rollback.
/// Returns without writing when the two agree, because opening a copied store
/// must not take the writer role for nothing.
pub(super) fn restore(
    store: &SqliteStore,
    path: &Path,
    last: &LastWords,
) -> Result<(), StoreError> {
    let now = now_ms();
    let missing = store.with_read(|conn| missing(conn, last, now))?;
    if !missing.is_empty() {
        store.with_conn_fenced(|tx| missing.iter().try_for_each(|item| item.put_back(tx, now)))?;
        tracing::info!(
            target: "governance",
            restriction_count = missing.len(),
            "put back restrictions that the database lacked but the journal beside it had in force"
        );
    }
    let unrecorded = store.with_read(|conn| unrecorded(conn, last, now))?;
    journal::append(path, &unrecorded).map_err(|error| StoreError::Backend(error.to_string()))
}

fn missing<'a>(
    conn: &Connection,
    last: &'a LastWords,
    now: i64,
) -> rusqlite::Result<Vec<Missing<'a>>> {
    let mut missing = Vec::new();
    for (subject, set) in in_force(&last.policies) {
        missing.extend(missing_policy(conn, subject, set, now)?);
    }
    for (subject, rule) in in_force(&last.deny_rules) {
        // The same rule may be in force under another id. A revoked row with
        // this id can only come from a program version that didn't write to
        // this journal, and it says that the person lifted the rule.
        let applies: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM connections
                 WHERE principal=?1 AND connection_id=?2 AND created_at_ms=?3)
             AND NOT EXISTS(SELECT 1 FROM target_rules WHERE rule_id=?4 OR (
                 owner=?1 AND connection_id=?2 AND action=?5 AND holder_kind=?6 AND holder_id IS ?7
                 AND kind IS ?8 AND scope IS ?9 AND value IS ?10
                 AND effect='deny' AND revoked_at_ms IS NULL))",
            params![
                subject.owner,
                subject.connection_id,
                subject.connection_created_at_ms,
                rule.rule_id,
                subject.action,
                subject.holder_kind,
                subject.holder_id,
                subject.kind,
                subject.scope,
                subject.value
            ],
            |row| row.get(0),
        )?;
        if applies {
            missing.push(Missing::DenyRule(subject, rule));
        }
    }
    for (subject, rule) in in_force(&last.email_blocks) {
        let applies: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM connections
                 WHERE principal=?1 AND connection_id=?2 AND created_at_ms=?3)
             AND NOT EXISTS(SELECT 1 FROM email_rules WHERE rule_id=?4 OR (
                 owner=?1 AND connection_id=?2 AND agent_id=?5 AND credential_id=?6
                 AND account_id=?7 AND address=?8 AND actions_json=?9 AND recipient_kind=?10
                 AND recipient_value IS ?11 AND effect='block' AND revoked_at_ms IS NULL))",
            params![
                subject.owner,
                subject.connection_id,
                subject.connection_created_at_ms,
                rule.rule_id,
                subject.agent_id,
                subject.credential_id,
                subject.account_id,
                subject.address,
                action_list(subject)?,
                subject.recipient_kind,
                subject.recipient_value
            ],
            |row| row.get(0),
        )?;
        if applies {
            missing.push(Missing::EmailBlock(subject, rule));
        }
    }
    for (subject, set) in in_force(&last.tools_off) {
        if stored_choice(conn, subject)?.is_some_and(|(off, _, _)| !off) {
            missing.push(Missing::ToolOff(subject, set));
        }
    }
    for (subject, set) in in_force(&last.tool_labels) {
        let Some((_, chosen, own)) = stored_choice(conn, subject)? else {
            continue;
        };
        if chosen
            .or(own)
            .is_none_or(|label| label_rank(&label) < label_rank(&set.label))
        {
            missing.push(Missing::ToolLabel(subject, set));
        }
    }
    Ok(missing)
}

fn in_force<K, V>(
    last: &std::collections::BTreeMap<K, Option<V>>,
) -> impl Iterator<Item = (&K, &V)> {
    last.iter()
        .filter_map(|(subject, set)| set.as_ref().map(|set| (subject, set)))
}

fn missing_policy<'a>(
    conn: &Connection,
    subject: &'a PolicySubject,
    set: &PolicyRestriction,
    now: i64,
) -> rusqlite::Result<Option<Missing<'a>>> {
    let live = |expires_at: Option<i64>| expires_at.is_none_or(|end| end > now);
    let created_at_ms: Option<i64> = conn
        .query_row(
            POLICY_CONNECTION_CREATED,
            (&subject.principal, &subject.connection_id),
            |row| row.get(0),
        )
        .optional()?;
    if !live(set.expires_at) || created_at_ms != subject.connection_created_at_ms {
        return Ok(None);
    }
    let stored = |selector: &str| {
        grants_store::policy_for_selector_on_conn(
            conn,
            &subject.principal,
            &subject.connection_id,
            selector,
        )
    };
    let exact = stored(&subject.action_selector)?;
    let mut effect = PolicyEffect::of(&set.effect);
    let mut expires_at = set.expires_at;
    match exact.as_ref().filter(|row| live(row.expires_at)) {
        Some(row) if row.effect != "allow" => {
            // One row holds both restrictions, so it takes the stricter effect
            // and the later end of the two.
            effect = effect.max(PolicyEffect::of(&row.effect));
            expires_at = expires_at.zip(row.expires_at).map(|(a, b)| a.max(b));
            if effect.as_str() == row.effect && expires_at == row.expires_at {
                return Ok(None);
            }
        }
        Some(_) => {}
        // Without a row for this action, the one for every action decides.
        // The new row takes over from it and must not hold back less.
        None => {
            if let Some(all) = stored("*")?.filter(|row| live(row.expires_at)) {
                effect = effect.max(PolicyEffect::of(&all.effect));
            }
        }
    }
    Ok(Some(Missing::Policy {
        subject,
        policy_id: exact.map(|row| row.policy_id),
        effect: effect.as_str(),
        expires_at,
    }))
}

/// Whether the tool is off, the person's label for it, and the label the
/// catalog shows. `None` when the store has another connection under this id,
/// or none.
#[allow(clippy::type_complexity)]
fn stored_choice(
    conn: &Connection,
    subject: &ToolSubject,
) -> rusqlite::Result<Option<(bool, Option<String>, Option<String>)>> {
    conn.query_row(
        "SELECT COALESCE(t.off,0),t.label_override,a.tool_label FROM connections c
         LEFT JOIN connection_tool_choices t
           ON t.principal=c.principal AND t.connection_id=c.connection_id AND t.action=?4
         LEFT JOIN catalog_actions a
           ON a.principal=c.principal AND a.connection_id=c.connection_id AND a.name=?4
         WHERE c.principal=?1 AND c.connection_id=?2 AND c.created_at_ms=?3",
        (
            &subject.principal,
            &subject.connection_id,
            subject.connection_created_at_ms,
            &subject.action,
        ),
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()
}

fn action_list(subject: &EmailSubject) -> rusqlite::Result<String> {
    serde_json::to_string(&subject.actions)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
}

impl Missing<'_> {
    fn put_back(&self, tx: &Connection, now: i64) -> rusqlite::Result<()> {
        match self {
            Self::Policy {
                subject,
                policy_id: Some(policy_id),
                effect,
                expires_at,
            } => {
                tx.execute(
                    "UPDATE policies SET effect=?3,expires_at=?4,generation=generation+1,updated_at_ms=?5
                     WHERE principal=?1 AND policy_id=?2",
                    params![subject.principal, policy_id, effect, expires_at, now],
                )?;
            }
            Self::Policy {
                subject,
                policy_id: None,
                effect,
                expires_at,
            } => insert_policy_on_conn(
                tx,
                &PolicyInput {
                    policy_id: new_id("policy"),
                    principal: subject.principal.clone(),
                    connection_id: subject.connection_id.clone(),
                    action_selector: subject.action_selector.clone(),
                    effect: (*effect).into(),
                    expires_at: *expires_at,
                },
            )?,
            Self::DenyRule(subject, rule) => {
                tx.execute(
                    "INSERT INTO target_rules (rule_id,owner,connection_id,action,holder_kind,holder_id,
                        kind,scope,value,effect,made_by,created_at_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'deny',?10,?11)",
                    params![
                        rule.rule_id,
                        subject.owner,
                        subject.connection_id,
                        subject.action,
                        subject.holder_kind,
                        subject.holder_id,
                        subject.kind,
                        subject.scope,
                        subject.value,
                        rule.made_by,
                        rule.created_at_ms
                    ],
                )?;
                target_rules::fence_reservations(tx, &subject.owner, &subject.connection_id)?;
            }
            Self::EmailBlock(subject, rule) => {
                tx.execute(
                    "INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,address,
                        actions_json,recipient_kind,recipient_value,effect,rule_id,created_at_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'block',?10,?11)",
                    params![
                        subject.owner,
                        subject.connection_id,
                        subject.agent_id,
                        subject.credential_id,
                        subject.account_id,
                        subject.address,
                        action_list(subject)?,
                        subject.recipient_kind,
                        subject.recipient_value,
                        rule.rule_id,
                        rule.created_at_ms
                    ],
                )?;
                target_rules::fence_reservations(tx, &subject.owner, &subject.connection_id)?;
            }
            Self::ToolOff(subject, set) => catalog_store::write_tool_choice(
                tx,
                (&subject.principal, &subject.connection_id, &subject.action),
                Some(true),
                None,
                &set.set_by,
                now,
            )?,
            Self::ToolLabel(subject, set) => catalog_store::write_tool_choice(
                tx,
                (&subject.principal, &subject.connection_id, &subject.action),
                None,
                Some(&set.label),
                &set.set_by,
                now,
            )?,
        }
        Ok(())
    }
}

/// The restrictions in force in the store that no entry mentions. One whose
/// last entry is a lift stays unrecorded: a restored store may still have it,
/// but the person's last word is that it was lifted.
fn unrecorded(conn: &Connection, last: &LastWords, now: i64) -> rusqlite::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut query = conn.prepare(
        "SELECT policy_id,generation,principal,connection_id,action_selector,effect,expires_at
         FROM policies WHERE effect<>'allow' AND (expires_at IS NULL OR expires_at>?1)
         ORDER BY principal,connection_id,action_selector",
    )?;
    let mut rows = query.query([now])?;
    while let Some(row) = rows.next()? {
        if !is_import_default(&row.get::<_, String>(0)?, row.get(1)?) {
            let effect: String = row.get(5)?;
            entries.push(policy_entry(
                conn,
                &row.get::<_, String>(2)?,
                &row.get::<_, String>(3)?,
                &row.get::<_, String>(4)?,
                Some((&effect, row.get(6)?)),
            )?);
        }
    }
    entries.extend(deny_rule_entries(conn, None, true)?);
    entries.extend(email_block_entries(conn, None, true)?);
    let mut query = conn.prepare(
        "SELECT principal,connection_id,action,off,label_override,set_by
         FROM connection_tool_choices WHERE off=1 OR label_override IS NOT NULL
         ORDER BY principal,connection_id,action",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let (principal, connection): (String, String) = (row.get(0)?, row.get(1)?);
        let action: String = row.get(2)?;
        let label: Option<String> = row.get(4)?;
        entries.extend(tool_choice_entries(
            conn,
            (&principal, &connection, &action),
            row.get::<_, bool>(3)?.then_some(true),
            label.as_deref(),
            &row.get::<_, String>(5)?,
        )?);
    }
    entries.retain(|entry| {
        journal::valid(entry)
            && match entry {
                Entry::Policy { subject, .. } => !last.policies.contains_key(subject),
                Entry::DenyRule { subject, .. } => !last.deny_rules.contains_key(subject),
                Entry::EmailBlock { subject, .. } => !last.email_blocks.contains_key(subject),
                Entry::ToolOff { subject, .. } => !last.tools_off.contains_key(subject),
                Entry::ToolLabel {
                    subject,
                    restriction,
                    ..
                } => restriction.is_some() && !last.tool_labels.contains_key(subject),
            }
    });
    Ok(entries)
}
