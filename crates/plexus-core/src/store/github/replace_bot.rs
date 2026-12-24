//! What an import does differently when it replaces a Fonso's bot: it takes the
//! old bot away and keeps what the person had restricted. The caller has proved
//! that the old GitHub App is gone. Everything here runs inside the import's
//! transaction, so nobody sees the Fonso with two bots or with none.

use super::agent_move::{self, BotKey, MOVE_ACTOR};
use super::{GithubHandle, PlexusStore};
use crate::grant_journal;
use crate::storage::target_rules::{
    add_target_rule_on_conn_as, live_rules_on_conn, AddRuleOutcome, RevokeReason, RuleEffect,
    TargetRule,
};
use crate::storage::{catalog_store, default_github, now_ms, AuditActor};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

/// Who revokes the old bot's grants. A revocation by anyone else, except by a
/// move, was the person's.
const ACTOR: &str = "reserved:plexus";

const PLEXUS: AuditActor<'static> = AuditActor {
    kind: "plexus",
    principal: ACTOR,
};

/// Another writer changed the Fonso's bot since the caller looked at it.
pub(super) const CHANGED: &str = "bot_changed";
/// A request of the old bot is on its way to GitHub.
pub(super) const IN_FLIGHT: &str = "write_in_flight";

/// The module permissions that every import mints by itself, by module and kind.
const MODULE_GRANTS: [(&str, &str); 4] = [
    (crate::github::AFT_PRINCIPAL, "invoke"),
    (crate::github::PREFRONTAL_PRINCIPAL, "invoke"),
    ("direct", "poll"),
    (default_github::BASAL, "invoke"),
];

struct Rule {
    principal: String,
    selector: String,
    effect: String,
    expires_at: Option<i64>,
    generation: i64,
}

/// What the person restricted on the old bot.
pub(super) struct Restrictions {
    rules: Vec<Rule>,
    /// The single actions that a lasting allow of the Fonso names. Such an
    /// allow counted more than a rule for all actions.
    allowed_actions: Vec<String>,
    denies: Vec<TargetRule>,
    actions_off: Vec<String>,
    modules_off: Vec<(&'static str, &'static str)>,
}

fn strings(
    conn: &Connection,
    sql: &str,
    values: impl rusqlite::Params,
) -> rusqlite::Result<Vec<String>> {
    conn.prepare(sql)?
        .query_map(values, |row| row.get(0))?
        .collect()
}

/// Whether the person revoked the permission that an import gave this module.
fn module_off(
    conn: &Connection,
    (owner, connection): (&str, &str),
    (module, kind): (&str, &str),
) -> rusqlite::Result<bool> {
    let held: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM grants WHERE principal=?1 AND connection_id=?2
           AND grantee_principal=?3 AND authority_kind=?4 AND agent_id IS NULL)",
        params![owner, connection, module, kind],
        |row| row.get(0),
    )?;
    if held {
        return Ok(false);
    }
    let last: Option<(String, bool)> = conn
        .query_row(
            "SELECT revoked_by, EXISTS(SELECT 1 FROM grant_revocations other
                 WHERE other.principal=r.principal AND other.connection_id=r.connection_id
                   AND other.revoked_at_ms=r.revoked_at_ms AND other.grant_id<>r.grant_id)
             FROM grant_revocations r WHERE principal=?1 AND connection_id=?2
               AND grantee_principal=?3 AND authority_kind=?4 AND agent_id IS NULL
             ORDER BY revoked_at_ms DESC, rowid DESC LIMIT 1",
            params![owner, connection, module, kind],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match last {
        // Removing a bot revokes all its grants at one time. After a restore
        // the journal replay names the owner for them, so the time decides.
        Some((_, true)) => Ok(false),
        Some((actor, false)) => Ok(actor != MOVE_ACTOR && actor != ACTOR),
        // A bot that arrived from another computer brings only a note that the
        // person had revoked this one there.
        None if module == default_github::BASAL => {
            default_github::handle_default_revoked(conn, owner, connection)
        }
        None => Ok(false),
    }
}

impl Restrictions {
    fn read(conn: &Transaction<'_>, old: &GithubHandle) -> rusqlite::Result<Self> {
        let (owner, connection) = (
            old.connection_principal.as_str(),
            old.connection_id.as_str(),
        );
        let now = now_ms();
        // The import's own rules aren't the person's. A rule that a later
        // allow without an end replaced isn't in force any more.
        let rules = conn
            .prepare(
                "SELECT principal,action_selector,effect,expires_at,generation FROM policies p
                 WHERE connection_id=?1 AND principal IN (?2,?3) AND effect IN ('block','ask_first')
                   AND (expires_at IS NULL OR expires_at>?4)
                   AND policy_id NOT GLOB 'github-import:*'
                   AND NOT EXISTS (SELECT 1 FROM policies later WHERE later.principal=p.principal
                       AND later.connection_id=p.connection_id
                       AND later.action_selector=p.action_selector
                       AND later.effect='allow' AND later.expires_at IS NULL
                       AND later.generation>p.generation)
                 ORDER BY principal,action_selector,generation,policy_id",
            )?
            .query_map(params![connection, owner, old.agent_id, now], |row| {
                Ok(Rule {
                    principal: row.get(0)?,
                    selector: row.get(1)?,
                    effect: row.get(2)?,
                    expires_at: row.get(3)?,
                    generation: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let allowed_actions = strings(
            conn,
            "SELECT action_selector FROM policies WHERE connection_id=?1 AND principal=?2
               AND effect='allow' AND expires_at IS NULL",
            params![connection, old.agent_id],
        )?;
        let actions_off = strings(
            conn,
            "SELECT name FROM catalog_actions WHERE principal=?1 AND connection_id=?2
               AND status='disabled' ORDER BY name",
            params![owner, connection],
        )?;
        let mut denies = live_rules_on_conn(conn, owner, Some(connection), None)?;
        denies.retain(|rule| rule.rule.effect == RuleEffect::Deny);
        let mut modules_off = Vec::new();
        for pair in MODULE_GRANTS {
            if module_off(conn, (owner, connection), pair)? {
                modules_off.push(pair);
            }
        }
        Ok(Self {
            rules,
            allowed_actions,
            denies,
            actions_off,
            modules_off,
        })
    }

    /// Put them on the new bot, whose rows the import has just written. Returns
    /// how many rules, and the actions and module permissions that stay off.
    pub(super) fn apply(
        &self,
        store: &PlexusStore,
        tx: &Transaction<'_>,
        old: &GithubHandle,
        new: &GithubHandle,
        id: &str,
    ) -> rusqlite::Result<String> {
        let (owner, connection) = (
            new.connection_principal.as_str(),
            new.connection_id.as_str(),
        );
        let now = now_ms();
        let mut count = 0;
        let mut insert = |rule: &Rule, selector: &str| {
            count += 1;
            tx.execute(
                "INSERT INTO policies (policy_id,principal,connection_id,action_selector,effect,
                    expires_at,generation,updated_at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    format!("github-carried:{id}:{count}"),
                    rule.principal,
                    connection,
                    selector,
                    rule.effect,
                    rule.expires_at,
                    rule.generation,
                    now
                ],
            )
        };
        for rule in &self.rules {
            insert(rule, &rule.selector)?;
            if rule.selector != "*" || rule.principal != new.agent_id {
                continue;
            }
            // The vault's cards allow single actions, and such a rule counts
            // more than one for all actions. So write the restriction for every
            // action that no rule of the old bot treated by name.
            for action in strings(
                tx,
                "SELECT name FROM catalog_actions WHERE principal=?1 AND connection_id=?2 ORDER BY name",
                params![owner, connection],
            )? {
                let named = self
                    .rules
                    .iter()
                    .any(|other| other.principal == rule.principal && other.selector == action);
                if !named && !self.allowed_actions.contains(&action) {
                    insert(rule, &action)?;
                }
            }
        }
        // With the same slug these rules are on this connection already.
        if old.connection_id != new.connection_id {
            for deny in &self.denies {
                match add_target_rule_on_conn_as(tx, owner, connection, &deny.rule, now, PLEXUS)? {
                    AddRuleOutcome::Applied(_) | AddRuleOutcome::Unchanged(_) => {}
                    // Better no new bot than one that may do more.
                    _ => return Err(rusqlite::Error::InvalidQuery),
                }
            }
            revoke_rules(store, tx, old, RuleEffect::Deny)?;
        }
        for action in &self.actions_off {
            catalog_store::disable_catalog_action_on_conn(tx, owner, connection, action, now)?;
        }
        let mut revoked_at_ms = now_ms();
        for (module, kind) in &self.modules_off {
            // Mint and revoke, so that the revocation is journaled and a
            // restart doesn't seed the permission again. The next replacement
            // has to read it as the person's: the actor is the owner, and no
            // other grant of this connection has the same time.
            for grant_id in strings(
                tx,
                "SELECT grant_id FROM grants WHERE principal=?1 AND connection_id=?2
                   AND grantee_principal=?3 AND authority_kind=?4 AND agent_id IS NULL",
                params![owner, connection, module, kind],
            )? {
                revoked_at_ms += 1;
                grant_journal::revoke_on_conn(
                    tx,
                    store.grant_journal.as_deref(),
                    &grant_journal::Revocation {
                        principal: owner.into(),
                        grant_id,
                        revoked_at_ms,
                    },
                    owner,
                )?;
            }
        }
        let listed = |names: Vec<String>| match names.is_empty() {
            true => "none".to_owned(),
            false => names.join(", "),
        };
        Ok(format!(
            "carried rules: {}; actions kept off: {}; module permissions kept revoked: {}",
            self.rules.len() + self.denies.len(),
            listed(self.actions_off.clone()),
            listed(
                self.modules_off
                    .iter()
                    .map(|(module, kind)| format!("{module} {kind}"))
                    .collect()
            )
        ))
    }
}

/// Why `old` can't make way for `new` now. Asked before anything is removed:
/// the revocation journal is a file, and no rollback takes a line out of it.
pub(super) fn obstacle(
    tx: &Transaction<'_>,
    old: &GithubHandle,
    new: &GithubHandle,
) -> rusqlite::Result<Option<&'static str>> {
    let unchanged: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_app_handle WHERE app_handle_id=?1 AND agent_id=?2
           AND app_id=?3 AND connection_principal=?4 AND connection_id=?5)",
        params![
            old.app_handle_id,
            new.agent_id,
            old.app_id,
            old.connection_principal,
            old.connection_id
        ],
        |row| row.get(0),
    )?;
    if !unchanged {
        return Ok(Some(CHANGED));
    }
    // Only another bot's handle counts. A connection without a bot was left by
    // one that is gone, and the new bot may take it over.
    let taken: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_app_handle WHERE app_handle_id<>?1
           AND (app_handle_id=?2 OR credential_reference=?3
             OR (connection_principal=?4 AND connection_id=?5)))",
        params![
            old.app_handle_id,
            new.app_handle_id,
            new.credential_reference,
            new.connection_principal,
            new.connection_id
        ],
        |row| row.get(0),
    )?;
    Ok(taken.then_some("handle_import_conflict"))
}

/// End the rules with this effect that are stored for the bot's connection.
fn revoke_rules(
    store: &PlexusStore,
    tx: &Transaction<'_>,
    bot: &GithubHandle,
    effect: RuleEffect,
) -> rusqlite::Result<()> {
    let owner = &bot.connection_principal;
    for rule in live_rules_on_conn(tx, owner, Some(&bot.connection_id), None)? {
        if rule.rule.effect == effect {
            store.revoke_target_rule_on(
                tx,
                owner,
                &rule.rule_id,
                PLEXUS,
                RevokeReason::Requested,
            )?;
        }
    }
    Ok(())
}

/// Take the old bot away and return what the new one has to keep.
pub(super) fn take_away(
    store: &PlexusStore,
    tx: &Transaction<'_>,
    old: &GithubHandle,
) -> rusqlite::Result<Restrictions> {
    let restrictions = Restrictions::read(tx, old)?;
    let (owner, connection) = (&old.connection_principal, &old.connection_id);
    agent_move::remove_bot(
        store,
        tx,
        &BotKey {
            handle: &old.app_handle_id,
            agent: &old.agent_id,
            owner,
            connection,
        },
        ACTOR,
    )?;
    // A new bot with the same name is not the one that arrived with a move.
    tx.execute(
        "UPDATE agent_moves SET app_handle_id=NULL WHERE step='activated' AND app_handle_id=?1",
        [&old.app_handle_id],
    )?;
    // The person's yes to a write of the old bot is not one for the new bot.
    tx.execute(
        "UPDATE action_requests SET status='denied' WHERE principal=?1 AND connection_id=?2
           AND status IN ('pending','approved')",
        params![owner, connection],
    )?;
    tx.execute(
        "UPDATE connections SET status='disabled',generation=generation+1,updated_at_ms=?3
         WHERE principal=?1 AND connection_id=?2",
        params![owner, connection, now_ms()],
    )?;
    tx.execute(
        "UPDATE reservations SET status='invalidated' WHERE principal=?1 AND connection_id=?2
           AND status='reserved'",
        params![owner, connection],
    )?;
    // Watches poll with the person's own GitHub key, and no action of a bot's
    // connection can be watched. A row that names this connection all the same
    // would fail forever. Retiring it also reaches the other computers.
    tx.execute(
        "UPDATE trigger_subscriptions SET status='retired',generation=generation+1
         WHERE principal=?1 AND connection_id=?2 AND status<>'retired'",
        params![owner, connection],
    )?;
    for table in ["github_bot_rate_limit", "github_bot_read_ledger"] {
        // GitHub counts requests per App.
        tx.execute(
            &format!("DELETE FROM {table} WHERE app_handle_id=?1"),
            [&old.app_handle_id],
        )?;
    }
    revoke_rules(store, tx, old, RuleEffect::Allow)?;
    Ok(restrictions)
}

/// Prepare the new bot's connection id when a removed bot had it before: the
/// one just taken away, or an earlier one with the same slug. Its rows go, and
/// the answer is a generation that nothing which knew that bot has seen. Cached
/// tokens and claimed writes name a generation, so they can't fit the new bot.
pub(super) fn reuse_connection(
    store: &PlexusStore,
    tx: &Transaction<'_>,
    old: &GithubHandle,
    old_handle_generation: i64,
    new: &GithubHandle,
) -> rusqlite::Result<Option<i64>> {
    let key = params![new.connection_principal, new.connection_id];
    let used: Option<i64> = tx
        .query_row(
            "SELECT generation FROM connections WHERE principal=?1 AND connection_id=?2",
            key,
            |row| row.get(0),
        )
        .optional()?;
    let Some(used) = used else { return Ok(None) };
    tx.execute(
        "DELETE FROM catalog_actions WHERE principal=?1 AND connection_id=?2",
        key,
    )?;
    tx.execute(
        "DELETE FROM policies WHERE connection_id=?1 AND principal IN (?2,?3)",
        params![new.connection_id, new.connection_principal, new.agent_id],
    )?;
    revoke_rules(store, tx, new, RuleEffect::Allow)?;
    Ok(Some(
        1 + used
            .max(old.credential_generation)
            .max(old_handle_generation),
    ))
}

/// The one audit row of a replacement.
pub(super) fn audit(
    tx: &Transaction<'_>,
    old: &GithubHandle,
    new: &GithubHandle,
    kept: &str,
) -> rusqlite::Result<()> {
    let app = |bot: &GithubHandle| format!("{} (App {})", bot.app_handle_id, bot.app_id);
    tx.execute(
        "INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,app_key,
            app_handle_id,agent_id,action,decision,reason_code,gate,args_redaction_summary,outcome)
         VALUES (?1,?2,?3,?4,?5,'github_rest',?6,?7,'replace_github_bot','allow',
            'github_app_replaced','vault_app_import',?8,'applied')",
        params![
            now_ms(),
            new.connection_principal,
            PLEXUS.kind,
            PLEXUS.principal,
            new.connection_id,
            new.app_handle_id,
            new.agent_id,
            format!("replaced {} with {}; {kept}", app(old), app(new)),
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
