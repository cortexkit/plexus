use rusqlite::{Connection, Transaction};

use super::target_rules::{
    add_target_rule_on_conn, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use crate::manifest::TargetKind;
use crate::targets::TargetScope;

pub(crate) fn has_allowlist(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='recipient_allowlist')",
        [],
        |r| r.get(0),
    )
}

pub(super) fn finish_open_upgrade(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    if !has_allowlist(tx)? {
        return Ok(());
    }
    convert_rules(tx, tx)?;
    tx.execute_batch(
        "INSERT INTO upgrade_card_withdrawals (request_id)
             SELECT DISTINCT request_id FROM action_requests WHERE elicitation_id IS NOT NULL
               AND (status='pending' OR (status='approved' AND claimed_request_id IS NULL));
         UPDATE action_requests SET status='expired'
             WHERE status='pending' OR (status='approved' AND claimed_request_id IS NULL);",
    )?;
    retire_paired_cards(tx)?;
    // The table is the completion marker, not the SQL migration ledger. If
    // conversion rolls back, the next open can retry even at the new version.
    tx.execute_batch("DROP TABLE recipient_allowlist")
}

pub(crate) fn retire_paired_cards(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE federated_card_records SET state='retired' WHERE state='pending'",
        [],
    )?;
    Ok(())
}

/// Read from the legacy table, which is on the other connection during import.
/// The destination transaction already has every connection the rules may use.
pub(crate) fn convert_rules(source: &Connection, dest: &Transaction<'_>) -> rusqlite::Result<()> {
    let has_owner: bool = source.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('recipient_allowlist') WHERE name='principal')",
        [],
        |r| r.get(0),
    )?;
    let mut statement = source.prepare(if has_owner {
        "SELECT principal, connection_id, agent_id, recipient FROM recipient_allowlist WHERE principal IS NOT NULL"
    } else {
        // Older lists had no owner: copy their entries to each owner of the
        // connection id, as the schema upgrade did when it added ownership.
        "SELECT c.principal, r.connection_id, r.agent_id, r.recipient
         FROM recipient_allowlist r JOIN connections c ON c.connection_id=r.connection_id"
    })?;
    let mut rows = statement.query([])?;
    let now = super::now_ms();
    while let Some(row) = rows.next()? {
        let owner: String = row.get(0)?;
        let connection: String = row.get(1)?;
        let agent: Option<String> = row.get(2)?;
        let recipient: String = row.get(3)?;
        let Some(value) = TargetKind::Email.normalize(&recipient) else {
            dest.execute(
                "INSERT INTO audit_journal (principal,actor,acting_principal,connection_id,agent_id,action,risk,severity,decision,reason_code,gate,ts)
                 VALUES (?1,'direct','direct',?2,?3,'rule_add','write','S1','deny','legacy_recipient_unparseable','ceremony',?4)",
                rusqlite::params![owner, connection, agent, now],
            )?;
            continue;
        };
        // The regular insert merges equal live rules, checks the connection's
        // owner, and invalidates outstanding reservations when it adds a rule.
        add_target_rule_on_conn(
            dest,
            &owner,
            &connection,
            &NewTargetRule {
                holder: agent.map_or(RuleHolder::Module, RuleHolder::Agent),
                action: "*".into(),
                target: RuleTarget::Target {
                    kind: TargetKind::Email,
                    scope: TargetScope::Exact,
                    value,
                },
                effect: RuleEffect::Allow,
                made_by: RuleOrigin::Migration,
            },
            now,
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) const LEGACY_TABLE_FOR_TEST: &str = "CREATE TABLE IF NOT EXISTS recipient_allowlist (
    principal TEXT, connection_id TEXT NOT NULL, agent_id TEXT, recipient TEXT NOT NULL
);";
