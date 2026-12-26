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
    convert_rules(tx)?;
    tx.execute_batch(
        "INSERT INTO upgrade_card_withdrawals (request_id)
             SELECT DISTINCT request_id FROM action_requests WHERE elicitation_id IS NOT NULL
               AND (status='pending' OR (status='approved' AND claimed_request_id IS NULL));
         UPDATE action_requests SET status='expired'
             WHERE status='pending' OR (status='approved' AND claimed_request_id IS NULL);",
    )?;
    tx.execute(
        "UPDATE federated_card_records SET state='retired' WHERE state='pending'",
        [],
    )?;
    // The table is the completion marker, not the SQL migration ledger. If
    // conversion rolls back, the next open can retry even at the new version.
    tx.execute_batch("DROP TABLE recipient_allowlist")
}

fn convert_rules(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let mut statement = tx.prepare(
        "SELECT principal, connection_id, agent_id, recipient FROM recipient_allowlist WHERE principal IS NOT NULL",
    )?;
    let mut rows = statement.query([])?;
    let now = super::now_ms();
    while let Some(row) = rows.next()? {
        let owner: String = row.get(0)?;
        let connection: String = row.get(1)?;
        let agent: Option<String> = row.get(2)?;
        let recipient: String = row.get(3)?;
        let Some(value) = TargetKind::Email.normalize(&recipient) else {
            tx.execute(
                "INSERT INTO audit_journal (principal,actor,acting_principal,connection_id,agent_id,action,risk,severity,decision,reason_code,gate,ts)
                 VALUES (?1,'direct','direct',?2,?3,'rule_add','write','S1','deny','legacy_recipient_unparseable','ceremony',?4)",
                rusqlite::params![owner, connection, agent, now],
            )?;
            continue;
        };
        // The regular insert merges equal live rules, checks the connection's
        // owner, and invalidates outstanding reservations when it adds a rule.
        add_target_rule_on_conn(
            tx,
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
