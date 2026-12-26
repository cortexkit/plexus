//! What stays on this computer when it moves from one group directly to another.
//!
//! The records of the old group end with it. A person who joins the hub of another computer
//! doesn't mean to take anything away from their Fonsos, so what counted here until then goes on
//! counting on this computer. It isn't so when the computer belonged to no group in between:
//! then it may be somebody else's now.

use super::*;
use crate::fleet_guard::unasked::What;
use crate::storage::catalog_plugins::{keep_shared_access_on_conn, OWNER};
use crate::storage::email_rules;
use crate::storage::fleet_allows::SharedAllow;
use crate::storage::target_rules::{
    self, AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    GROUP_LEFT_REASON, PLEXUS_ACTOR,
};

impl PlexusStore {
    /// Whether [`FleetMoment::sign_ins`] is needed for a step that finds `next` as the group:
    /// this computer moves there directly, and a shared permission for email counts here.
    pub fn fleet_move_needs_sign_ins(&self, next: Option<&str>) -> Result<bool, StoreError> {
        let Some(next) = next else {
            return Ok(false);
        };
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_guard WHERE fleet_id<>?1)
                    AND EXISTS(SELECT 1 FROM fleet_allows WHERE account IS NOT NULL)",
                [next],
                |row| row.get(0),
            )
        })
    }

    /// Turn what the records of the old group allow here into permissions of this computer. It
    /// has to run before the step for the new group is applied, which ends those records.
    pub(in crate::storage) fn keep_after_move_on_conn(
        &self,
        conn: &Connection,
        rules: &PluginRules,
        moment: FleetMoment<'_>,
    ) -> rusqlite::Result<()> {
        keep_shared_access_on_conn(conn)?;
        for (connection, allow) in eligible_local_rules(conn, rules)? {
            let unasked = &allow.unasked;
            let kept = match &unasked.what {
                What::Tool(tool) => {
                    let rule = NewTargetRule {
                        holder: RuleHolder::Agent(unasked.agent_id.clone()),
                        action: tool.clone(),
                        target: RuleTarget::Action,
                        effect: RuleEffect::Allow,
                        made_by: RuleOrigin::App,
                    };
                    let added = target_rules::add_target_rule_because(
                        conn,
                        OWNER,
                        &connection,
                        &rule,
                        moment.now_ms,
                        PLEXUS_ACTOR,
                        GROUP_LEFT_REASON,
                    )?;
                    matches!(
                        added,
                        AddRuleOutcome::Applied(_) | AddRuleOutcome::Unchanged(_)
                    )
                }
                What::Email { account, to } => email_rules::keep_shared_on_conn(
                    conn,
                    (&connection, account),
                    &unasked.agent_id,
                    to,
                    moment.sign_ins,
                )?,
            };
            if !kept {
                tracing::warn!(
                    target: "governance",
                    grant_id = %allow.grant_id,
                    connection_id = %connection,
                    "an \"Always allow\" of the group that this computer left can't be kept; the Fonso asks again"
                );
            }
        }
        Ok(())
    }
}

fn eligible_local_rules(
    conn: &Connection,
    rules: &PluginRules,
) -> rusqlite::Result<Vec<(String, SharedAllow)>> {
    let connections = fleet_allows::connections_on_conn(conn)?;
    Ok(fleet_allows::permissions_on_conn(conn)?
        .into_iter()
        .filter_map(|allow| {
            let package = &allow.unasked.package;
            let connection = connections.get(package)?;
            // A stored permission may describe an earlier version of the tool.
            rules
                .installed
                .get(package)?
                .still_fits(&allow.unasked)
                .then(|| (connection.clone(), allow))
        })
        .collect())
}

/// Preview the new tool rules when restoring onto a computer in a different group.
pub(in crate::storage) fn count_new_local_tools(
    conn: &Connection,
    rules: &PluginRules,
) -> rusqlite::Result<u64> {
    let mut count = 0;
    for (connection, allow) in eligible_local_rules(conn, rules)? {
        let What::Tool(tool) = &allow.unasked.what else {
            continue;
        };
        if tool.is_empty()
            || allow.unasked.agent_id.is_empty()
            || target_rules::destructive_tool_allow_forbidden_on(conn, OWNER, &connection, tool)?
        {
            continue;
        }
        let already_local: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM target_rules WHERE owner=?1 AND connection_id=?2 AND action=?3
               AND holder_kind='agent' AND holder_id=?4 AND kind IS NULL AND effect='allow'
               AND revoked_at_ms IS NULL)",
            (OWNER, &connection, tool, &allow.unasked.agent_id), |row| row.get(0),
        )?;
        count += u64::from(!already_local);
    }
    Ok(count)
}
