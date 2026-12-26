use super::{GithubHandle, PlexusStore};
use crate::github::bot_permissions::{
    plan::{self, is_write, Source, StoreView, StoredGrant, StoredPolicy},
    AgentChange, ApplyPlan, CheckedGitHub, PermissionConflict,
};
use crate::grant_journal;
use crate::storage::{ceiling_store, now_ms, parse_json_column, PolicyInput};
use cortexkit_store::StoreError;
use rusqlite::{params, Connection};
use std::collections::BTreeSet;

fn plan(conn: &Connection, checked: &CheckedGitHub, now: i64) -> rusqlite::Result<ApplyPlan> {
    let view = read_view(conn)?;
    let mut plan = plan::derive(Source::Granted(checked, &view.bound_bots()), &view, now);
    hold_moves(conn, &mut plan)?;
    Ok(plan)
}

impl PlexusStore {
    pub fn bot_permissions_preview(
        &self,
        checked: &CheckedGitHub,
    ) -> Result<ApplyPlan, StoreError> {
        self.inner.with_read(|conn| {
            let mut plan = plan(conn, checked, now_ms())?;
            self.refuse_revoked_ids(conn, &mut plan)?;
            Ok(plan)
        })
    }

    /// Give the bots that the vault's view has bound what they lack here, and
    /// return what is left to do. The plan is made again in the write
    /// transaction, so that no concurrent change can invalidate it.
    pub fn apply_bot_permissions(&self, checked: &CheckedGitHub) -> Result<ApplyPlan, StoreError> {
        self.inner.with_overview_write(|conn| {
            let now = now_ms();
            let mut before = plan(conn, checked, now)?;
            if !before.has_eligible_agents() {
                return Ok(before);
            }
            self.refuse_revoked_ids(conn, &mut before)?;
            for row in before.agents.iter().filter(|row| row.target.is_some()) {
                apply_agent(conn, row, now)?;
            }
            let mut remaining = plan(conn, checked, now)?;
            self.refuse_revoked_ids(conn, &mut remaining)?;
            Ok(remaining)
        })
    }

    fn refuse_revoked_ids(&self, conn: &Connection, plan: &mut ApplyPlan) -> rusqlite::Result<()> {
        let candidates: BTreeSet<_> = plan
            .agents
            .iter()
            .filter_map(|row| {
                let grant = row.derived_grant.as_ref().filter(|grant| grant.insert)?;
                let target = row.target.as_ref()?;
                Some((target.principal.as_str(), grant.id.as_str()))
            })
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        let mut revoked = BTreeSet::new();
        if let Some(path) = &self.grant_journal {
            grant_journal::scan(path, |entry| {
                if candidates.contains(&(entry.principal.as_str(), entry.grant_id.as_str())) {
                    revoked.insert((entry.principal, entry.grant_id));
                }
                Ok(())
            })
            .map_err(refusal)?;
        }
        for row in &mut plan.agents {
            let Some(grant) = row.derived_grant.as_ref().filter(|grant| grant.insert) else {
                continue;
            };
            let Some(target) = &row.target else { continue };
            if revoked.contains(&(target.principal.clone(), grant.id.clone()))
                || conn.query_row("SELECT EXISTS(SELECT 1 FROM grant_revocations WHERE principal=?1 AND grant_id=?2)",
                    params![target.principal, grant.id], |row| row.get::<_, bool>(0))?
            {
                row.target = None;
                row.conflicts.push(PermissionConflict {
                    reason: "derived_grant_id_revoked", resource: None, handle: row.handle.clone(),
                });
            }
        }
        Ok(())
    }
}

/// The rows of a bot whose Fonso is moving belong to the move.
fn hold_moves(conn: &Connection, plan: &mut ApplyPlan) -> rusqlite::Result<()> {
    for row in plan.agents.iter_mut().filter(|row| row.target.is_some()) {
        if let Some(gate) = super::agent_move::bot_setup_gate(conn, &row.agent)? {
            row.held = Some(gate.code());
            row.target = None;
        }
    }
    Ok(())
}

fn refusal(message: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(message.into())
}

pub(in crate::storage) fn read_view(conn: &Connection) -> rusqlite::Result<StoreView> {
    let handles = conn.prepare("SELECT app_handle_id,agent_id,app_id,installation_id,credential_reference,
        credential_generation,status,proven_at,connection_principal,connection_id FROM github_app_handle ORDER BY app_handle_id")?
        .query_map([], |row| Ok(GithubHandle {
            app_handle_id: row.get(0)?, agent_id: row.get(1)?, app_id: row.get(2)?, installation_id: row.get(3)?,
            credential_reference: row.get(4)?, credential_generation: row.get(5)?, status: row.get(6)?,
            proven_at: row.get(7)?, connection_principal: row.get(8)?, connection_id: row.get(9)?,
        }))?.collect::<rusqlite::Result<_>>()?;
    let bindings = conn
        .prepare("SELECT repository,app_handle_id FROM github_repo_binding")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let grants = conn.prepare("SELECT g.principal,g.connection_id,g.grant_id,g.agent_id,g.action_selectors,g.expires_at
        FROM grants g WHERE g.agent_id IS NOT NULL AND g.authority_kind='invoke'
        AND (g.grant_id GLOB 'policy:github:*' OR EXISTS (SELECT 1 FROM github_app_handle h
            WHERE h.connection_principal=g.principal AND h.connection_id=g.connection_id AND h.agent_id=g.agent_id))
        ORDER BY g.principal,g.grant_id")?
        .query_map([], |row| Ok(StoredGrant {
            principal: row.get(0)?, connection: row.get(1)?, id: row.get(2)?, agent: row.get(3)?,
            selectors: parse_json_column(&row.get::<_, String>(4)?)?, expires_at: row.get(5)?,
        }))?.collect::<rusqlite::Result<_>>()?;
    let mut policies = std::collections::BTreeMap::new();
    let mut query = conn.prepare("SELECT p.principal,p.connection_id,p.action_selector,p.effect,p.expires_at
        FROM policies p JOIN github_app_handle h ON h.connection_id=p.connection_id AND h.agent_id=p.principal
        ORDER BY p.generation DESC,p.policy_id")?;
    let rows = query.query_map([], |row| {
        Ok((
            (row.get(0)?, row.get(1)?, row.get(2)?),
            StoredPolicy {
                effect: row.get(3)?,
                expires_at: row.get(4)?,
            },
        ))
    })?;
    for row in rows {
        let (key, policy) = row?;
        policies.entry(key).or_insert(policy);
    }
    Ok(StoreView {
        handles,
        bindings,
        grants,
        policies,
    })
}

fn apply_agent(conn: &Connection, row: &AgentChange, now: i64) -> rusqlite::Result<()> {
    let target = row.target.as_ref().expect("only apply eligible agents");
    let handle = row.handle.as_ref().expect("eligible agent has a handle");
    if let Some(grant) = &row.derived_grant {
        let ceiling = match crate::storage::grant_ceiling_on_conn(
            conn,
            &target.principal,
            &target.connection,
        )? {
            Ok(ceiling) => ceiling,
            Err(error) => return Err(refusal(format!("bot grant ceiling: {error:?}"))),
        };
        if !crate::manifest::Risk::Write.within(ceiling.risk) {
            return Err(refusal("bot grant requires a write connection ceiling"));
        }
        let additions: Vec<_> = grant
            .selectors
            .iter()
            .filter(|action| {
                !ceiling
                    .action_selectors
                    .iter()
                    .any(|selector| selector == "*" || selector == *action)
            })
            .cloned()
            .collect();
        ceiling_store::extend_connection_ceiling_on_conn(
            conn,
            &target.principal,
            &target.connection,
            &ceiling.action_selectors,
            &additions,
            now,
        )?;
        if grant.insert {
            let json = encode(&grant.selectors)?;
            conn.execute(
                "INSERT INTO grants (grant_id,principal,connection_id,grantee_principal,risk_ceiling,
                    action_selectors,authority_kind,expires_at,generation,created_at_ms,agent_id)
                 VALUES (?1,?2,?3,?4,'write',?5,'invoke',NULL,1,?6,?7)",
                params![grant.id, target.principal, target.connection, crate::github::AFT_PRINCIPAL, json, now, row.agent],
            )?;
        } else if !row.add_selectors.is_empty() {
            // Only more actions: the generation stays, because a receipt in
            // flight reads a changed one as a revocation.
            conn.execute(
                "UPDATE grants SET action_selectors=?3 WHERE principal=?1 AND grant_id=?2",
                params![target.principal, grant.id, encode(&grant.selectors)?],
            )?;
        }
    }
    for action in &row.allow_policies {
        crate::storage::insert_policy_on_conn(
            conn,
            &PolicyInput {
                policy_id: format!("policy:github:{}:{}:{action}", row.agent, target.connection),
                principal: row.agent.clone(),
                connection_id: target.connection.clone(),
                action_selector: action.clone(),
                effect: "allow".into(),
                expires_at: None,
            },
        )?;
    }
    extend_carrier_grant(conn, target, now)?;
    reconcile_owner_policies(conn, target, handle, now)
}

/// The writes that came after the first bots were imported. Such a bot's import
/// couldn't name them, and nobody gives them by hand, so the vault's permission
/// has to bring everything they need.
fn is_run_write(action: &str) -> bool {
    use crate::github::bot_action::{BotAction, Sent};
    BotAction::named(crate::github::facade::effects::vocabulary_kind(action))
        .is_some_and(|kind| kind.description().sent == Sent::Run)
}

/// Let AFT carry the workflow run requests of a bot that was imported before
/// they existed. A bot needs both its own grant and one of the module that
/// carries its requests, and the import wrote the second with the actions of
/// its time. Only a write grant that is still there grows: AFT's grant may have
/// been removed on purpose.
fn extend_carrier_grant(
    conn: &Connection,
    target: &plan::Target,
    now: i64,
) -> rusqlite::Result<()> {
    // With each write come the reads that must precede it, because AFT needs a
    // grant for those too.
    let wanted = crate::github::control::invoke_selectors(
        target
            .selectors
            .iter()
            .map(String::as_str)
            .filter(|action| is_run_write(action)),
    );
    if wanted.is_empty() {
        return Ok(());
    }
    let grants = conn
        .prepare(
            "SELECT grant_id,action_selectors FROM grants
             WHERE principal=?1 AND connection_id=?2 AND grantee_principal=?3
               AND agent_id IS NULL AND authority_kind='invoke'
               AND risk_ceiling IN ('write','destructive')
               AND (expires_at IS NULL OR expires_at>?4)
             ORDER BY grant_id",
        )?
        .query_map(
            params![
                target.principal,
                target.connection,
                crate::github::AFT_PRINCIPAL,
                now
            ],
            |row| {
                let selectors: Vec<String> = parse_json_column(&row.get::<_, String>(1)?)?;
                Ok((row.get::<_, String>(0)?, selectors))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let missing: Vec<_> = wanted
        .into_iter()
        .filter(|action| {
            !grants
                .iter()
                .flat_map(|(_, selectors)| selectors)
                .any(|held| held == action || held == "*")
        })
        .map(str::to_owned)
        .collect();
    let Some((id, mut selectors)) = grants.into_iter().next().filter(|_| !missing.is_empty())
    else {
        return Ok(());
    };
    selectors.extend(missing);
    // The generation stays: a receipt in flight reads a changed one as a
    // revocation, and more actions revoke nothing.
    conn.execute(
        "UPDATE grants SET action_selectors=?3 WHERE principal=?1 AND grant_id=?2",
        params![target.principal, id, encode(&selectors)?],
    )?;
    Ok(())
}

pub(in crate::storage) fn unbind_repository(
    conn: &Connection,
    repo: &str,
    handle: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM github_repo_binding WHERE repository=?1 AND app_handle_id=?2",
        params![repo, handle],
    )?;
    Ok(())
}

pub(in crate::storage) fn bind_repository(
    conn: &Connection,
    repo: &str,
    handle: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO github_repo_binding(repository,app_handle_id) VALUES (?1,?2)",
        params![repo, handle],
    )?;
    Ok(())
}

fn reconcile_owner_policies(
    conn: &Connection,
    target: &plan::Target,
    handle: &str,
    now: i64,
) -> rusqlite::Result<()> {
    let writes: Vec<_> = target
        .selectors
        .iter()
        .filter(|action| is_write(action))
        .collect();
    // Retire only untouched allows we created. An operator can have since
    // changed the policy's effect or expiry and still owns that decision.
    conn.execute(
        "DELETE FROM policies WHERE principal=?1 AND connection_id=?2
           AND policy_id='policy:github-owner:' || connection_id || ':' || action_selector
           AND effect='allow' AND generation=1 AND expires_at IS NULL
           AND action_selector NOT IN (SELECT value FROM json_each(?3))",
        params![target.principal, target.connection, encode(&writes)?],
    )?;
    // Only automatic import from the vault creates this poll grant ID. One that
    // replaced a bot has a part of its own in the middle.
    // Import grants many selectors to calling modules, but the served requests
    // decide which of those writes may proceed without approval.
    let vault_imported: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM grants WHERE principal=?1 AND connection_id=?2
           AND (grant_id=?3 OR grant_id GLOB ?4) AND authority_kind='poll' AND agent_id IS NULL)",
        params![
            target.principal,
            target.connection,
            format!("github-import:{handle}:poll"),
            format!("github-import:{handle}:replacement_*:poll")
        ],
        |row| row.get(0),
    )?;
    // A bot that an operator set up by hand keeps asking for the writes the
    // operator didn't name. The run writes are the vault's decision for every
    // bot, because no operator could have named them.
    for action in writes {
        if vault_imported || is_run_write(action) {
            // An exact allow would take precedence over a wildcard. Keep
            // either scope if the owner has already set a policy there.
            conn.execute(
                "INSERT INTO policies (policy_id,principal,connection_id,action_selector,effect,generation,updated_at_ms)
                 SELECT 'policy:github-owner:' || ?2 || ':' || ?3,?1,?2,?3,'allow',1,?4
                 WHERE NOT EXISTS (SELECT 1 FROM policies WHERE principal=?1 AND connection_id=?2
                                   AND action_selector IN (?3,'*'))",
                params![target.principal, target.connection, action, now],
            )?;
        }
    }
    Ok(())
}

fn encode(value: &impl serde::Serialize) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))
}

#[cfg(test)]
pub(super) mod tests;
