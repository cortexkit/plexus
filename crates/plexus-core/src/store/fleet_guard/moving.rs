//! The old group's permissions that can become local when this computer joins another group.

use super::*;
use crate::fleet_guard::unasked::What;
use crate::storage::catalog_plugins::{
    keep_departed_access_on_conn, keep_shared_access_on_conn, pairs_with_access_on_conn,
    shared_pairs_on_conn, OWNER,
};
use crate::storage::email_rules;
use crate::storage::fleet_allows::SharedAllow;
use crate::storage::fleet_denies::{self, StoredRow as DenyRow};
use crate::storage::target_rules::{
    self, AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    GROUP_LEFT_REASON, PLEXUS_ACTOR,
};

impl PlexusStore {
    /// Only a move through no group needs an answer about the account check.
    pub fn fleet_move_needs_account_check(&self, next: Option<&str>) -> Result<bool, StoreError> {
        let Some(next) = next else { return Ok(false) };
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_left WHERE next_fleet_id IS NULL
                AND fleet_id<>?1 AND kind<>'deny')
             AND EXISTS(SELECT 1 FROM fleet_guard WHERE fleet_id IS NULL)",
                [next],
                |row| row.get(0),
            )
        })
    }

    /// Whether a new or deferred email permission needs the vault's list of accounts.
    pub fn fleet_move_needs_sign_ins(
        &self,
        next: Option<&str>,
        checked: bool,
    ) -> Result<bool, StoreError> {
        let Some(next) = next else {
            return self.inner.with_read(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM fleet_left n JOIN fleet_guard g
                    ON n.next_fleet_id=g.fleet_id WHERE n.account IS NOT NULL)",
                    [],
                    |row| row.get(0),
                )
            });
        };
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_guard WHERE fleet_id<>?1)
                    AND EXISTS(SELECT 1 FROM fleet_allows WHERE account IS NOT NULL)
                 OR EXISTS(SELECT 1 FROM fleet_left WHERE next_fleet_id=?1 AND account IS NOT NULL)
                 OR (?2 AND EXISTS(SELECT 1 FROM fleet_left WHERE next_fleet_id IS NULL
                    AND fleet_id<>?1 AND account IS NOT NULL))",
                (next, checked),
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
        self.keep_direct_on_conn(conn, rules, moment.now_ms, Some(moment.sign_ins))?;
        Ok(())
    }

    pub(super) fn keep_direct_on_conn(
        &self,
        conn: &Connection,
        rules: &PluginRules,
        now: i64,
        sign_ins: Option<&[SignIn]>,
    ) -> rusqlite::Result<Vec<SharedAllow>> {
        keep_shared_access_on_conn(conn)?;
        let mut pending = Vec::new();
        for (connection, allow) in eligible_local_rules(conn, rules)? {
            if sign_ins.is_none() && fleet_allows::email_parts(&allow).is_some() {
                pending.push(allow);
            } else {
                keep_rule(conn, &connection, &allow, now, sign_ins.unwrap_or_default())?;
            }
        }
        Ok(pending)
    }
}

fn keep_rule(
    conn: &Connection,
    connection: &str,
    allow: &SharedAllow,
    now: i64,
    sign_ins: &[SignIn],
) -> rusqlite::Result<()> {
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
                connection,
                &rule,
                now,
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
            (connection, account),
            &unasked.agent_id,
            to,
            sign_ins,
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
    Ok(())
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

#[derive(serde::Serialize, serde::Deserialize)]
struct Access {
    reach: String,
    row_key: String,
    grants: Vec<String>,
}

struct NoteRow {
    kind: String,
    package: String,
    agent: Option<String>,
    account: Option<String>,
    data: String,
}

#[derive(Default)]
pub(super) struct Note {
    allows: Vec<(String, SharedAllow)>,
    access: BTreeMap<String, BTreeSet<String>>,
    pub denies: Vec<DenyRow>,
}

fn encode(value: &impl serde::Serialize) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(backend)
}

fn write_note(
    conn: &Connection,
    from: &str,
    to: Option<&str>,
    row: NoteRow,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO fleet_left(fleet_id,next_fleet_id,kind,package,agent_id,account,data)
          VALUES (?1,?2,?3,?4,?5,?6,?7)",
        (
            from,
            to,
            row.kind,
            row.package,
            row.agent,
            row.account,
            row.data,
        ),
    )?;
    Ok(())
}

fn note_allow(
    conn: &Connection,
    from: &str,
    to: Option<&str>,
    allow: &SharedAllow,
) -> rusqlite::Result<()> {
    let unasked = &allow.unasked;
    write_note(
        conn,
        from,
        to,
        NoteRow {
            kind: "allow".into(),
            package: unasked.package.clone(),
            agent: Some(unasked.agent_id.clone()),
            account: fleet_allows::email_parts(allow).map(|(account, _)| account.to_owned()),
            data: allow.note()?,
        },
    )
}

/// Capture the old group's view before the step replaces any materialized permissions.
pub(super) fn leaving_on_conn(
    conn: &Connection,
    guard: &Guard<PluginRules>,
    state: &State,
    old: Env<'_>,
    paused: bool,
    now: i64,
) -> rusqlite::Result<Departure> {
    let mut departure = Departure {
        denies: fleet_denies::foreign_on_conn(conn)?,
        ..Departure::default()
    };
    if paused {
        return Ok(departure);
    }
    let in_effect = guard.recheck(state, &old).in_effect.unwrap_or_default();
    let rules = guard.rules();
    let retired = retired_on_conn(conn)?;
    let effective = fleet_allows::allows_in(&in_effect.rows, |id, key| rules.counts_here(id, key));
    for (_, allow) in eligible_local_rules(conn, rules)? {
        if !retired.contains(&allow.unasked.agent_id)
            && effective
                .iter()
                .any(|(row, paused)| !paused && row == &allow)
        {
            departure.allows.push(allow);
        }
    }
    let shared = shared_pairs_on_conn(conn)?;
    let active = pairs_with_access_on_conn(conn, now)?;
    for pair in allowed_pairs(in_effect, rules) {
        let pair_key = (pair.package.clone(), pair.agent_id.clone());
        if pair.paused
            || retired.contains(&pair.agent_id)
            || !shared.contains(&pair_key)
            || !active.contains(&pair_key)
        {
            continue;
        }
        if let Some(reach) = rules
            .installed
            .get(&pair.package)
            .and_then(|plugin| plugin.reach())
        {
            departure.access.push((
                pair.package,
                pair.agent_id,
                Access {
                    reach: reach.to_owned(),
                    row_key: pair.row_key,
                    grants: pair.grants.into_iter().map(|(id, _)| id).collect(),
                },
            ));
        }
    }
    Ok(departure)
}

#[derive(Default)]
pub(super) struct Departure {
    allows: Vec<SharedAllow>,
    access: Vec<(String, String, Access)>,
    denies: Vec<DenyRow>,
}

impl Departure {
    /// The fleet change clears the old note, so the new note is saved after it.
    pub(super) fn save(self, conn: &Connection, from: &str) -> rusqlite::Result<()> {
        for allow in &self.allows {
            note_allow(conn, from, None, allow)?;
        }
        for (package, agent, access) in self.access {
            write_note(
                conn,
                from,
                None,
                NoteRow {
                    kind: "access".into(),
                    package,
                    agent: Some(agent),
                    account: None,
                    data: encode(&access)?,
                },
            )?;
        }
        for row in self.denies {
            write_note(
                conn,
                from,
                None,
                NoteRow {
                    kind: "deny".into(),
                    package: row.0.clone(),
                    agent: None,
                    account: None,
                    data: encode(&row)?,
                },
            )?;
        }
        Ok(())
    }
}

impl Note {
    /// Read before the fleet change clears the note; the same group goes through ordinary catch-up.
    pub(super) fn joining_on_conn(
        conn: &Connection,
        rules: &PluginRules,
        to: &str,
        checked: bool,
    ) -> rusqlite::Result<Self> {
        let mut note = Self::default();
        let retired = retired_on_conn(conn)?;
        let connections = fleet_allows::connections_on_conn(conn)?;
        let mut query = conn.prepare_cached(
            "SELECT kind,package,agent_id,data FROM fleet_left
            WHERE next_fleet_id IS NULL AND fleet_id<>?1 ORDER BY rowid",
        )?;
        let mut rows = query.query([to])?;
        while let Some(row) = rows.next()? {
            let kind: String = row.get(0)?;
            let data: String = row.get(3)?;
            if kind == "deny" {
                note.denies
                    .push(serde_json::from_str(&data).map_err(backend)?);
                continue;
            }
            if !checked {
                continue;
            }
            let package: String = row.get(1)?;
            let Some(agent): Option<String> = row.get(2)? else {
                continue;
            };
            if retired.contains(&agent) {
                continue;
            }
            let Some(plugin) = rules.installed.get(&package) else {
                continue;
            };
            if kind == "access" {
                let Ok(access) = serde_json::from_str::<Access>(&data) else {
                    continue;
                };
                if plugin.accepts_reach(&access.reach) {
                    note.access.entry(package).or_default().insert(agent);
                }
            } else if let (Some(connection), Some(allow)) =
                (connections.get(&package), SharedAllow::from_note(&data))
            {
                if plugin.still_fits(&allow.unasked) {
                    note.allows.push((connection.clone(), allow));
                }
            }
        }
        Ok(note)
    }

    pub(super) fn keep_on_conn(
        self,
        store: &PlexusStore,
        conn: &Connection,
        to: &str,
        now: i64,
        sign_ins: Option<&[SignIn]>,
    ) -> rusqlite::Result<Vec<PluginPairChange>> {
        for (connection, allow) in self.allows {
            if sign_ins.is_none() && fleet_allows::email_parts(&allow).is_some() {
                note_allow(conn, to, Some(to), &allow)?;
            } else {
                keep_rule(conn, &connection, &allow, now, sign_ins.unwrap_or_default())?;
            }
        }
        keep_departed_access_on_conn(store, conn, &self.access, now)
    }
}

pub(super) fn defer_email_on_conn(
    conn: &Connection,
    to: &str,
    pending: Vec<SharedAllow>,
) -> rusqlite::Result<()> {
    for allow in &pending {
        note_allow(conn, to, Some(to), allow)?;
    }
    Ok(())
}

pub(super) fn retry_email_on_conn(
    conn: &Connection,
    rules: &PluginRules,
    to: &str,
    now: i64,
    sign_ins: &[SignIn],
) -> rusqlite::Result<()> {
    let mut query =
        conn.prepare_cached("SELECT data FROM fleet_left WHERE next_fleet_id=?1 ORDER BY rowid")?;
    let mut rows = query.query([to])?;
    let connections = fleet_allows::connections_on_conn(conn)?;
    let retired = retired_on_conn(conn)?;
    while let Some(row) = rows.next()? {
        let data: String = row.get(0)?;
        let Some(allow) = SharedAllow::from_note(&data) else {
            continue;
        };
        let unasked = &allow.unasked;
        if retired.contains(&unasked.agent_id) {
            continue;
        }
        let Some(connection) = connections.get(&unasked.package) else {
            continue;
        };
        if rules
            .installed
            .get(&unasked.package)
            .is_some_and(|plugin| plugin.still_fits(unasked))
        {
            keep_rule(conn, connection, &allow, now, sign_ins)?;
        }
    }
    conn.execute("DELETE FROM fleet_left WHERE next_fleet_id=?1", [to])?;
    Ok(())
}

pub(in crate::storage) fn forget_on_conn(
    conn: &Connection,
    package: Option<&str>,
    agent: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM fleet_left WHERE kind<>'deny' AND (?1 IS NULL OR package=?1)
                  AND (?2 IS NULL OR agent_id=?2)",
        (package, agent),
    )?;
    Ok(())
}

pub(super) fn forget_allows(conn: &Connection) -> rusqlite::Result<()> {
    forget_on_conn(conn, None, None)
}

pub(in crate::storage) fn forget_connection_on_conn(
    conn: &Connection,
    owner: &str,
    connection: &str,
) -> rusqlite::Result<()> {
    if owner == OWNER {
        conn.execute(
            "DELETE FROM fleet_left WHERE kind<>'deny' AND package IN (
            SELECT package FROM catalog_plugin_installs WHERE connection_id=?1)",
            [connection],
        )?;
    }
    Ok(())
}

pub(super) fn forget_allow_on_conn(conn: &Connection, id: &str) -> rusqlite::Result<()> {
    let rows = conn
        .prepare_cached("SELECT rowid,data FROM fleet_left WHERE kind='allow'")?
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (rowid, data) in rows {
        if SharedAllow::from_note(&data).is_some_and(|allow| allow.id() == id) {
            conn.execute("DELETE FROM fleet_left WHERE rowid=?1", [rowid])?;
        }
    }
    Ok(())
}

pub(super) fn forget_row_on_conn(conn: &Connection, id: &str, key: &str) -> rusqlite::Result<()> {
    let mut query =
        conn.prepare_cached("SELECT rowid,kind,data FROM fleet_left WHERE kind<>'deny'")?;
    let mut rows = query.query([])?;
    let mut remove = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = row.get(1)?;
        let data: String = row.get(2)?;
        let matches = if kind == "access" {
            serde_json::from_str::<Access>(&data).is_ok_and(|access| {
                access.row_key == key && access.grants.iter().any(|grant| grant == id)
            })
        } else {
            SharedAllow::from_note(&data)
                .is_some_and(|allow| allow.grant_id == id && allow.row_key == key)
        };
        if matches {
            remove.push(row.get::<_, i64>(0)?);
        }
    }
    for rowid in remove {
        conn.execute("DELETE FROM fleet_left WHERE rowid=?1", [rowid])?;
    }
    Ok(())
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
