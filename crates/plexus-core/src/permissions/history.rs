//! Select the rows a local press gives or owns, without treating temporarily hidden grants as
//! removed.

use super::*;
use crate::storage::email_rules::{live_rules_on_conn, EmailRule};
use crate::storage::history_reports::RuleNames;
use crate::storage::target_rules::covering::{stopped_email_rules_on_conn, stopped_rules_on_conn};
use crate::storage::target_rules::live_rules_on_conn as live_target_rules_on_conn;
use rusqlite::{Connection, OptionalExtension};

pub(crate) fn grant_removal_rows(
    store: &PlexusStore,
    conn: &Connection,
    principal: &str,
    grant_id: &str,
    now: i64,
) -> rusqlite::Result<Vec<Value>> {
    Ok(list_on_conn(store, conn, None, now)?
        .into_iter()
        .filter(|row| match row {
            ListedRow::Label(_, grant) => grant.principal == principal && grant.grant_id == grant_id,
            // A folded row with another live grant won't end with this one.
            _ => matches!(row.grants(), [grant] if grant.principal == principal && grant.grant_id == grant_id),
        })
        .map(|row| row.to_wire())
        .collect())
}

pub(crate) fn plugin_grant_removal_rows(
    store: &PlexusStore,
    conn: &Connection,
    connection: &str,
    agent: Option<&str>,
    now: i64,
) -> rusqlite::Result<Vec<(String, Value)>> {
    Ok(
        list_with_on_conn(store, conn, agent, NeedsCheck::LeftOut, now)?
            .into_iter()
            .filter_map(|row| match row {
                ListedRow::PluginAccess(row)
                    if row.connection_id == connection && row.held_back.is_none() =>
                {
                    Some((row.agent_id.clone(), row.to_wire()))
                }
                _ => None,
            })
            .collect(),
    )
}

/// With `withdrawn_tools`, keep only the local allows withdrawn on acceptance.
/// Otherwise the connection is ending, so take every local row keyed by it.
pub(crate) fn connection_removal_rows(
    store: &PlexusStore,
    conn: &Connection,
    owner: &str,
    connection: &str,
    now: i64,
    names: &RuleNames,
    withdrawn_tools: Option<&BTreeSet<String>>,
) -> rusqlite::Result<Vec<Value>> {
    let mut rows = Vec::new();
    if withdrawn_tools.is_none() {
        rows.extend(
            list_with_on_conn(store, conn, None, NeedsCheck::LeftOut, now)?
                .into_iter()
                .filter(|row| match row {
                    ListedRow::PluginAccess(row) => {
                        owner == PLUGIN_OWNER
                            && row.connection_id == connection
                            && row.held_back.is_none()
                    }
                    _ => {
                        !row.grants().is_empty()
                            && row.grants().iter().all(|grant| {
                                grant.principal == owner && grant.connection_id == connection
                            })
                    }
                })
                .map(|row| row.to_wire()),
        );
    }
    if owner != RULE_OWNER {
        return Ok(rows);
    }
    let local_rules = live_target_rules_on_conn(conn, owner, Some(connection), None)?;
    let stopped = stopped_rules_on_conn(conn, owner, Some(connection))?;
    let words = ConnectionWords::read(conn, owner, connection)?;
    let matches_tools = |effect, actions: &[String]| {
        withdrawn_tools.is_none_or(|tools| {
            effect == RuleEffect::Allow && actions.iter().any(|a| tools.contains(a))
        })
    };
    for rule in local_rules {
        if !matches_tools(rule.rule.effect, std::slice::from_ref(&rule.rule.action)) {
            continue;
        }
        let stopped_by = stopped.get(&rule.rule_id).cloned();
        rows.push(words.row(conn, rule, stopped_by, names)?);
    }
    let stopped_email = stopped_email_rules_on_conn(conn, owner)?;
    for rule in live_rules_on_conn(conn, owner, None)? {
        if rule.connection_id == connection && matches_tools(rule.effect, &rule.actions) {
            let label = names.agents.get(&rule.agent_id).map(String::as_str);
            let mut row =
                email_rule_row(&rule, names.computer.as_deref().unwrap_or_default(), label);
            if let Some(id) = stopped_email.get(&rule.rule_id) {
                row["stopped_by"] = json!(id);
            }
            rows.push(row);
        }
    }
    Ok(rows)
}

/// What the rows of one connection's rules say about it.
struct ConnectionWords<'a> {
    owner: &'a str,
    connection: &'a str,
    manifest: Option<crate::manifest::AppManifest>,
    display_name: String,
}

impl<'a> ConnectionWords<'a> {
    fn read(conn: &Connection, owner: &'a str, connection: &'a str) -> rusqlite::Result<Self> {
        let record = PlexusStore::connection_on_conn(conn, owner, connection)?;
        let (manifest, display_name) = match record {
            Some(record) => {
                let document: Option<String> = conn
                    .query_row(
                        "SELECT manifest_json FROM app_manifests WHERE principal=?1 AND key=?2",
                        (CATALOG_PRINCIPAL, &record.app_key),
                        |row| row.get(0),
                    )
                    .optional()?;
                let manifest: Option<crate::manifest::AppManifest> =
                    document.and_then(|document| serde_json::from_str(&document).ok());
                let display_name = PlexusStore::connection_name_with_account_on_conn(
                    conn,
                    &record,
                    manifest.as_ref().map(|manifest| manifest.name.as_str()),
                )?;
                (manifest, display_name)
            }
            None => (None, "Unknown connection".into()),
        };
        Ok(Self {
            owner,
            connection,
            manifest,
            display_name,
        })
    }

    fn row(
        &self,
        conn: &Connection,
        rule: TargetRule,
        stopped_by: Option<String>,
        names: &RuleNames,
    ) -> rusqlite::Result<Value> {
        let action = if rule.rule.action == "*" {
            None
        } else {
            let action = &rule.rule.action;
            PlexusStore::catalog_action_on_conn(conn, self.owner, self.connection, action)?
        };
        let row = display_rule(
            rule,
            self.manifest.as_ref(),
            &self.display_name,
            action.as_ref(),
            None,
            stopped_by,
        );
        let agent = row.agent_id().and_then(|id| names.agents.get(id));
        let peer = row.pairing_key().and_then(|(fingerprint, pairing)| {
            names.pairings.get(&(fingerprint.into(), pairing.into()))
        });
        Ok(row.to_wire(agent.map(String::as_str), peer.map(String::as_str)))
    }
}

/// The row of a rule of this computer that was just added.
pub(crate) fn added_rule_row(
    conn: &Connection,
    owner: &str,
    connection: &str,
    rule_id: &str,
    names: &RuleNames,
) -> rusqlite::Result<Option<Value>> {
    let rules = live_target_rules_on_conn(conn, owner, Some(connection), None)?;
    let Some(rule) = rules.into_iter().find(|rule| rule.rule_id == rule_id) else {
        return Ok(None);
    };
    let words = ConnectionWords::read(conn, owner, connection)?;
    words.row(conn, rule, None, names).map(Some)
}

/// The row of a "Don't allow" that was just added for all of the person's computers.
pub(crate) fn added_shared_deny_row(
    store: &PlexusStore,
    conn: &Connection,
    row_id: &str,
    names: &RuleNames,
    now: i64,
) -> rusqlite::Result<Option<Value>> {
    let rows = shared::shared_denies_on_conn(store, conn, None, None, now)?;
    Ok(rows.iter().find(|row| row.id() == row_id).map(|row| {
        let agent = row.agent_id().and_then(|id| names.agents.get(id));
        row.to_wire(agent.map(String::as_str))
    }))
}

/// How long each listed permission lasts, by the id of its row, so that a command can say
/// afterwards what it gave.
pub(crate) struct ListedBefore(BTreeMap<String, Option<i64>>);

impl ListedBefore {
    pub(crate) fn read(store: &PlexusStore, conn: &Connection, now: i64) -> rusqlite::Result<Self> {
        let rows = list_on_conn(store, conn, None, now)?;
        Ok(Self(
            rows.iter()
                .map(|row| (row.id().to_owned(), ends_at(&row.to_wire())))
                .collect(),
        ))
    }

    /// The rows that are new or last longer than before.
    pub(crate) fn given(
        &self,
        store: &PlexusStore,
        conn: &Connection,
        now: i64,
    ) -> rusqlite::Result<Vec<Value>> {
        let rows = list_on_conn(store, conn, None, now)?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let wire = row.to_wire();
                let gave = match self.0.get(row.id()) {
                    None => true,
                    Some(None) => false,
                    Some(Some(before)) => ends_at(&wire).is_none_or(|end| end > *before),
                };
                gave.then_some(wire)
            })
            .collect())
    }
}

fn ends_at(row: &Value) -> Option<i64> {
    row["expires_at_ms"].as_i64()
}

/// The Permissions row of an email rule, including the computer that stores it.
pub fn email_rule_row(rule: &EmailRule, computer: &str, fleet_label: Option<&str>) -> Value {
    let holder = RuleHolder::Agent(rule.agent_id.clone())
        .local_label(fleet_label)
        .expect("an email rule holder is local");
    let mut row = json!({
        "id":rule.rule_id, "module":MODULE, "agent_id":rule.agent_id,
        "holder":{"kind":"agent", "agent_id":rule.agent_id, "label":holder},
        "scope":"email_send",
        "granted_at_ms": rule.created_at_ms,
        "email_scope": {"method":"gmail", "computer":computer, "connection_id":rule.connection_id, "account":rule.account,
            "from":[rule.account.address], "recipients":rule.recipients},
    });
    if rule.effect == RuleEffect::Deny {
        row["effect"] = json!("deny");
    }
    write_row_words(
        &mut row,
        Say::as_written("Gmail"),
        email_scope(rule, fleet_label),
        None,
    );
    row
}

/// The email rule's sentence, also used to confirm removing it.
pub fn email_rule_scope_label(rule: &EmailRule, fleet_label: Option<&str>) -> String {
    email_scope(rule, fleet_label).english
}

fn email_scope(rule: &EmailRule, fleet_label: Option<&str>) -> Say {
    super::words::email_scope(
        &rule.agent_id,
        fleet_label,
        &rule.account.address,
        &rule.recipients,
        rule.effect,
    )
}
