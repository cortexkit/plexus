//! Select the rows a local press owns without treating temporarily hidden grants as removed.

use super::*;
use crate::storage::email_rules::{live_rules_on_conn, EmailRule};
use crate::storage::removal_reports::RuleNames;
use crate::storage::target_rules::covering::{stopped_email_rules_on_conn, stopped_rules_on_conn};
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
    let local_rules =
        crate::storage::target_rules::live_rules_on_conn(conn, owner, Some(connection), None)?;
    let stopped = stopped_rules_on_conn(conn, owner, Some(connection))?;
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
    let matches_tools = |effect, actions: &[String]| {
        withdrawn_tools.is_none_or(|tools| {
            effect == RuleEffect::Allow && actions.iter().any(|a| tools.contains(a))
        })
    };
    for rule in local_rules {
        if !matches_tools(rule.rule.effect, std::slice::from_ref(&rule.rule.action)) {
            continue;
        }
        let action = if rule.rule.action == "*" {
            None
        } else {
            PlexusStore::catalog_action_on_conn(conn, owner, connection, &rule.rule.action)?
        };
        let stopped_by = stopped.get(&rule.rule_id).cloned();
        let row = display_rule(
            rule,
            manifest.as_ref(),
            &display_name,
            action.as_ref(),
            None,
            stopped_by,
        );
        let agent = row.agent_id().and_then(|id| names.agents.get(id));
        let peer = row.pairing_key().and_then(|(fingerprint, pairing)| {
            names.pairings.get(&(fingerprint.into(), pairing.into()))
        });
        rows.push(row.to_wire(agent.map(String::as_str), peer.map(String::as_str)));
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
