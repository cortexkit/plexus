//! Account-bound standing email rules, separate from generic target rules.

use super::catalog_plugins::OWNER;
use super::fleet_allows::CallAllows;
use super::fleet_denies::CallDenies;
use super::target_rules::{
    self, Allowed, RevokeReason, RevokeRuleOutcome, RuleCaller, RuleChange, RuleEffect, RuleHolder,
    RuleMatch, TargetRuleMatches,
};
use super::*;
use crate::email::{Account, Recipients, SignIn};
use crate::fleet_guard::unasked::account_key;
use crate::governance::{CatalogDenial, ConnectionDenial, Denial};
use crate::manifest::{AppManifest, TargetKind};
use crate::{rule_journal, targets::Target};
use rusqlite::{params, Row, Transaction};

/// A connection of a plugin that can send email.
struct MailConnection {
    credential_id: Option<String>,
    manifest: AppManifest,
}

impl MailConnection {
    /// The account that it sends from now.
    fn sender(&self, sign_ins: &[SignIn]) -> Option<Account> {
        sign_ins
            .iter()
            .find(|row| row.credential_id == self.credential_id)?
            .account()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailRule {
    pub rule_id: String,
    pub connection_id: String,
    pub agent_id: String,
    pub account: Account,
    pub actions: Vec<String>,
    pub recipients: Recipients,
    pub effect: RuleEffect,
    pub created_at_ms: i64,
}

const COLUMNS: &str =
    "rule_id,connection_id,agent_id,credential_id,account_id,address,actions_json,\
                       recipient_kind,recipient_value,effect,created_at_ms";

impl PlexusStore {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn match_email_rules(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
        agent: Option<&str>,
        account: &Account,
        recipients: &[Target],
        approved: Option<&str>,
    ) -> Result<TargetRuleMatches, Denial> {
        let holder = target_rules::LocalRuleHolder::new(agent).as_rule_holder();
        let matches = |conn: &Connection| {
            match_rules_and_denies_on(
                conn, owner, connection, action, &holder, account, recipients,
            )
        };
        if let Some(id) = approved {
            self.inner.with_conn_fenced(|tx| {
                let result = matches(tx)?;
                if result.first_deny().is_some() {
                    super::requests_store::retire_target_denied_on_conn(tx, owner, id)?;
                }
                Ok(result)
            })
        } else {
            self.inner.with_read(matches)
        }
        .map_err(|_| Denial::StoreFailure)
    }

    /// Whether a person could let this Fonso send email from `sender` to these recipients now, so
    /// that a card may offer it.
    pub(crate) fn can_allow_email(
        &self,
        owner: &str,
        (connection, sender): (&str, &Account),
        sign_ins: &[SignIn],
        agent: &str,
        recipients: &Recipients,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            let Ok(tools) = sending_tools_on_conn(conn, owner, (connection, sender), sign_ins)?
            else {
                return Ok(false);
            };
            let allow = Allowed::by_email_rule(connection, agent, sender, &tools, recipients);
            Ok(target_rules::covering_deny_on(conn, owner, &allow)?.is_none())
        })
    }

    /// For tests that start with an existing rule, also with a "Don't allow", which no card makes.
    #[cfg(any(test, feature = "test-support"))]
    pub fn put_email_rule(
        &self,
        connection: &str,
        account: &Account,
        agent: &str,
        recipients: &Recipients,
        effect: RuleEffect,
    ) -> Result<EmailRule, StoreError> {
        let sign_in = SignIn {
            credential_id: Some(account.credential_id.clone()),
            account_id: Some(account.account_id.clone()),
            address: Some(account.address.clone()),
        };
        let journal = self.restriction_journal();
        self.inner.with_conn_fenced(|tx| {
            let from = (connection, account);
            let tools = sending_tools_on_conn(tx, OWNER, from, &[sign_in])?
                .expect("this account can send email");
            let rule = EmailRule {
                effect,
                ..new_allow(from, agent, tools, recipients)
            };
            let actor = target_rules::owner_rule_actor(OWNER);
            let rule = add_rule(tx, OWNER, actor, rule, "applied")?;
            restrictions::record_email_block(tx, journal.as_deref(), &rule.rule_id, true)?;
            Ok(rule)
        })
    }

    pub fn list_email_rules(
        &self,
        owner: &str,
        agent: Option<&str>,
    ) -> Result<Vec<EmailRule>, StoreError> {
        self.inner
            .with_read(|conn| live_rules_on_conn(conn, owner, agent))
    }

    pub fn email_rule_revoked(&self, owner: &str, id: &str) -> Result<Option<bool>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT revoked_at_ms IS NOT NULL FROM email_rules WHERE owner=?1 AND rule_id=?2",
                (owner, id),
                |row| row.get(0),
            )
            .optional()
        })
    }

    pub(crate) fn revoke_email_rule_audited(
        &self,
        owner: &str,
        id: &str,
        actor: AuditActor<'_>,
    ) -> Result<RevokeRuleOutcome, StoreError> {
        self.inner.with_conn_fenced(|tx| {
            self.revoke_email_rule_on(tx, owner, id, actor, RevokeReason::Requested)
        })
    }

    pub(super) fn revoke_email_rule_on(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        id: &str,
        actor: AuditActor<'_>,
        reason: RevokeReason,
    ) -> rusqlite::Result<RevokeRuleOutcome> {
        let now = now_ms();
        let (outcome, effect) = revoke_email_rule_on_conn(tx, owner, id, now, actor, reason)?;
        // This journal only takes permissions away again after a restore, so a
        // revoked block goes to the one that keeps restrictions.
        let applied = outcome == RevokeRuleOutcome::Applied;
        if applied {
            let journal = self.restriction_journal();
            restrictions::record_email_block(tx, journal.as_deref(), id, false)?;
        }
        if let Some(path) = self
            .grant_journal
            .as_ref()
            .filter(|_| applied && effect == Some(RuleEffect::Allow))
        {
            rule_journal::append(
                &path.with_file_name(rule_journal::NAME),
                &[rule_journal::Revocation {
                    rule_id: id.into(),
                    revoked_at_ms: now,
                }],
            )?;
        }
        Ok(outcome)
    }
}

/// Revoke the rule in the database alone, and say what it did. The caller
/// records it in the journals.
pub(super) fn revoke_email_rule_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
    now: i64,
    actor: AuditActor<'_>,
    reason: RevokeReason,
) -> rusqlite::Result<(RevokeRuleOutcome, Option<RuleEffect>)> {
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT connection_id, agent_id, effect FROM email_rules WHERE owner=?1 AND rule_id=?2",
            (owner, id),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((connection, agent, effect)) = row else {
        return Ok((RevokeRuleOutcome::NotFound, None));
    };
    let applied = conn.execute("UPDATE email_rules SET revoked_at_ms=?3 WHERE owner=?1 AND rule_id=?2 AND revoked_at_ms IS NULL", (owner, id, now))? != 0;
    target_rules::record_rule_change(
        conn,
        RuleChange {
            owner,
            actor,
            connection: &connection,
            agent_id: Some(&agent),
            rule_id: id,
            operation: "rule_revoke",
            applied,
            applied_reason: reason.applied_code(),
            now,
        },
    )?;
    let effect = if effect == "allow" {
        RuleEffect::Allow
    } else {
        RuleEffect::Deny
    };
    let outcome = if applied {
        RevokeRuleOutcome::Applied
    } else {
        RevokeRuleOutcome::Unchanged
    };
    Ok((outcome, Some(effect)))
}

/// The same as `target_rules::bring_back_deny_on_conn`, for a block.
pub(super) fn bring_back_block_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT r.connection_id, r.agent_id FROM email_rules r JOIN connections c
               ON c.principal=r.owner AND c.connection_id=r.connection_id
             WHERE r.owner=?1 AND r.rule_id=?2 AND r.effect='block'
               AND r.revoked_at_ms IS NOT NULL AND NOT EXISTS (
                 SELECT 1 FROM email_rules o WHERE o.owner=r.owner
                   AND o.connection_id=r.connection_id AND o.agent_id=r.agent_id
                   AND o.credential_id=r.credential_id AND o.account_id=r.account_id
                   AND o.recipient_kind=r.recipient_kind
                   AND o.recipient_value IS r.recipient_value
                   AND o.effect='block' AND o.revoked_at_ms IS NULL)",
            (owner, id),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((connection, agent)) = row else {
        return Ok(false);
    };
    conn.execute(
        "UPDATE email_rules SET revoked_at_ms=NULL WHERE owner=?1 AND rule_id=?2",
        (owner, id),
    )?;
    target_rules::record_rule_change(
        conn,
        RuleChange {
            owner,
            actor: target_rules::PLEXUS_ACTOR,
            connection: &connection,
            agent_id: Some(&agent),
            rule_id: id,
            operation: "rule_add",
            applied: true,
            applied_reason: target_rules::GROUP_LEFT_REASON,
            now,
        },
    )?;
    Ok(true)
}

/// Keep on this computer what a shared permission let a Fonso send until its group ended.
///
/// A record names the account by its address only, so `sign_ins` has to say which sign-in that
/// is. `false` when none of them is, or when the plugin can't send email now.
pub(super) fn keep_shared_on_conn(
    conn: &Connection,
    (connection_id, account): (&str, &str),
    agent: &str,
    recipients: &Recipients,
    sign_ins: &[SignIn],
) -> rusqlite::Result<bool> {
    let Some(mail) = mail_connection_on_conn(conn, OWNER, connection_id)? else {
        return Ok(false);
    };
    let Some(sender) = mail
        .sender(sign_ins)
        .filter(|sender| account_key(&sender.address) == account)
    else {
        return Ok(false);
    };
    let from = (connection_id, &sender);
    let Ok(tools) = sending_tools_on_conn(conn, OWNER, from, sign_ins)? else {
        return Ok(false);
    };
    add_rule(
        conn,
        OWNER,
        target_rules::PLEXUS_ACTOR,
        new_allow(from, agent, tools, recipients),
        target_rules::GROUP_LEFT_REASON,
    )?;
    Ok(true)
}

pub(crate) fn live_rules_on_conn(
    conn: &Connection,
    owner: &str,
    agent: Option<&str>,
) -> rusqlite::Result<Vec<EmailRule>> {
    conn.prepare(&format!(
        "SELECT {COLUMNS} FROM email_rules WHERE owner=?1
         AND (?2 IS NULL OR agent_id=?2) AND revoked_at_ms IS NULL ORDER BY rule_id"
    ))?
    .query_map((owner, agent), read_rule)?
    .collect()
}

pub(super) fn deny_origin_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
) -> rusqlite::Result<Option<EmailRule>> {
    conn.query_row(
        &format!(
            "SELECT {COLUMNS} FROM email_rules WHERE owner=?1 AND rule_id=?2 AND effect='block'"
        ),
        (owner, id),
        read_rule,
    )
    .optional()
}

/// Save the lasting rule a send card offered, inside the transaction that
/// approves the request. The sign-ins are the current ones: a sender that
/// changed since the card was filed refuses the answer.
pub(super) fn save_offered_rule_on(
    tx: &Connection,
    (sender, offered, address): (&Account, &target_rules::OfferedRule, &str),
    sign_ins: &[SignIn],
) -> rusqlite::Result<Result<(), Denial>> {
    let agent = offered
        .holder
        .agent_id()
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let from = (offered.connection.as_str(), sender);
    let tools = match sending_tools_on_conn(tx, &offered.owner, from, sign_ins)? {
        // A rule that leaves out the held action would not cover the next send.
        Ok(tools) if tools.contains(&offered.action) => tools,
        Ok(_) => return Ok(Err(Denial::Catalog(CatalogDenial::Disabled))),
        Err(denial) => return Ok(Err(denial)),
    };
    add_rule(
        tx,
        &offered.owner,
        target_rules::owner_rule_actor(&offered.owner),
        new_allow(from, agent, tools, &Recipients::Exact(address.into())),
        "applied",
    )?;
    Ok(Ok(()))
}

/// A send can only be allowed by a permission that names the account it goes
/// out from: an email rule, or a shared one. Denies can come from either rule
/// set or from another computer, so compare them together for each recipient.
pub(super) fn match_rules_and_denies_on<'a>(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
    caller: impl Into<RuleCaller<'a>>,
    account: &Account,
    recipients: &[Target],
) -> rusqlite::Result<TargetRuleMatches> {
    let caller = caller.into();
    let holder = caller.holder;
    // Missing recipients must never let a standing rule authorize a send.
    if recipients.is_empty() {
        return target_rules::match_generic_denies_on(
            conn, owner, connection, action, caller, recipients,
        );
    }
    let shared = CallDenies::read_on_conn(conn, owner, connection, action, caller.fonso)?;
    let allowed = CallAllows::of_email_on_conn(conn, owner, connection, action, holder, account)?;
    let denies = target_rules::live_target_denies_for_call_on(conn, owner, connection, action)?;
    // An allow covers only the mail actions that existed when the person saved
    // it. A block covers every mail action, also one that is enabled later.
    let rules = if let RuleHolder::Agent(agent) = holder {
        conn.prepare(&format!("SELECT {COLUMNS} FROM email_rules WHERE owner=?1
        AND connection_id=?2 AND agent_id=?3 AND credential_id=?4 AND account_id=?5 AND revoked_at_ms IS NULL
        AND (effect='block' OR EXISTS(SELECT 1 FROM json_each(actions_json) WHERE value=?6)) ORDER BY rule_id"))?
        .query_map((owner, connection, agent, &account.credential_id, &account.account_id, action), read_rule)?
        .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let winners = recipients
        .iter()
        .map(|recipient| {
            if let Some(deny) = shared.against(Some(recipient)) {
                return Some(RuleMatch::shared(deny));
            }
            let generic = denies
                .iter()
                .filter(|row| target_rules::rule_applies(&row.rule, caller, Some(recipient)))
                .map(|row| {
                    (
                        RuleEffect::Deny,
                        target_rules::rule_specificity(&row.rule),
                        row.rule_id.as_str(),
                    )
                });
            let account_bound = rules
                .iter()
                .filter(|_| recipient.kind == TargetKind::Email)
                .filter_map(|row| {
                    let scope = match row.effect {
                        RuleEffect::Allow => row.recipients.rank(&recipient.value),
                        RuleEffect::Deny => row.recipients.refusal_rank(&recipient.value),
                    }?;
                    Some((
                        row.effect,
                        (scope, row.effect == RuleEffect::Allow, true),
                        row.rule_id.as_str(),
                    ))
                });
            generic
                .chain(account_bound)
                .max_by_key(|&(effect, specificity, id)| {
                    target_rules::rule_rank(effect, specificity, id)
                })
                .map(|(effect, _, id)| RuleMatch {
                    rule_id: id.into(),
                    effect,
                })
                // Only where no rule of this computer says anything, so every "no" was asked
                // before.
                .or_else(|| allowed.for_recipient(recipient))
        })
        .collect();
    Ok(TargetRuleMatches::Targets(winners))
}

/// `None` when the connection is gone or its plugin can't send email.
fn mail_connection_on_conn(
    conn: &Connection,
    owner: &str,
    connection: &str,
) -> rusqlite::Result<Option<MailConnection>> {
    let found = conn
        .query_row(
            "SELECT c.credential_binding, m.manifest_json
             FROM connections c JOIN app_manifests m ON m.principal=?3 AND m.key=c.app_key
             WHERE c.principal=?1 AND c.connection_id=?2 AND c.status<>'revoked'
               AND m.status='active'",
            (owner, connection, CATALOG_PRINCIPAL),
            |row| {
                let manifest = parse_json_column::<AppManifest>(&row.get::<_, String>(1)?)?;
                let credential_id = row
                    .get::<_, Option<Vec<u8>>>(0)?
                    .map(|bytes| {
                        super::connections_store::decode_connection_binding(&bytes)
                            .map(|binding| match binding {
                                crate::credentials::ConnectionCredentialBinding::Reference(id) => {
                                    id
                                }
                            })
                            .map_err(|error| {
                                rusqlite::Error::ToSqlConversionFailure(Box::new(
                                    std::io::Error::new(std::io::ErrorKind::InvalidData, error),
                                ))
                            })
                    })
                    .transpose()?;
                Ok(MailConnection {
                    credential_id,
                    manifest,
                })
            },
        )
        .optional()?;
    Ok(found.filter(|mail| {
        mail.manifest
            .actions_baseline
            .iter()
            .any(|action| action.email_send == Some(true))
    }))
}

/// The tools with which this connection can send email from `sender` now, or why it can't.
fn sending_tools_on_conn(
    conn: &Connection,
    owner: &str,
    (connection, sender): (&str, &Account),
    sign_ins: &[SignIn],
) -> rusqlite::Result<Result<Vec<String>, Denial>> {
    let Some(mail) = mail_connection_on_conn(conn, owner, connection)? else {
        return Ok(Err(Denial::Connection(ConnectionDenial::NotFound)));
    };
    if mail.sender(sign_ins).as_ref() != Some(sender) {
        return Ok(Err(Denial::EmailSenderUnverified));
    }
    let mut tools = Vec::new();
    for action in mail
        .manifest
        .actions_baseline
        .iter()
        .filter(|action| action.email_send == Some(true) && action.unavailable.is_none())
    {
        let active = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_actions
             WHERE principal=?1 AND connection_id=?2 AND name=?3 AND status='active')",
            (owner, connection, &action.name),
            |row| row.get::<_, bool>(0),
        )?;
        if active {
            tools.push(action.name.clone());
        }
    }
    tools.sort();
    Ok(if tools.is_empty() {
        Err(Denial::Catalog(CatalogDenial::Disabled))
    } else {
        Ok(tools)
    })
}

/// A permission that isn't saved yet.
fn new_allow(
    (connection, account): (&str, &Account),
    agent: &str,
    actions: Vec<String>,
    recipients: &Recipients,
) -> EmailRule {
    EmailRule {
        rule_id: new_id("plxe"),
        connection_id: connection.into(),
        agent_id: agent.into(),
        account: account.clone(),
        actions,
        recipients: recipients.clone(),
        effect: RuleEffect::Allow,
        created_at_ms: now_ms(),
    }
}

fn add_rule(
    tx: &Connection,
    owner: &str,
    actor: AuditActor<'_>,
    rule: EmailRule,
    applied_reason: &'static str,
) -> rusqlite::Result<EmailRule> {
    let (kind, value) = match &rule.recipients {
        Recipients::Exact(s) => ("exact", Some(s)),
        Recipients::Domain(s) => ("domain", Some(s)),
        Recipients::Anyone => ("anyone", None),
    };
    let effect = match rule.effect {
        RuleEffect::Allow => "allow",
        RuleEffect::Deny => "block",
    };
    let actions = serde_json::to_string(&rule.actions).expect("action names are strings");
    let scope = params![
        owner,
        rule.connection_id,
        rule.agent_id,
        rule.account.credential_id,
        rule.account.account_id,
        rule.account.address,
        actions,
        kind,
        value,
        effect
    ];
    // A rule ID always names the same scope. An identical live scope is a
    // retry; a different scope needs a new row and cannot replace the old one.
    let existing = tx.query_row(&format!("SELECT {COLUMNS} FROM email_rules WHERE owner=?1
        AND connection_id=?2 AND agent_id=?3 AND credential_id=?4 AND account_id=?5 AND address=?6 AND actions_json=?7
        AND recipient_kind=?8 AND recipient_value IS ?9 AND effect=?10 AND revoked_at_ms IS NULL"), scope, read_rule).optional()?;
    let applied = existing.is_none();
    let rule = if let Some(existing) = existing {
        existing
    } else {
        tx.execute("INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,address,actions_json,
            recipient_kind,recipient_value,effect,rule_id,created_at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![owner, rule.connection_id, rule.agent_id, rule.account.credential_id, rule.account.account_id,
                rule.account.address, actions, kind, value, effect, rule.rule_id, rule.created_at_ms])?;
        rule
    };
    target_rules::record_rule_change(
        tx,
        RuleChange {
            owner,
            actor,
            connection: &rule.connection_id,
            agent_id: Some(&rule.agent_id),
            rule_id: &rule.rule_id,
            operation: "rule_add",
            applied,
            applied_reason,
            now: now_ms(),
        },
    )?;
    Ok(rule)
}

fn read_rule(row: &Row<'_>) -> rusqlite::Result<EmailRule> {
    let recipients = match (
        row.get::<_, String>(7)?.as_str(),
        row.get::<_, Option<String>>(8)?,
    ) {
        ("exact", Some(value)) => Recipients::Exact(value),
        ("domain", Some(value)) => Recipients::Domain(value),
        ("anyone", None) => Recipients::Anyone,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let effect = match row.get::<_, String>(9)?.as_str() {
        "allow" => RuleEffect::Allow,
        "block" => RuleEffect::Deny,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(EmailRule {
        rule_id: row.get(0)?,
        connection_id: row.get(1)?,
        agent_id: row.get(2)?,
        account: Account {
            credential_id: row.get(3)?,
            account_id: row.get(4)?,
            address: row.get(5)?,
        },
        actions: parse_json_column(&row.get::<_, String>(6)?)?,
        recipients,
        effect,
        created_at_ms: row.get(10)?,
    })
}

pub(super) fn replay_revocation(
    tx: &Transaction<'_>,
    entry: &rule_journal::Revocation,
) -> rusqlite::Result<()> {
    let changed: Option<(String, String)> = tx.query_row(
        "UPDATE email_rules SET revoked_at_ms=?2 WHERE rule_id=?1 AND revoked_at_ms IS NULL AND effect='allow'
        RETURNING owner,connection_id", (&entry.rule_id, entry.revoked_at_ms), |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    if let Some((owner, connection)) = changed {
        target_rules::fence_reservations(tx, &owner, &connection)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mail_action_enabled_later_is_blocked_by_old_rules_but_never_allowed() {
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        let account = Account {
            credential_id: "oauth:google-workspace".into(),
            account_id: "account".into(),
            address: "me@example.com".into(),
        };
        let recipients = [Target {
            kind: TargetKind::Email,
            value: "friend@example.org".into(),
        }];
        let first = |effect: &str, action: &str| {
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute_batch(
                        "DELETE FROM email_rules;
                         INSERT OR IGNORE INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                            VALUES ('direct','gmail','app','active',1,1);",
                    )?;
                    conn.execute(
                        "INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,address,
                            actions_json,recipient_kind,recipient_value,effect,rule_id,created_at_ms)
                         VALUES ('direct','gmail','agent',?1,?2,?3,'[\"send_message\"]','anyone',NULL,?4,'rule',1)",
                        (&account.credential_id, &account.account_id, &account.address, effect),
                    )?;
                    let matched = match_rules_and_denies_on(
                        conn, "direct", "gmail", action, &RuleHolder::Agent("agent".into()), &account, &recipients,
                    )?;
                    let TargetRuleMatches::Targets(winners) = matched else {
                        panic!("mail rules match per recipient")
                    };
                    Ok(winners.into_iter().next().flatten().map(|winner| winner.effect))
                })
                .unwrap()
        };
        assert_eq!(first("allow", "send_message"), Some(RuleEffect::Allow));
        assert_eq!(first("allow", "reply"), None);
        assert_eq!(first("block", "send_message"), Some(RuleEffect::Deny));
        assert_eq!(first("block", "reply"), Some(RuleEffect::Deny));
    }
}
