//! "Always allow" that a person adds on a page of an app and signs for all of their computers.
//!
//! The app first asks what can be signed, and hands it back signed. In between a tool can
//! change, a "Don't allow" can arrive, or the person can take the permission away again. So the
//! second step looks at everything once more, in the transaction that takes the record in.

use super::signed::GrantRefused;
use super::*;
use crate::email::{Recipients, SignIn};
use crate::fleet_guard::unasked::{account_key, account_subject, Unasked, What};
use crate::fleet_guard::{AllowToSign, SignedGrant};
use crate::storage::catalog_plugins::{described_for_call_on_conn, mail_tools_on_conn, OWNER};
use crate::storage::email_rules::{self, ReviewedAccount, SaveEmailRulesError};
use crate::storage::fleet_allows::{allows_in, one_for_each, SharedAllow};
use crate::storage::fleet_denies::packages_on_conn;
use crate::storage::target_rules::{
    self, covering_target_deny_on, destructive_tool_allow_forbidden_on, CoveringDeny,
    NewTargetRule, RuleChange, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};

/// What a person always allows one Fonso on a page of an app.
#[derive(Debug, Clone)]
pub struct PageAllow {
    pub agent_id: String,
    pub what: PageChoice,
}

#[derive(Debug, Clone)]
pub enum PageChoice {
    Tool {
        connection: String,
        name: String,
    },
    /// Each account is a row of its own in the one record.
    Email {
        accounts: Vec<ReviewedAccount>,
        to: Recipients,
    },
}

/// Why a signed "Always allow" from a page wasn't taken. Nothing of it is kept then.
#[derive(Debug)]
pub enum PageAllowRefused {
    Record(GrantRefused),
    StoppedByDeny(Box<CoveringDeny>),
    /// The tool asks each time, whatever a person allows.
    Destructive,
    Email(SaveEmailRulesError),
}

/// An "Always allow" from a page that counts now.
#[derive(Debug)]
pub struct PageAllowTaken {
    pub step: FleetStep,
    /// The ids of its rows on the pages, in the order in which the person chose the accounts.
    pub row_ids: Vec<String>,
    /// Whether some of it didn't count before on all of the computers.
    pub is_new: bool,
}

/// One row of it: the connection here, and the plugin that a record names in its place.
struct Part {
    connection: String,
    package: String,
    what: What,
}

/// `None` when a connection isn't a plugin from the catalog. Only such a plugin has a name that
/// means the same on another computer.
fn parts_on_conn(conn: &Connection, allow: &PageAllow) -> rusqlite::Result<Option<Vec<Part>>> {
    let chosen: Vec<_> = match &allow.what {
        PageChoice::Tool { connection, name } => vec![(connection, What::Tool(name.clone()))],
        PageChoice::Email { accounts, to } => accounts
            .iter()
            .map(|account| {
                let what = What::Email {
                    account: account_key(&account.address),
                    to: to.clone(),
                };
                (&account.connection_id, what)
            })
            .collect(),
    };
    let mut parts = Vec::new();
    for (connection, what) in chosen {
        let Some(package) = packages_on_conn(conn, OWNER, Some(connection))?.remove(connection)
        else {
            return Ok(None);
        };
        parts.push(Part {
            connection: connection.clone(),
            package,
            what,
        });
    }
    Ok(Some(parts))
}

/// The digest that a person signs for this part now, and whether the tool only reads. `None`
/// when it can't count on several computers.
fn definition_on_conn(conn: &Connection, part: &Part) -> rusqlite::Result<Option<(String, bool)>> {
    let tools = match &part.what {
        What::Tool(name) => vec![name.clone()],
        What::Email { .. } => mail_tools_on_conn(conn, &part.package)?,
    };
    for tool in &tools {
        // Whoever calls a tool destructive here wants to be asked. A shared permission to send
        // email respects that, and the one of this computer doesn't look at it.
        if destructive_tool_allow_forbidden_on(conn, OWNER, &part.connection, tool)? {
            return Ok(None);
        }
    }
    let Some(tool) = tools.first() else {
        return Ok(None);
    };
    let plugin = described_for_call_on_conn(conn, &part.package, tool)?;
    Ok(plugin.and_then(|plugin| {
        let (digest, reads) = plugin.definition(&part.what)?;
        Some((digest.to_owned(), reads))
    }))
}

/// What a rule of this computer is refused for, too.
fn refusal_on_conn(
    conn: &Connection,
    allow: &PageAllow,
    sign_ins: &[SignIn],
) -> rusqlite::Result<Option<PageAllowRefused>> {
    match &allow.what {
        PageChoice::Tool { connection, name } => {
            if destructive_tool_allow_forbidden_on(conn, OWNER, connection, name)? {
                return Ok(Some(PageAllowRefused::Destructive));
            }
            let rule = NewTargetRule {
                holder: RuleHolder::Agent(allow.agent_id.clone()),
                action: name.clone(),
                target: RuleTarget::Action,
                effect: RuleEffect::Allow,
                made_by: RuleOrigin::App,
            };
            Ok(covering_target_deny_on(conn, OWNER, connection, &rule)?
                .map(|deny| PageAllowRefused::StoppedByDeny(Box::new(deny))))
        }
        PageChoice::Email { accounts, to } => {
            let checked = email_rules::check_permission_on_conn(
                conn,
                OWNER,
                accounts,
                sign_ins,
                &allow.agent_id,
                to,
            )?;
            Ok(checked.err().map(PageAllowRefused::Email))
        }
    }
}

impl PlexusStore {
    /// What a person can sign for this "Always allow", or `None` when it can only count on this
    /// computer.
    pub fn page_allow_to_sign(&self, allow: &PageAllow) -> Result<Option<AllowToSign>, StoreError> {
        self.inner.with_read(|conn| {
            let Some(parts) = parts_on_conn(conn, allow)? else {
                return Ok(None);
            };
            let mut rows = Vec::new();
            let mut subjects = BTreeSet::new();
            for part in parts {
                let Some((definition_digest, reads)) = definition_on_conn(conn, &part)? else {
                    return Ok(None);
                };
                subjects.insert(match &part.what {
                    What::Tool(_) => part.package.clone(),
                    What::Email { account, .. } => account_subject(&part.package, account),
                });
                let unasked = Unasked {
                    agent_id: allow.agent_id.clone(),
                    package: part.package,
                    what: part.what,
                    definition_digest,
                };
                rows.push((unasked, reads));
            }
            let subject_names = crate::permissions::subject_names_on_conn(conn, subjects)?;
            Ok(Some(AllowToSign {
                rows,
                subject_names,
            }))
        })
    }

    /// Take in the "Always allow" that a person signed on a page. It's taken whole or not at
    /// all. The same permissions of this computer alone end with it, and each row leaves an
    /// audit row, all in one transaction.
    ///
    /// The same container can come again when its answer got lost. It then changes nothing, and
    /// it's refused once the person has taken the permission away.
    pub fn fleet_take_page_allow(
        &self,
        container: &[u8],
        allow: &PageAllow,
        sign_ins: &[SignIn],
        actor: AuditActor<'_>,
        moment: FleetMoment<'_>,
    ) -> Result<Result<PageAllowTaken, PageAllowRefused>, StoreError> {
        const INVALID: PageAllowRefused = PageAllowRefused::Record(GrantRefused::Invalid);
        let Some(grant) = SignedGrant::read(container) else {
            return Ok(Err(INVALID));
        };
        let Some(signed) = &grant.always else {
            return Ok(Err(INVALID));
        };
        self.fleet_write(|conn| {
            let mut document = Document::read(conn)?;
            if !document.is_addressed_by(&grant) {
                return Ok(Err(INVALID));
            }
            let Some(parts) = parts_on_conn(conn, allow)? else {
                return Ok(Err(INVALID));
            };
            let is_part = |unasked: &Unasked, part: &Part| {
                unasked.agent_id == allow.agent_id
                    && unasked.package == part.package
                    && unasked.what == part.what
            };
            // A record never holds the same row twice, so this many are exactly these.
            if signed.len() != parts.len()
                || !parts
                    .iter()
                    .all(|part| signed.iter().any(|unasked| is_part(unasked, part)))
            {
                return Ok(Err(INVALID));
            }
            if let Some(refused) = refusal_on_conn(conn, allow, sign_ins)? {
                return Ok(Err(refused));
            }
            let counted = fleet_allows::read_on_conn(conn)?;
            let counted = |part: &Part| counted.iter().any(|allow| is_part(&allow.unasked, part));
            for part in parts.iter().filter(|part| !counted(part)) {
                if definition_on_conn(conn, part)?.is_none() {
                    return Ok(Err(PageAllowRefused::Record(GrantRefused::Changed)));
                }
            }

            let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
            let (step, if_it_doesnt_count) =
                match document.deliver_now(&guard, container, &grant.id, moment) {
                    Ok(delivered) => delivered,
                    Err(refused) => return Ok(Err(PageAllowRefused::Record(refused))),
                };
            let rows = step.in_effect.as_ref().map(|effect| effect.rows.as_slice());
            let counting = allows_in(rows.unwrap_or_default(), |grant, row_key| {
                guard.rules().counts_here(grant, row_key)
            });
            let ours: Vec<_> = counting
                .iter()
                .filter(|(allow, _)| allow.grant_id == grant.id)
                .collect();
            if ours.iter().any(|(_, paused)| *paused) {
                return Ok(Err(PageAllowRefused::Record(GrantRefused::CatchingUp)));
            }
            if ours.len() != parts.len() || retired_on_conn(conn)?.contains(&allow.agent_id) {
                return Ok(Err(PageAllowRefused::Record(if_it_doesnt_count)));
            }

            // If other records give the same, the pages name the one with the smallest id.
            let mut listed: Vec<SharedAllow> =
                counting.into_iter().map(|(allow, _)| allow).collect();
            listed.sort_by(|a, b| (&a.grant_id, &a.row_key).cmp(&(&b.grant_id, &b.row_key)));
            let listed = one_for_each(listed);
            let mut row_ids = Vec::new();
            let mut is_new = false;
            for part in &parts {
                let row_id = listed
                    .iter()
                    .find(|allow| is_part(&allow.unasked, part))
                    .expect("this record gives it")
                    .id();
                let added = !counted(part);
                is_new |= added;
                target_rules::record_rule_change(
                    conn,
                    RuleChange {
                        owner: OWNER,
                        actor,
                        connection: &part.connection,
                        agent_id: Some(&allow.agent_id),
                        rule_id: &row_id,
                        operation: "rule_add",
                        applied: added,
                        applied_reason: "applied",
                        now: moment.now_ms,
                    },
                )?;
                row_ids.push(row_id);
            }
            let applied =
                self.apply_step_on_conn(conn, &mut document, guard.rules(), step, false, moment)?;
            Ok(Ok(PageAllowTaken {
                step: document.stepped(conn, &guard, applied, moment)?,
                row_ids,
                is_new,
            }))
        })
    }
}
