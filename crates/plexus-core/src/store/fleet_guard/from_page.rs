//! "Always allow" that a person adds on a page of an app and signs for all of their computers.
//!
//! The app first asks what can be signed, and hands it back signed. In between a tool can
//! change, a "Don't allow" can arrive, or the person can take the permission away again. So the
//! second step looks at everything once more, in the transaction that takes the record in.

use super::signed::GrantRefused;
use super::*;
use crate::fleet_guard::unasked::{Unasked, What};
use crate::fleet_guard::{AllowToSign, SignedGrant};
use crate::storage::catalog_plugins::{described_for_call_on_conn, OWNER};
use crate::storage::fleet_allows::{allows_in, one_for_each, SharedAllow};
use crate::storage::fleet_denies::packages_on_conn;
use crate::storage::target_rules::{
    self, covering_target_deny_on, destructive_tool_allow_forbidden_on, CoveringDeny,
    NewTargetRule, RuleChange, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};

/// The tool that a person always allows one Fonso on a page of an app.
#[derive(Debug, Clone)]
pub struct PageAllow {
    pub agent_id: String,
    pub connection: String,
    pub tool: String,
}

/// Why a signed "Always allow" from a page wasn't taken. Nothing of it is kept then.
#[derive(Debug)]
pub enum PageAllowRefused {
    Record(GrantRefused),
    StoppedByDeny(Box<CoveringDeny>),
    /// The tool asks each time, whatever a person allows.
    Destructive,
}

/// An "Always allow" from a page that counts now.
#[derive(Debug)]
pub struct PageAllowTaken {
    pub step: FleetStep,
    /// The id of its row on the pages.
    pub row_id: String,
    /// Whether it didn't count before on all of the computers.
    pub is_new: bool,
}

/// The plugin that a record names in the place of the connection. `None` when the connection isn't
/// a plugin from the catalog. Only such a plugin has a name that means the same on another
/// computer.
fn package_on_conn(conn: &Connection, allow: &PageAllow) -> rusqlite::Result<Option<String>> {
    Ok(packages_on_conn(conn, OWNER, Some(&allow.connection))?.remove(&allow.connection))
}

/// The digest that a person signs for this tool now, and whether it only reads. `None` when the
/// permission can't count on several computers.
fn definition_on_conn(
    conn: &Connection,
    allow: &PageAllow,
    package: &str,
) -> rusqlite::Result<Option<(String, bool)>> {
    // Whoever calls a tool destructive here wants to be asked.
    if destructive_tool_allow_forbidden_on(conn, OWNER, &allow.connection, &allow.tool)? {
        return Ok(None);
    }
    let plugin = described_for_call_on_conn(conn, package, &allow.tool)?;
    Ok(plugin.and_then(|plugin| {
        let (digest, reads) = plugin.definition(&What::Tool(allow.tool.clone()))?;
        Some((digest.to_owned(), reads))
    }))
}

/// What a rule of this computer is refused for, too.
fn refusal_on_conn(
    conn: &Connection,
    allow: &PageAllow,
) -> rusqlite::Result<Option<PageAllowRefused>> {
    if destructive_tool_allow_forbidden_on(conn, OWNER, &allow.connection, &allow.tool)? {
        return Ok(Some(PageAllowRefused::Destructive));
    }
    let rule = NewTargetRule {
        holder: RuleHolder::Agent(allow.agent_id.clone()),
        action: allow.tool.clone(),
        target: RuleTarget::Action,
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    };
    Ok(
        covering_target_deny_on(conn, OWNER, &allow.connection, &rule)?
            .map(|deny| PageAllowRefused::StoppedByDeny(Box::new(deny))),
    )
}

impl PlexusStore {
    /// What a person can sign for this "Always allow", or `None` when it can only count on this
    /// computer.
    pub fn page_allow_to_sign(&self, allow: &PageAllow) -> Result<Option<AllowToSign>, StoreError> {
        self.inner.with_read(|conn| {
            let Some(package) = package_on_conn(conn, allow)? else {
                return Ok(None);
            };
            let Some((definition_digest, reads)) = definition_on_conn(conn, allow, &package)?
            else {
                return Ok(None);
            };
            let subjects = BTreeSet::from([package.clone()]);
            let subject_names = crate::permissions::subject_names_on_conn(conn, subjects)?;
            Ok(Some(AllowToSign {
                unasked: Unasked {
                    agent_id: allow.agent_id.clone(),
                    package,
                    what: What::Tool(allow.tool.clone()),
                    definition_digest,
                },
                reads,
                subject_names,
            }))
        })
    }

    /// Take in the "Always allow" that a person signed on a page. The same permission of
    /// this computer alone ends with it, and it leaves an audit row, all in one transaction.
    ///
    /// The same container can come again when its answer got lost. It then changes nothing, and
    /// it's refused once the person has taken the permission away.
    pub fn fleet_take_page_allow(
        &self,
        container: &[u8],
        allow: &PageAllow,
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
            let Some(package) = package_on_conn(conn, allow)? else {
                return Ok(Err(INVALID));
            };
            let is_this = |unasked: &Unasked| {
                unasked.agent_id == allow.agent_id
                    && unasked.package == package
                    && matches!(&unasked.what, What::Tool(tool) if *tool == allow.tool)
            };
            if !matches!(signed.as_slice(), [unasked] if is_this(unasked)) {
                return Ok(Err(INVALID));
            }
            if let Some(refused) = refusal_on_conn(conn, allow)? {
                return Ok(Err(refused));
            }
            let is_new = !fleet_allows::read_on_conn(conn)?
                .iter()
                .any(|counted| is_this(&counted.unasked));
            if is_new && definition_on_conn(conn, allow, &package)?.is_none() {
                return Ok(Err(PageAllowRefused::Record(GrantRefused::Changed)));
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
            if ours.is_empty() || retired_on_conn(conn)?.contains(&allow.agent_id) {
                return Ok(Err(PageAllowRefused::Record(if_it_doesnt_count)));
            }

            // If other records give the same, the pages name the one with the smallest id.
            let mut listed: Vec<SharedAllow> =
                counting.into_iter().map(|(allow, _)| allow).collect();
            listed.sort_by(|a, b| (&a.grant_id, &a.row_key).cmp(&(&b.grant_id, &b.row_key)));
            let row_id = one_for_each(listed)
                .iter()
                .find(|allow| is_this(&allow.unasked))
                .expect("this record gives it")
                .id();
            target_rules::record_rule_change(
                conn,
                RuleChange {
                    owner: OWNER,
                    actor,
                    connection: &allow.connection,
                    agent_id: Some(&allow.agent_id),
                    rule_id: &row_id,
                    operation: "rule_add",
                    applied: is_new,
                    applied_reason: "applied",
                    now: moment.now_ms,
                },
            )?;
            let applied =
                self.apply_step_on_conn(conn, &mut document, guard.rules(), step, false, moment)?;
            Ok(Ok(PageAllowTaken {
                step: document.stepped(conn, &guard, applied, moment)?,
                row_id,
                is_new,
            }))
        })
    }
}
