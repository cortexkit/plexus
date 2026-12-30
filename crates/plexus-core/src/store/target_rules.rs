//! Standing target and action rules owned by a connection principal.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

use super::fleet_allows::CallAllows;
use super::fleet_denies::{CallDenies, SharedDeny};
use super::fleet_guard::{PlaceForDenies, SharedRows};
use super::history_reports::{Press, PressBy, RuleNames};
use super::*;
use crate::federated::card::CallerIdentity;
use crate::governance::Denial;
use crate::manifest::TargetKind;
use crate::permissions::{added_rule_row, added_shared_deny_row};
use crate::rule_journal;
use crate::targets::{Target, TargetScope};
use rusqlite::{params, Row, Transaction};

#[path = "target_rules/covering.rs"]
pub(crate) mod covering;
#[path = "target_rules/offer.rs"]
mod offer;
pub(crate) use covering::stopped_while_paused_on_conn;
pub use covering::CoveringDeny;
pub(super) use covering::{covering_deny_on, stopped_rules_on_conn, Allowed};
pub(crate) use offer::{
    Declaration, OfferedRule, PairedRuleHolder, PairedRuleOffer, Reach, RuleOffer, SignableChoice,
    ALWAYS_ACTION, ALWAYS_EXACT, ALWAYS_SCOPE,
};

/// A standing rule's holder. `AnyLocal` covers calls from agents on this
/// computer, not calls from a paired computer. A denial for it also stops
/// module-only calls; see [`rule_applies`].
/// For an invocation, use the identity stamped by the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleHolder {
    Agent(String),
    Module,
    AnyLocal,
    Paired {
        caller: CallerIdentity,
        selector: String,
    },
}

impl RuleHolder {
    /// Name a local holder using a fleet label supplied by the module, if known.
    /// Paired holders use the pairing's peer name instead.
    pub fn local_label(&self, fleet_label: Option<&str>) -> Option<String> {
        use crate::text::bounded_label;
        Some(match self {
            Self::Agent(id) => fleet_label
                .and_then(|label| bounded_label(label, 200))
                .unwrap_or_else(|| {
                    format!(
                        "a Fonso ({})",
                        bounded_label(id, 186).unwrap_or_else(|| "unknown".into())
                    )
                }),
            Self::AnyLocal => "any Fonso".into(),
            Self::Module => "calls made without a Fonso".into(),
            Self::Paired { .. } => return None,
        })
    }
}

/// Who makes a call: the holder that rules of this computer name, and the Fonso that a shared
/// "Don't allow" names.
#[derive(Clone, Copy)]
pub(crate) struct RuleCaller<'a> {
    pub holder: &'a RuleHolder,
    /// For a paired caller, the Fonso that its claim names; see `federated::acting_fonso`.
    pub fonso: Option<&'a str>,
    /// Plexus reads for a watch by itself. No program makes this call.
    pub watch: bool,
}

/// A local call. A paired one has to say its Fonso, because the holder of a worker doesn't.
impl<'a> From<&'a RuleHolder> for RuleCaller<'a> {
    fn from(holder: &'a RuleHolder) -> Self {
        let fonso = match holder {
            RuleHolder::Agent(id) => Some(id.as_str()),
            _ => None,
        };
        Self {
            holder,
            fonso,
            watch: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum LocalRuleHolder {
    Agent { agent_id: String },
    Module,
}

impl LocalRuleHolder {
    pub(crate) fn new(agent_id: Option<&str>) -> Self {
        match agent_id {
            Some(agent_id) => Self::Agent {
                agent_id: agent_id.into(),
            },
            None => Self::Module,
        }
    }

    pub(crate) fn agent_id(&self) -> Option<&str> {
        match self {
            Self::Agent { agent_id } => Some(agent_id),
            Self::Module => None,
        }
    }

    pub(crate) fn as_rule_holder(&self) -> RuleHolder {
        match self {
            Self::Agent { agent_id } => RuleHolder::Agent(agent_id.clone()),
            Self::Module => RuleHolder::Module,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleTarget {
    Action,
    Target {
        kind: TargetKind,
        scope: TargetScope,
        value: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEffect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOrigin {
    App,
    Card(String),
    Migration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTargetRule {
    pub holder: RuleHolder,
    pub action: String,
    pub target: RuleTarget,
    pub effect: RuleEffect,
    pub made_by: RuleOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRule {
    pub rule_id: String,
    pub connection_id: String,
    pub rule: NewTargetRule,
    pub created_at_ms: i64,
}

const RULE_COLUMNS: &str =
    "rule_id,connection_id,holder_kind,holder_id,action,kind,scope,value,effect,made_by,created_at_ms";

#[derive(Debug, PartialEq, Eq)]
pub enum AddRuleOutcome {
    DestructiveToolAllowForbidden,
    StoppedByDeny(Box<CoveringDeny>),
    Applied(String),
    Unchanged(String),
    /// A "Don't allow" that counts on all of the person's computers now.
    Shared {
        /// Its row on the pages.
        row_id: String,
        /// Whether nobody had said it before.
        added: bool,
    },
    ConnectionNotFound,
    InvalidRule,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RevokeRuleOutcome {
    Applied,
    Unchanged,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: String,
    pub effect: RuleEffect,
}

impl RuleMatch {
    pub(super) fn shared(deny: &SharedDeny) -> Self {
        Self {
            rule_id: deny.rule_id(),
            effect: RuleEffect::Deny,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TargetRuleMatches {
    Action(Option<RuleMatch>),
    Targets(Vec<Option<RuleMatch>>),
}

impl TargetRuleMatches {
    pub(crate) fn uncovered<'a>(
        &'a self,
        targets: &'a [Target],
    ) -> impl Iterator<Item = &'a Target> {
        let winners = match self {
            Self::Action(_) => &[][..],
            Self::Targets(winners) => winners.as_slice(),
        };
        targets
            .iter()
            .zip(winners)
            .filter_map(|(target, winner)| winner.is_none().then_some(target))
    }

    pub(crate) fn first_deny(&self) -> Option<&RuleMatch> {
        self.winners()
            .find(|winner| winner.effect == RuleEffect::Deny)
    }

    pub(crate) fn covers_call(&self) -> bool {
        let allows = |winner: &Option<RuleMatch>| {
            winner
                .as_ref()
                .is_some_and(|winner| winner.effect == RuleEffect::Allow)
        };
        match self {
            Self::Action(winner) => allows(winner),
            Self::Targets(winners) => winners.iter().all(allows),
        }
    }

    pub(crate) fn first_allow(&self) -> Option<&RuleMatch> {
        self.winners()
            .find(|winner| winner.effect == RuleEffect::Allow)
    }

    fn winners(&self) -> impl Iterator<Item = &RuleMatch> {
        let slots = match self {
            Self::Action(winner) => std::slice::from_ref(winner),
            Self::Targets(winners) => winners.as_slice(),
        };
        slots.iter().flatten()
    }
}

/// Facts from the approved argument snapshot, used to read live rules in the
/// same transaction as the reservation claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TargetRuleCheck {
    pub holder: RuleHolder,
    /// See [`RuleCaller`], for this and for `watch`.
    pub fonso: Option<String>,
    pub watch: bool,
    pub targets: Vec<Target>,
    pub email_sender: Option<crate::email::Account>,
    pub requires_rule_allow: bool,
    pub include_card_allows: bool,
}

impl PlexusStore {
    pub fn destructive_tool_allow_forbidden(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
    ) -> Result<bool, StoreError> {
        self.inner
            .with_read(|conn| destructive_tool_allow_forbidden_on(conn, owner, connection, action))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_local_rules(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
        holder: &LocalRuleHolder,
        watch: bool,
        targets: &[Target],
        approved_id: Option<&str>,
        include_card_allows: bool,
    ) -> Result<TargetRuleMatches, Denial> {
        let holder = holder.as_rule_holder();
        let caller = RuleCaller {
            watch,
            ..RuleCaller::from(&holder)
        };
        let Some(id) = approved_id else {
            return self.match_target_rules_for_call(
                owner,
                connection,
                action,
                caller,
                targets,
                include_card_allows,
            );
        };
        self.inner
            .with_conn_fenced(|conn| {
                let matches = match_target_rules_for_call_on(
                    conn,
                    owner,
                    connection,
                    action,
                    caller,
                    targets,
                    include_card_allows,
                )?;
                if matches.first_deny().is_some() {
                    super::requests_store::retire_target_denied_on_conn(conn, owner, id)?;
                }
                Ok(matches)
            })
            .map_err(|_| Denial::StoreFailure)
    }

    /// Add a rule to the owner's connection after the caller has authorized
    /// the change. Equivalent live rules return their existing id.
    pub fn add_target_rule(
        &self,
        owner: &str,
        connection: &str,
        rule: &NewTargetRule,
    ) -> Result<AddRuleOutcome, StoreError> {
        self.add_target_rule_audited(owner, connection, rule, owner_rule_actor(owner), None)
    }

    /// Store the rule under the connection's owner and record the app that
    /// asked for it as the audit actor, not as the owner.
    ///
    /// With a place, a "Don't allow" becomes one for all of the person's
    /// computers in the same transaction, if it can.
    pub fn add_target_rule_audited(
        &self,
        owner: &str,
        connection: &str,
        rule: &NewTargetRule,
        actor: AuditActor<'_>,
        place: Option<PlaceForDenies>,
    ) -> Result<AddRuleOutcome, StoreError> {
        self.add_target_rule_with_history(owner, connection, rule, actor, place, None)
    }

    /// Like [`Self::add_target_rule_audited`]. With a `history`, a person pressed there, and the
    /// history hears about a rule that is new.
    pub fn add_target_rule_with_history(
        &self,
        owner: &str,
        connection: &str,
        rule: &NewTargetRule,
        actor: AuditActor<'_>,
        place: Option<PlaceForDenies>,
        history: Option<(PressBy, &RuleNames)>,
    ) -> Result<AddRuleOutcome, StoreError> {
        let journal = self.restriction_journal();
        let add = |conn: &Connection| {
            // A deny may have been added while the person was verifying.
            if let Some(deny) = covering_target_deny_on(conn, owner, connection, rule)? {
                return Ok(AddRuleOutcome::StoppedByDeny(Box::new(deny)));
            }
            let outcome =
                add_target_rule_on_conn_as(conn, owner, connection, rule, now_ms(), actor)?;
            // Also when the rule was there already: a restored store can still
            // hold one the person revoked, and adding it again makes it their
            // last word.
            if let AddRuleOutcome::Applied(id) | AddRuleOutcome::Unchanged(id) = &outcome {
                restrictions::record_deny_rule(conn, journal.as_deref(), id, true)?;
            }
            Ok(outcome)
        };
        let reported = Cell::new(false);
        let report = |conn: &Connection, outcome: &AddRuleOutcome, shared: &SharedRows| {
            let (Some((from, names)), AddRuleOutcome::Applied(id)) = (history, outcome) else {
                return Ok(());
            };
            let (shared, now) = (shared.get(id), now_ms());
            let row = history_reports::snapshot(|| match shared {
                Some(row) if row.is_new => {
                    added_shared_deny_row(self, conn, &row.row_id, names, now)
                }
                // The same "Don't allow" counted on all computers already.
                Some(_) => Ok(None),
                None => added_rule_row(conn, owner, connection, id, names),
            });
            let rows = row.flatten().into_iter().collect();
            let press = Press::RuleAdded;
            let queued = history_reports::enqueue(conn, now, press, from, shared.is_some(), rows)?;
            reported.set(queued);
            Ok(())
        };
        if rule.effect == RuleEffect::Allow {
            let outcome = self.inner.with_conn_fenced(|tx| {
                let outcome = add(tx)?;
                report(tx, &outcome, &SharedRows::new())?;
                Ok(outcome)
            })?;
            self.wake_history_reports(reported.get());
            return Ok(outcome);
        }
        let (outcome, mut shared) = self.write_deny(place, add, report)?;
        self.wake_history_reports(reported.get());
        let was_there = matches!(outcome, AddRuleOutcome::Unchanged(_));
        Ok(match &outcome {
            AddRuleOutcome::Applied(id) | AddRuleOutcome::Unchanged(id) => {
                match shared.remove(id) {
                    Some(row) => AddRuleOutcome::Shared {
                        row_id: row.row_id,
                        added: row.is_new && !was_there,
                    },
                    None => outcome,
                }
            }
            _ => outcome,
        })
    }

    /// Find a live deny that would make a proposed allow ineffective.
    pub fn covering_target_deny(
        &self,
        owner: &str,
        connection: &str,
        rule: &NewTargetRule,
    ) -> Result<Option<CoveringDeny>, StoreError> {
        self.inner
            .with_read(|conn| covering_target_deny_on(conn, owner, connection, rule))
    }

    pub fn revoke_target_rule(
        &self,
        owner: &str,
        rule_id: &str,
    ) -> Result<RevokeRuleOutcome, StoreError> {
        self.revoke_target_rule_audited(owner, rule_id, owner_rule_actor(owner))
    }

    /// Revoke the owner's rule while recording the route that requested it.
    pub(crate) fn revoke_target_rule_audited(
        &self,
        owner: &str,
        rule_id: &str,
        actor: AuditActor<'_>,
    ) -> Result<RevokeRuleOutcome, StoreError> {
        self.inner.with_conn_fenced(|tx| {
            self.revoke_target_rule_on(tx, owner, rule_id, actor, RevokeReason::Requested)
        })
    }

    pub(super) fn revoke_target_rule_on(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        rule_id: &str,
        actor: AuditActor<'_>,
        reason: RevokeReason,
    ) -> rusqlite::Result<RevokeRuleOutcome> {
        let journal = self
            .grant_journal
            .as_ref()
            .map(|path| path.with_file_name(rule_journal::NAME));
        let outcome = revoke_target_rule_on_conn(
            tx,
            owner,
            rule_id,
            now_ms(),
            journal.as_deref(),
            actor,
            reason,
        )?;
        if outcome == RevokeRuleOutcome::Applied {
            let journal = self.restriction_journal();
            restrictions::record_deny_rule(tx, journal.as_deref(), rule_id, false)?;
        }
        Ok(outcome)
    }

    /// Withdraw every standing permission that names exactly this tool, after
    /// the service behind the plugin changed it: allow rules for any holder or
    /// target, email rules that let a Fonso send with it, and an `allow`
    /// policy. The person allowed the tool as it was before the change. Deny
    /// rules, block and ask-first policies, and anything written for all tools
    /// (`*`) stay.
    pub(super) fn withdraw_allows_for_changed_tool(
        &self,
        tx: &Transaction<'_>,
        owner: &str,
        connection: &str,
        action: &str,
    ) -> rusqlite::Result<()> {
        let actor = AuditActor {
            kind: "plexus",
            principal: owner,
        };
        let ids = |sql: &str| -> rusqlite::Result<Vec<String>> {
            tx.prepare(sql)?
                .query_map((owner, connection, action), |row| row.get(0))?
                .collect()
        };
        super::grants_store::remove_allow_policies_for_changed_tool(tx, owner, connection, action)?;
        for id in ids(
            "SELECT rule_id FROM target_rules WHERE owner=?1 AND connection_id=?2 AND action=?3
               AND effect='allow' AND revoked_at_ms IS NULL ORDER BY rule_id",
        )? {
            self.revoke_target_rule_on(tx, owner, &id, actor, RevokeReason::ToolChanged)?;
        }
        for id in ids(
            "SELECT rule_id FROM email_rules WHERE owner=?1 AND connection_id=?2
               AND EXISTS(SELECT 1 FROM json_each(actions_json) WHERE value=?3)
               AND effect='allow' AND revoked_at_ms IS NULL ORDER BY rule_id",
        )? {
            self.revoke_email_rule_on(tx, owner, &id, actor, RevokeReason::ToolChanged)?;
        }
        Ok(())
    }

    /// True for a rule tombstone, false for a live rule, and `None` for an
    /// unknown id. An idempotent revoke should not ask for presence again.
    pub fn target_rule_revoked(
        &self,
        owner: &str,
        rule_id: &str,
    ) -> Result<Option<bool>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT revoked_at_ms IS NOT NULL FROM target_rules WHERE owner=?1 AND rule_id=?2",
                (owner, rule_id),
                |row| row.get(0),
            )
            .optional()
        })
    }

    pub fn list_target_rules(
        &self,
        owner: &str,
        connection: Option<&str>,
    ) -> Result<Vec<TargetRule>, StoreError> {
        self.inner
            .with_read(|conn| live_rules_on_conn(conn, owner, connection, None))
    }

    /// Read live rules once for the call. Target winners follow the input
    /// order, and a targetless action considers only action rules.
    pub fn match_target_rules(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
        holder: &RuleHolder,
        targets: &[Target],
    ) -> Result<TargetRuleMatches, Denial> {
        self.match_target_rules_for_call(owner, connection, action, holder, targets, true)
    }

    pub(crate) fn match_target_rules_for_call<'a>(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
        caller: impl Into<RuleCaller<'a>>,
        targets: &[Target],
        include_card_allows: bool,
    ) -> Result<TargetRuleMatches, Denial> {
        self.inner
            .with_read(|conn| {
                match_target_rules_for_call_on(
                    conn,
                    owner,
                    connection,
                    action,
                    caller,
                    targets,
                    include_card_allows,
                )
            })
            .map_err(|_| Denial::StoreFailure)
    }

    pub(crate) fn match_generic_denies<'a>(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
        caller: impl Into<RuleCaller<'a>>,
        targets: &[Target],
    ) -> Result<TargetRuleMatches, Denial> {
        self.inner
            .with_read(|conn| {
                match_generic_denies_on(conn, owner, connection, action, caller, targets)
            })
            .map_err(|_| Denial::StoreFailure)
    }
}

impl TargetRuleCheck {
    pub(super) fn caller(&self) -> RuleCaller<'_> {
        RuleCaller {
            holder: &self.holder,
            fonso: self.fonso.as_deref(),
            watch: self.watch,
        }
    }

    /// Whether rules of this computer can speak about the call. Of a paired call without a
    /// destination only a shared "Don't allow" does.
    pub(super) fn has_destinations(&self) -> bool {
        self.email_sender.is_some() || !self.targets.is_empty()
    }

    pub(super) fn evaluate(
        &self,
        conn: &Connection,
        reservation: &ReservationRecord,
    ) -> rusqlite::Result<TargetRuleMatches> {
        if let Some(account) = &self.email_sender {
            return super::email_rules::match_rules_and_denies_on(
                conn,
                &reservation.principal,
                &reservation.connection_id,
                &reservation.action,
                self.caller(),
                account,
                &self.targets,
            );
        }
        match_target_rules_for_call_on(
            conn,
            &reservation.principal,
            &reservation.connection_id,
            &reservation.action,
            self.caller(),
            &self.targets,
            self.include_card_allows,
        )
    }
}

/// An approval can add its allow rules in the same transaction that settles the
/// card. A deny rule must go through `PlexusStore::add_target_rule_audited`,
/// which records it so that it survives the restore of an older database.
pub(crate) fn add_target_rule_on_conn(
    tx: &Connection,
    owner: &str,
    connection: &str,
    rule: &NewTargetRule,
    now: i64,
) -> rusqlite::Result<AddRuleOutcome> {
    add_target_rule_on_conn_as(tx, owner, connection, rule, now, owner_rule_actor(owner))
}

pub(super) fn add_target_rule_on_conn_as(
    tx: &Connection,
    owner: &str,
    connection: &str,
    rule: &NewTargetRule,
    now: i64,
    actor: AuditActor<'_>,
) -> rusqlite::Result<AddRuleOutcome> {
    add_target_rule_because(tx, owner, connection, rule, now, actor, "applied")
}

/// `applied_reason` is what the audit says about a rule that wasn't there before.
pub(super) fn add_target_rule_because(
    tx: &Connection,
    owner: &str,
    connection: &str,
    rule: &NewTargetRule,
    now: i64,
    actor: AuditActor<'_>,
    applied_reason: &'static str,
) -> rusqlite::Result<AddRuleOutcome> {
    let (holder_kind, holder_id) = rule.holder.storage_key();
    let made_by = match &rule.made_by {
        RuleOrigin::App => "app".into(),
        RuleOrigin::Migration => "migration".into(),
        RuleOrigin::Card(card_ref) if !card_ref.is_empty() => format!("card:{card_ref}"),
        RuleOrigin::Card(_) => return Ok(AddRuleOutcome::InvalidRule),
    };
    if rule.action.is_empty() || holder_id.as_deref() == Some("") {
        return Ok(AddRuleOutcome::InvalidRule);
    }
    let (kind, scope, value) = match &rule.target {
        RuleTarget::Action if matches!(&rule.holder, RuleHolder::Paired { .. }) => {
            return Ok(AddRuleOutcome::InvalidRule);
        }
        RuleTarget::Action => (None, None, None),
        RuleTarget::Target { kind, scope, value } => {
            let Some(value) = kind.normalize_rule_value(*scope, value) else {
                return Ok(AddRuleOutcome::InvalidRule);
            };
            let kind = match kind {
                TargetKind::Email => "email",
                TargetKind::WebHost => "web.host",
            };
            let scope = match scope {
                TargetScope::Exact => "exact",
                TargetScope::Domain => "domain",
            };
            (Some(kind), Some(scope), Some(value))
        }
    };
    let connection_exists = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM connections WHERE principal=?1 AND connection_id=?2)",
        (owner, connection),
        |row| row.get::<_, bool>(0),
    )?;
    if !connection_exists {
        return Ok(AddRuleOutcome::ConnectionNotFound);
    }
    if rule.effect == RuleEffect::Allow
        && destructive_tool_allow_forbidden_on(tx, owner, connection, &rule.action)?
    {
        return Ok(AddRuleOutcome::DestructiveToolAllowForbidden);
    }
    let effect = match rule.effect {
        RuleEffect::Allow => "allow",
        RuleEffect::Deny => "deny",
    };
    let existing: Option<String> = tx
        .query_row(
            "SELECT rule_id FROM target_rules WHERE owner=?1 AND connection_id=?2 AND action=?3
           AND holder_kind=?4 AND holder_id IS ?5 AND kind IS ?6 AND scope IS ?7 AND value IS ?8
           AND effect=?9 AND revoked_at_ms IS NULL",
            params![
                owner,
                connection,
                rule.action,
                holder_kind,
                holder_id,
                kind,
                scope,
                value,
                effect
            ],
            |row| row.get(0),
        )
        .optional()?;
    let (id, applied) = if let Some(id) = existing {
        (id, false)
    } else {
        let id = new_id("plxr");
        tx.execute(
            "INSERT INTO target_rules (rule_id,owner,connection_id,action,holder_kind,holder_id,kind,scope,value,effect,made_by,created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![id, owner, connection, rule.action, holder_kind, holder_id, kind, scope, value, effect, made_by, now],
        )?;
        (id, true)
    };
    let agent_id = match &rule.holder {
        RuleHolder::Agent(id) => Some(id.as_str()),
        _ => None,
    };
    record_rule_change(
        tx,
        RuleChange {
            owner,
            actor,
            connection,
            agent_id,
            rule_id: &id,
            operation: "rule_add",
            applied,
            applied_reason,
            now,
        },
    )?;
    if rule.effect == RuleEffect::Deny {
        super::open_questions::end_unfounded_questions_on_conn(tx)?;
    }
    Ok(if applied {
        AddRuleOutcome::Applied(id)
    } else {
        AddRuleOutcome::Unchanged(id)
    })
}

pub(super) fn revoke_target_rule_on_conn(
    tx: &Connection,
    owner: &str,
    rule_id: &str,
    now: i64,
    journal: Option<&Path>,
    actor: AuditActor<'_>,
    reason: RevokeReason,
) -> rusqlite::Result<RevokeRuleOutcome> {
    let row: Option<(String, Option<String>, String)> = tx
        .query_row(
            "SELECT connection_id, CASE WHEN holder_kind='agent' THEN holder_id END, effect
         FROM target_rules WHERE owner=?1 AND rule_id=?2",
            (owner, rule_id),
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((connection, agent_id, effect)) = row else {
        return Ok(RevokeRuleOutcome::NotFound);
    };
    let applied = tx.execute(
        "UPDATE target_rules SET revoked_at_ms=?3 WHERE owner=?1 AND rule_id=?2 AND revoked_at_ms IS NULL",
        (owner, rule_id, now),
    )? != 0;
    record_rule_change(
        tx,
        RuleChange {
            owner,
            actor,
            connection: &connection,
            agent_id: agent_id.as_deref(),
            rule_id,
            operation: "rule_revoke",
            applied,
            applied_reason: reason.applied_code(),
            now,
        },
    )?;
    // Sync before the transaction commits. If the journal write fails, roll
    // back the rule change, reservation fence and audit row together.
    if let Some(path) = journal.filter(|_| applied && effect == "allow") {
        rule_journal::append(
            path,
            &[rule_journal::Revocation {
                rule_id: rule_id.into(),
                revoked_at_ms: now,
            }],
        )?;
    }
    Ok(if applied {
        RevokeRuleOutcome::Applied
    } else {
        RevokeRuleOutcome::Unchanged
    })
}

/// Let a "Don't allow" count again whose shared one ended with the group. False
/// when there is nothing to bring back: its connection is gone, or the person
/// has said the same again since.
pub(super) fn bring_back_deny_on_conn(
    conn: &Connection,
    owner: &str,
    rule_id: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT r.connection_id, CASE WHEN r.holder_kind='agent' THEN r.holder_id END
             FROM target_rules r JOIN connections c
               ON c.principal=r.owner AND c.connection_id=r.connection_id
             WHERE r.owner=?1 AND r.rule_id=?2 AND r.effect='deny'",
            (owner, rule_id),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((connection, agent_id)) = row else {
        return Ok(false);
    };
    // The index over live rules refuses a second one that says the same.
    let applied = conn.execute(
        "UPDATE OR IGNORE target_rules SET revoked_at_ms=NULL
         WHERE owner=?1 AND rule_id=?2 AND revoked_at_ms IS NOT NULL",
        (owner, rule_id),
    )? != 0;
    if applied {
        record_rule_change(
            conn,
            RuleChange {
                owner,
                actor: PLEXUS_ACTOR,
                connection: &connection,
                agent_id: agent_id.as_deref(),
                rule_id,
                operation: "rule_add",
                applied,
                applied_reason: GROUP_LEFT_REASON,
                now,
            },
        )?;
    }
    Ok(applied)
}

pub(crate) fn replay_rule_revocation(
    tx: &Transaction<'_>,
    entry: &rule_journal::Revocation,
) -> rusqlite::Result<()> {
    // Rule ids are fresh on creation, so a deleted rule cannot match a new one.
    // Only narrow authority: neither this replay nor an old entry can revoke a deny.
    let changed: Option<(String, String)> = tx
        .query_row(
            "UPDATE target_rules SET revoked_at_ms=?2
             WHERE rule_id=?1 AND revoked_at_ms IS NULL AND effect='allow'
             RETURNING owner, connection_id",
            (&entry.rule_id, entry.revoked_at_ms),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((owner, connection)) = changed {
        fence_reservations(tx, &owner, &connection)?;
    } else {
        super::email_rules::replay_revocation(tx, entry)?;
    }
    Ok(())
}

pub(super) fn fence_reservations(
    tx: &Connection,
    owner: &str,
    connection: &str,
) -> rusqlite::Result<()> {
    // A reservation made under the old rules must be authorized again.
    if tx.execute(
        "UPDATE connections SET generation=generation+1 WHERE principal=?1 AND connection_id=?2",
        (owner, connection),
    )? != 1
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    tx.execute(
        "UPDATE reservations SET status='invalidated' WHERE principal=?1 AND connection_id=?2 AND status='reserved'",
        (owner, connection),
    )?;
    Ok(())
}

pub(super) struct RuleChange<'a> {
    pub(super) owner: &'a str,
    pub(super) actor: AuditActor<'a>,
    pub(super) connection: &'a str,
    pub(super) agent_id: Option<&'a str>,
    pub(super) rule_id: &'a str,
    pub(super) operation: &'static str,
    pub(super) applied: bool,
    /// The audit row's reason when the change took effect.
    pub(super) applied_reason: &'static str,
    pub(super) now: i64,
}

/// Why a standing rule is revoked, as its audit row records it.
#[derive(Clone, Copy)]
pub(super) enum RevokeReason {
    /// A person or a route asked for it.
    Requested,
    /// The service behind the plugin changed the tool the rule names.
    ToolChanged,
    /// The same counts on several of the person's computers from now on, and has
    /// a row of its own for that.
    BecameShared,
}

/// The audit reason for permissions withdrawn because a tool changed.
pub(super) const TOOL_CHANGED_REASON: &str = "plugin_tool_changed";

/// The audit reason for a rule that counts on this computer again, because the
/// group in which it was shared is gone.
pub(super) const GROUP_LEFT_REASON: &str = "group_left";

/// Plexus itself, for a change that nobody asked for by itself.
pub(super) const PLEXUS_ACTOR: AuditActor<'static> = AuditActor {
    kind: "plexus",
    principal: "direct",
};

impl RevokeReason {
    pub(super) fn applied_code(self) -> &'static str {
        match self {
            Self::Requested => "applied",
            Self::ToolChanged => TOOL_CHANGED_REASON,
            Self::BecameShared => "became_shared",
        }
    }
}

pub(super) fn owner_rule_actor(owner: &str) -> AuditActor<'_> {
    AuditActor {
        kind: "direct",
        principal: owner,
    }
}

pub(super) fn record_rule_change(tx: &Connection, change: RuleChange<'_>) -> rusqlite::Result<()> {
    let RuleChange {
        owner,
        actor,
        connection,
        agent_id,
        rule_id,
        operation,
        applied,
        applied_reason,
        now,
    } = change;
    if applied {
        fence_reservations(tx, owner, connection)?;
    }
    tx.execute(
        "INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,agent_id,action,risk,severity,decision,reason_code,gate,rule_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,'write','S1','allow',?8,'ceremony',?9)",
        params![now, owner, actor.kind, actor.principal, connection, agent_id, operation, if applied { applied_reason } else { "unchanged" }, rule_id],
    )?;
    Ok(())
}

impl RuleHolder {
    fn storage_key(&self) -> (&'static str, Option<String>) {
        match self {
            Self::Agent(id) => ("agent", Some(id.clone())),
            Self::Module => ("module", None),
            Self::AnyLocal => ("any_local", None),
            Self::Paired { caller, selector } => {
                // A fixed-order JSON tuple uses all six federated identity keys.
                let id = serde_json::to_string(&(
                    &caller.peer_fingerprint,
                    &caller.pairing_id,
                    &caller.peer_class,
                    selector,
                    &caller.claim_kind,
                    &caller.canonical_claim_identity,
                ))
                .expect("strings serialize to JSON");
                ("paired", Some(id))
            }
        }
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let kind: String = row.get(2)?;
        let id: Option<String> = row.get(3)?;
        Ok(match (kind.as_str(), id) {
            ("agent", Some(id)) => Self::Agent(id),
            ("module", None) => Self::Module,
            ("any_local", None) => Self::AnyLocal,
            ("paired", Some(id)) => {
                let (
                    peer_fingerprint,
                    pairing_id,
                    peer_class,
                    selector,
                    claim_kind,
                    canonical_claim_identity,
                ) = parse_json_column(&id)?;
                Self::Paired {
                    caller: CallerIdentity {
                        peer_fingerprint,
                        pairing_id,
                        peer_class,
                        claim_kind,
                        canonical_claim_identity,
                    },
                    selector,
                }
            }
            _ => return Err(invalid_rule_column(2)),
        })
    }
}

fn invalid_rule_column(index: usize) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid target rule field",
        )),
    )
}

fn read_rule(row: &Row<'_>) -> rusqlite::Result<TargetRule> {
    let kind: Option<String> = row.get(5)?;
    let scope: Option<String> = row.get(6)?;
    let value: Option<String> = row.get(7)?;
    let target = match (kind.as_deref(), scope.as_deref(), value) {
        (None, None, None) => RuleTarget::Action,
        (Some(kind), Some(scope), Some(value)) => RuleTarget::Target {
            kind: match kind {
                "email" => TargetKind::Email,
                "web.host" => TargetKind::WebHost,
                _ => return Err(invalid_rule_column(5)),
            },
            scope: match scope {
                "exact" => TargetScope::Exact,
                "domain" => TargetScope::Domain,
                _ => return Err(invalid_rule_column(6)),
            },
            value,
        },
        _ => return Err(invalid_rule_column(7)),
    };
    let effect = match row.get::<_, String>(8)?.as_str() {
        "allow" => RuleEffect::Allow,
        "deny" => RuleEffect::Deny,
        _ => return Err(invalid_rule_column(8)),
    };
    let made_by = match row.get::<_, String>(9)?.as_str() {
        "app" => RuleOrigin::App,
        "migration" => RuleOrigin::Migration,
        card => RuleOrigin::Card(
            card.strip_prefix("card:")
                .ok_or_else(|| invalid_rule_column(9))?
                .into(),
        ),
    };
    Ok(TargetRule {
        rule_id: row.get(0)?,
        connection_id: row.get(1)?,
        rule: NewTargetRule {
            holder: RuleHolder::from_row(row)?,
            action: row.get(4)?,
            target,
            effect,
            made_by,
        },
        created_at_ms: row.get(10)?,
    })
}

pub(crate) fn live_rules_on_conn(
    conn: &Connection,
    owner: &str,
    connection: Option<&str>,
    action: Option<&str>,
) -> rusqlite::Result<Vec<TargetRule>> {
    conn.prepare(&format!(
        "SELECT {RULE_COLUMNS}
         FROM target_rules WHERE owner=?1 AND revoked_at_ms IS NULL
      AND (?2 IS NULL OR connection_id=?2) AND (?3 IS NULL OR action IN (?3,'*'))
      AND (?3 IS NULL OR effect <> 'allow' OR NOT EXISTS (
           SELECT 1 FROM catalog_actions a WHERE a.principal=?1 AND a.connection_id=?2
             AND a.name=?3 AND a.tool_label='destructive'))
         ORDER BY rule_id",
    ))?
    .query_map(params![owner, connection, action], read_rule)?
    .collect()
}

pub(super) fn deny_origin_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
) -> rusqlite::Result<Option<TargetRule>> {
    conn.query_row(&format!("SELECT {RULE_COLUMNS} FROM target_rules WHERE owner=?1 AND rule_id=?2 AND effect='deny'"), (owner, id), read_rule).optional()
}

pub(super) fn covering_target_deny_on(
    conn: &Connection,
    owner: &str,
    connection: &str,
    allow: &NewTargetRule,
) -> rusqlite::Result<Option<CoveringDeny>> {
    if allow.effect != RuleEffect::Allow {
        return Ok(None);
    }
    covering_deny_on(conn, owner, &Allowed::by_rule(connection, allow))
}

impl RuleTarget {
    fn specificity(&self) -> u8 {
        match self {
            Self::Action => 0,
            Self::Target {
                scope: TargetScope::Domain,
                ..
            } => 1,
            Self::Target {
                scope: TargetScope::Exact,
                ..
            } => 2,
        }
    }
}

pub(in crate::storage) fn destructive_tool_allow_forbidden_on(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM catalog_actions WHERE principal=?1 AND connection_id=?2
         AND (name=?3 OR (?3='*' AND status<>'disabled')) AND tool_label='destructive')",
        (owner, connection, action),
        |row| row.get(0),
    )
}

pub(crate) fn match_target_rules_on_conn<'a>(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
    caller: impl Into<RuleCaller<'a>>,
    targets: &[Target],
) -> rusqlite::Result<TargetRuleMatches> {
    match_target_rules_for_call_on(conn, owner, connection, action, caller, targets, true)
}

pub(super) fn match_target_rules_for_call_on<'a>(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
    caller: impl Into<RuleCaller<'a>>,
    targets: &[Target],
    include_card_allows: bool,
) -> rusqlite::Result<TargetRuleMatches> {
    match_rules_filtered_on(
        conn,
        owner,
        connection,
        action,
        caller.into(),
        targets,
        include_card_allows,
        false,
    )
}

pub(super) fn match_generic_denies_on<'a>(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
    caller: impl Into<RuleCaller<'a>>,
    targets: &[Target],
) -> rusqlite::Result<TargetRuleMatches> {
    match_rules_filtered_on(
        conn,
        owner,
        connection,
        action,
        caller.into(),
        targets,
        false,
        true,
    )
}

pub(super) fn live_target_denies_for_call_on(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
) -> rusqlite::Result<Vec<TargetRule>> {
    let mut rules = live_rules_on_conn(conn, owner, Some(connection), Some(action))?;
    rules.retain(|row| row.rule.effect == RuleEffect::Deny);
    Ok(rules)
}

#[allow(clippy::too_many_arguments)]
fn match_rules_filtered_on(
    conn: &Connection,
    owner: &str,
    connection: &str,
    action: &str,
    caller: RuleCaller<'_>,
    targets: &[Target],
    include_card_allows: bool,
    denies_only: bool,
) -> rusqlite::Result<TargetRuleMatches> {
    let rules = live_rules_on_conn(conn, owner, Some(connection), Some(action))?;
    let shared = CallDenies::read_on_conn(conn, owner, connection, action, caller.fonso)?;
    // They come from a card, so like the rules from one they wait until every removal that was
    // sent while Plexus was away has arrived.
    let allowed = if include_card_allows && !denies_only {
        CallAllows::of_tool_on_conn(conn, owner, connection, action, caller.holder)?.for_tool()
    } else {
        None
    };
    let winner = |target| {
        if let Some(deny) = shared.against(target) {
            return Some(RuleMatch::shared(deny));
        }
        rules
            .iter()
            .filter(|row| !denies_only || row.rule.effect == RuleEffect::Deny)
            // Only allows from a card wait for the revoke drain. App and
            // migration rules still work, and all rules can be revoked.
            .filter(|row| {
                include_card_allows
                    || row.rule.effect != RuleEffect::Allow
                    || !matches!(row.rule.made_by, RuleOrigin::Card(_))
            })
            .filter(|row| rule_applies(&row.rule, caller, target))
            .map(|row| {
                (
                    row.rule.effect,
                    rule_specificity(&row.rule),
                    row.rule_id.as_str(),
                )
            })
            .max_by_key(|&(effect, specificity, id)| rule_rank(effect, specificity, id))
            .map(|(effect, _, id)| RuleMatch {
                rule_id: id.into(),
                effect,
            })
            // Only where no rule of this computer says anything, so every "no" was asked before.
            .or_else(|| allowed.clone())
    };
    Ok(if targets.is_empty() {
        TargetRuleMatches::Action(winner(None))
    } else {
        TargetRuleMatches::Targets(targets.iter().map(|target| winner(Some(target))).collect())
    })
}

pub(super) fn rule_rank(
    effect: RuleEffect,
    specificity: (u8, bool, bool),
    id: &str,
) -> (bool, (u8, bool, bool), std::cmp::Reverse<&str>) {
    // Permission to act on a narrower scope must not override a prohibition.
    (
        effect == RuleEffect::Deny,
        specificity,
        std::cmp::Reverse(id),
    )
}

pub(super) fn rule_specificity(rule: &NewTargetRule) -> (u8, bool, bool) {
    (
        rule.target.specificity(),
        rule.action != "*",
        rule.holder != RuleHolder::AnyLocal,
    )
}

/// A denial for any Fonso also stops a call that names none. A script that a Fonso starts makes
/// such calls, and nothing tells the two apart. An allow for any Fonso stays with Fonsos, and the
/// watches go on: Plexus reads for them by itself.
pub(super) fn rule_applies(
    rule: &NewTargetRule,
    caller: RuleCaller<'_>,
    target: Option<&Target>,
) -> bool {
    let holder_matches = match (&rule.holder, caller.holder) {
        (RuleHolder::AnyLocal, RuleHolder::Agent(_)) => true,
        (RuleHolder::AnyLocal, RuleHolder::Module) => {
            rule.effect == RuleEffect::Deny && !caller.watch
        }
        (RuleHolder::AnyLocal, _) => false,
        (RuleHolder::Paired { .. }, _) if rule.target == RuleTarget::Action => false,
        _ => &rule.holder == caller.holder,
    };
    holder_matches
        && match (&rule.target, target) {
            (RuleTarget::Action, _) => true,
            (RuleTarget::Target { kind, scope, value }, Some(target)) => {
                let reaches = match rule.effect {
                    RuleEffect::Allow => TargetKind::matches_rule_value,
                    RuleEffect::Deny => TargetKind::refuses,
                };
                *kind == target.kind && reaches(*kind, *scope, value, &target.value)
            }
            _ => false,
        }
}

#[cfg(test)]
#[path = "target_rules/tests.rs"]
mod tests;
