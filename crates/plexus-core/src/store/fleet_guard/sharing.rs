//! A "Don't allow" that a person says on this computer, for all of their computers.
//!
//! It's saved as a rule of this computer first. If it can count everywhere, the guard makes a
//! record of it in the same transaction, and the rule goes. The record counts here at once;
//! Connected Devices has it signed and carries it to the others later. The same happens to the
//! rules from before, as soon as this computer has caught up with a group.

use cortexkit_fleet_guard::cingulate_grant::{
    resource_label, DenyAction, DenyComputers, DenyHolder, DenyRow, DenyRowInput, DenySubject,
    Resource, SubjectKind,
};
use cortexkit_fleet_guard::{DenyInForce, Forbid};

use super::super::catalog_plugins::OWNER;
use super::super::email_rules::{self, EmailRule};
use super::super::fleet_denies::{self, tool_action, Decided, SharedDeny, SEND_EMAIL};
use super::super::target_rules::{
    self, NewTargetRule, RevokeReason, RuleEffect, RuleHolder, RuleTarget, PLEXUS_ACTOR,
};
use super::*;
use crate::email::Recipients;
use crate::manifest::TargetKind;
use crate::restriction_journal::LastWords;

/// What Plexus says to a person about any tool that sends email.
const SEND_EMAIL_WORDS: &str = "Send email";

/// The group in which a "Don't allow" can count on all computers now. Whoever makes one has
/// checked that the person can take it back and that it can be signed.
pub struct PlaceForDenies {
    pub fleet_id: String,
    pub machine_id: String,
    pub now_ms: i64,
    /// Gives a fresh id for each record.
    pub new_id: Box<dyn FnMut() -> String + Send>,
}

/// What a rule of this computer became.
pub(in crate::storage) struct SharedRow {
    /// Its row on the pages.
    pub row_id: String,
    /// Whether a record was made for it. Otherwise one that says the same was there already.
    pub is_new: bool,
}

/// By the id of the rule.
pub(in crate::storage) type SharedRows = BTreeMap<String, SharedRow>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    Target,
    Email,
}

/// A rule of this computer that can count everywhere.
struct Candidate {
    table: Table,
    rule_id: String,
    row: DenyRowInput,
}

fn holder(agent_id: &str) -> DenyHolder {
    DenyHolder::Agent {
        agent_id: agent_id.to_owned(),
    }
}

fn subject(package: &str) -> DenySubject {
    DenySubject {
        kind: SubjectKind::Package,
        id: package.to_owned(),
    }
}

/// What people read and sign. It's made from the tool's name and not its title, which the service
/// writes and the library could refuse. The name itself is in the action's id.
fn use_in_words(tool: &str) -> String {
    format!("Use “{}”", crate::governance::name_in_words(tool))
}

/// `None` for a rule that has to stay on this computer.
fn row_of_rule(rule: &NewTargetRule, package: &str) -> Option<DenyRowInput> {
    let holder = match &rule.holder {
        RuleHolder::Agent(id) => holder(id),
        RuleHolder::AnyLocal => DenyHolder::EveryAgent,
        // Calls without a Fonso, and a caller on a paired computer. Records name neither.
        RuleHolder::Module | RuleHolder::Paired { .. } => return None,
    };
    // A record can't say "this tool, only there" yet: about a call of the tool without a
    // destination the library couldn't tell, and would stop it.
    if rule.target != RuleTarget::Action {
        return None;
    }
    Some(DenyRowInput {
        holder,
        subject: subject(package),
        resource: None,
        // Without actions it's about everything that the plugin can do.
        actions: (rule.action != "*").then(|| {
            vec![DenyAction {
                id: tool_action(&rule.action),
                label: use_in_words(&rule.action),
            }]
        }),
    })
}

/// `None` for an address that the library has no form for. The account isn't in the record,
/// because accounts differ between computers: it stops every account of the plugin.
fn row_of_block(rule: &EmailRule, package: &str) -> Option<DenyRowInput> {
    let kind = TargetKind::Email;
    let key = match &rule.recipients {
        Recipients::Exact(address) => Some(kind.requested_key(address)),
        Recipients::Domain(domain) => Some(format!("domain:{domain}")),
        Recipients::Anyone => None,
    };
    let kind = kind.resource_kind();
    let resource = match key {
        Some(key) => Some(Resource {
            kind,
            label: resource_label(kind, &key)?,
            key,
        }),
        None => None,
    };
    Some(DenyRowInput {
        holder: holder(&rule.agent_id),
        subject: subject(package),
        resource,
        actions: Some(vec![DenyAction {
            id: SEND_EMAIL.to_owned(),
            label: SEND_EMAIL_WORDS.to_owned(),
        }]),
    })
}

/// Whether both forbid the same. The words may differ.
fn says_the_same(row: &DenyRow, wanted: &DenyRowInput) -> bool {
    fn ids(actions: Option<&[DenyAction]>) -> Option<BTreeSet<&str>> {
        Some(actions?.iter().map(|action| action.id.as_str()).collect())
    }
    let place = |resource: Option<&Resource>| {
        resource.map(|resource| (resource.kind, resource.key.clone()))
    };
    *row.holder() == wanted.holder
        && *row.subject() == wanted.subject
        && place(row.resource()) == place(wanted.resource.as_ref())
        && ids(row.actions()) == ids(wanted.actions.as_deref())
}

/// A record can forbid more than the local rules folded into it. If any row has no local rule
/// to bring back, keep the full record rather than lose that refusal.
pub(in crate::storage) fn fully_local_on_conn(
    conn: &Connection,
    deny: &SharedDeny,
) -> rusqlite::Result<bool> {
    let origins = conn
        .prepare_cached("SELECT owner, rule_id FROM fleet_deny_origins WHERE deny_id=?1")?
        .query_map([&deny.deny_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if origins.is_empty() {
        return Ok(false);
    }
    let packages = fleet_denies::packages_on_conn(conn, OWNER, None)?;
    let mut local = Vec::new();
    for (owner, id) in origins {
        if let Some(rule) = target_rules::deny_origin_on_conn(conn, &owner, &id)? {
            if let Some(row) = packages
                .get(&rule.connection_id)
                .and_then(|package| row_of_rule(&rule.rule, package))
            {
                local.push(row);
            }
        } else if let Some(rule) = email_rules::deny_origin_on_conn(conn, &owner, &id)? {
            if let Some(row) = packages
                .get(&rule.connection_id)
                .and_then(|package| row_of_block(&rule, package))
            {
                local.push(row);
            }
        }
    }
    Ok(deny
        .payload
        .rows()
        .iter()
        .all(|row| local.iter().any(|origin| says_the_same(row, origin))))
}

/// The row for all computers that forbids this already.
fn same_in_force<'a>(
    in_force: &'a [SharedDeny],
    wanted: &DenyRowInput,
) -> Option<(&'a SharedDeny, &'a DenyRow)> {
    in_force
        .iter()
        .filter(|deny| *deny.payload.computers() == DenyComputers::Fleet)
        .find_map(|deny| {
            let row = deny.payload.rows().iter();
            Some((deny, row.clone().find(|row| says_the_same(row, wanted))?))
        })
}

fn unreadable_journal(error: String) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(error.into())
}

/// One run: the document as it changes, and what counts with it.
struct Run<'a> {
    document: &'a mut Document,
    place: &'a mut PlaceForDenies,
    in_force: Vec<SharedDeny>,
    /// All shared "Don't allow" after the last record that was made.
    denies: Option<Vec<DenyInForce>>,
    refused: Option<Refusal>,
}

impl Run<'_> {
    /// Make a record of these rows. `None` when the guard refuses it.
    fn say(&mut self, rows: Vec<DenyRowInput>, scope: Scope) -> Option<&SharedDeny> {
        // Nothing frees room during a run.
        if self.refused == Some(Refusal::StateFull) {
            return None;
        }
        let moment = FleetMoment::at(self.place.now_ms);
        let new_id = &mut self.place.new_id;
        let mut id = |bytes: &mut [u8]| {
            let id = hex::decode(new_id()).expect("an id is hexadecimal");
            bytes.copy_from_slice(&id);
        };
        let step = Guard::new(AnyRow).forbid(
            &self.document.state,
            Forbid { rows, scope },
            &self.document.env(moment),
            &mut id,
        );
        let step = match step {
            Ok(step) => step,
            Err(refusal) => {
                self.refused = Some(refusal);
                return None;
            }
        };
        if let Some(state) = step.state {
            self.document.state = state;
        }
        let denies = step.in_effect.unwrap_or_default().denies;
        let made = denies.iter().find(|deny| deny.id == step.reply)?;
        self.in_force.push(SharedDeny {
            deny_id: made.id.clone(),
            record_digest: made.digest.clone(),
            payload: made.payload.clone(),
            restored: false,
        });
        self.denies = Some(denies);
        self.in_force.last()
    }
}

impl PlexusStore {
    /// Save what a person forbids, and share it in the same transaction when there is a place
    /// for it. Whatever goes wrong with sharing, the "Don't allow" is saved on this computer.
    /// `report` comes last in the transaction that holds, with the rules that became shared.
    pub(in crate::storage) fn write_deny<T>(
        &self,
        place: Option<PlaceForDenies>,
        add: impl Fn(&Connection) -> rusqlite::Result<T>,
        report: impl Fn(&Connection, &T, &SharedRows) -> rusqlite::Result<()>,
    ) -> Result<(T, SharedRows), StoreError> {
        if let Some(mut place) = place {
            let shared = self.fleet_write(|conn| {
                let added = add(conn)?;
                let rows = match Document::read(conn) {
                    Ok(mut document) => {
                        self.share_denies_on_conn(conn, &mut document, &mut place)?
                    }
                    Err(error) => {
                        tracing::error!(
                            target: "governance",
                            %error,
                            "shared permissions can't be read; a \"Don't allow\" counts only on this computer"
                        );
                        SharedRows::new()
                    }
                };
                report(conn, &added, &rows)?;
                Ok((added, rows))
            });
            match shared {
                Ok(done) => {
                    if !done.1.is_empty() {
                        // The next step sends the record.
                        self.wake_fleet_recheck();
                    }
                    return Ok(done);
                }
                Err(error) => tracing::warn!(
                    target: "governance",
                    %error,
                    "a \"Don't allow\" couldn't be saved together with shared permissions; it is saved for this computer"
                ),
            }
        }
        let added = self.inner.with_conn_fenced(|tx| {
            let added = add(tx)?;
            report(tx, &added, &SharedRows::new())?;
            Ok(added)
        })?;
        Ok((added, SharedRows::new()))
    }

    /// Turn every "Don't allow" of this computer that can count everywhere into a shared one.
    ///
    /// Nothing happens while this computer isn't in the group of `place` or hasn't caught up
    /// with it: a copy that is still on its way would otherwise be said twice. After an error
    /// everything is as before, so each rule goes on counting here, and the next run takes it.
    pub(super) fn share_denies_on_conn(
        &self,
        conn: &Connection,
        document: &mut Document,
        place: &mut PlaceForDenies,
    ) -> rusqlite::Result<SharedRows> {
        let moment = FleetMoment::at(place.now_ms);
        if document.fleet_id.as_ref() != Some(&place.fleet_id)
            || document.machine_id.as_ref() != Some(&place.machine_id)
            || Guard::new(AnyRow).paused(&document.state, &document.env(moment))
        {
            return Ok(SharedRows::new());
        }
        let before = document.state.clone();
        conn.execute_batch("SAVEPOINT share_denies")?;
        match self.share_all_on_conn(conn, document, place) {
            Ok(rows) => {
                conn.execute_batch("RELEASE share_denies")?;
                Ok(rows)
            }
            Err(error) => {
                document.state = before;
                conn.execute_batch("ROLLBACK TO share_denies; RELEASE share_denies")?;
                tracing::warn!(
                    target: "governance",
                    %error,
                    "a \"Don't allow\" couldn't be shared; it goes on counting on this computer"
                );
                Ok(SharedRows::new())
            }
        }
    }

    fn share_all_on_conn(
        &self,
        conn: &Connection,
        document: &mut Document,
        place: &mut PlaceForDenies,
    ) -> rusqlite::Result<SharedRows> {
        let now = place.now_ms;
        let (restored, in_force) = fleet_denies::read_on_conn(conn, None)?
            .into_iter()
            .partition(|deny| deny.restored);
        let mut run = Run {
            document,
            place,
            in_force,
            denies: None,
            refused: None,
        };
        let said_again = say_again_on_conn(conn, &mut run, restored)?;
        let journal = self.restriction_journal();
        let candidates = candidates_on_conn(conn, journal.as_deref())?;
        let mut shared = SharedRows::new();
        let mut folded = Vec::new();
        for candidate in candidates {
            let same = same_in_force(&run.in_force, &candidate.row)
                .map(|(deny, row)| (deny.deny_id.clone(), deny.row_id(row), false));
            let same = same.or_else(|| {
                let made = run.say(vec![candidate.row.clone()], Scope::Fleet)?;
                let row_id = made.row_id(made.payload.rows().first()?);
                Some((made.deny_id.clone(), row_id, true))
            });
            let Some((deny_id, row_id, is_new)) = same else {
                continue;
            };
            shared.insert(candidate.rule_id.clone(), SharedRow { row_id, is_new });
            folded.push((candidate.table, candidate.rule_id, deny_id));
        }
        if let Some(refusal) = &run.refused {
            tracing::warn!(
                target: "governance",
                refusal_code = refusal.code(),
                "a \"Don't allow\" can't be shared; it goes on counting on this computer"
            );
        }
        if run.denies.is_some() {
            run.document.save(conn)?;
        }
        if run.denies.is_some() || !said_again.is_empty() {
            let denies = run.denies.unwrap_or_else(|| {
                let moment = FleetMoment::at(now);
                run.document.in_effect(AnyRow, moment).denies
            });
            // Recorded as shared before the rules below are recorded as gone, so that no
            // moment is left in which a restored store has neither.
            fleet_denies::follow_on_conn(
                self,
                conn,
                &denies,
                Decided {
                    settled: said_again,
                    group_changed: false,
                    now,
                },
            )?;
        }
        let mut gone = Vec::new();
        for (table, rule_id, deny_id) in folded {
            fleet_denies::remember_origin_on_conn(conn, &deny_id, OWNER, &rule_id)?;
            let reason = RevokeReason::BecameShared;
            match table {
                Table::Target => {
                    target_rules::revoke_target_rule_on_conn(
                        conn,
                        OWNER,
                        &rule_id,
                        now,
                        None,
                        PLEXUS_ACTOR,
                        reason,
                    )?;
                    gone.extend(restrictions::deny_rule_entries(
                        conn,
                        Some(&rule_id),
                        false,
                    )?);
                }
                Table::Email => {
                    email_rules::revoke_email_rule_on_conn(
                        conn,
                        OWNER,
                        &rule_id,
                        now,
                        PLEXUS_ACTOR,
                        reason,
                    )?;
                    gone.extend(restrictions::email_block_entries(
                        conn,
                        Some(&rule_id),
                        false,
                    )?);
                }
            }
        }
        // Last and all at once: a rule that this file calls lifted isn't shared again, so no
        // error may come after it.
        restrictions::record(journal.as_deref(), &gone)?;
        Ok(shared)
    }
}

/// Say again what the journal had in force and nobody delivered, although this computer has
/// caught up: no other computer ever got it. Returns the records that need no row any more.
fn say_again_on_conn(
    conn: &Connection,
    run: &mut Run<'_>,
    restored: Vec<SharedDeny>,
) -> rusqlite::Result<BTreeSet<String>> {
    let mut settled = BTreeSet::new();
    for deny in restored {
        let rows: Vec<_> = deny
            .payload
            .rows()
            .iter()
            .map(|row| DenyRowInput {
                holder: row.holder().clone(),
                subject: row.subject().clone(),
                resource: row.resource().cloned(),
                actions: row.actions().map(<[_]>::to_vec),
            })
            .collect();
        let scope = match deny.payload.computers() {
            DenyComputers::Fleet => Scope::Fleet,
            // Some computers, this one among them. The guard makes records for all or for one.
            DenyComputers::Listed(_) => Scope::ThisComputer,
        };
        let same = match rows.as_slice() {
            [row] => same_in_force(&run.in_force, row).map(|(deny, _)| deny.deny_id.clone()),
            _ => None,
        };
        let Some(new_id) = same.or_else(|| Some(run.say(rows, scope)?.deny_id.clone())) else {
            // It goes on counting as it is, and a rule that says the same can still go into it.
            run.in_force.push(deny);
            continue;
        };
        fleet_denies::move_origins_on_conn(conn, &deny.deny_id, &new_id)?;
        settled.insert(deny.deny_id);
    }
    Ok(settled)
}

/// The rules of this computer that forbid something and can count everywhere.
fn candidates_on_conn(
    conn: &Connection,
    journal: Option<&Path>,
) -> rusqlite::Result<Vec<Candidate>> {
    // Only plugins from the catalog have a name that means the same on another computer.
    let packages = fleet_denies::packages_on_conn(conn, OWNER, None)?;
    let rules = target_rules::live_rules_on_conn(conn, OWNER, None, None)?;
    let blocks = email_rules::live_rules_on_conn(conn, OWNER, None)?;
    let mut candidates: Vec<_> = rules
        .iter()
        .filter(|rule| rule.rule.effect == RuleEffect::Deny)
        .filter_map(|rule| {
            Some(Candidate {
                table: Table::Target,
                rule_id: rule.rule_id.clone(),
                row: row_of_rule(&rule.rule, packages.get(&rule.connection_id)?)?,
            })
        })
        .chain(
            blocks
                .iter()
                .filter(|rule| rule.effect == RuleEffect::Deny)
                .filter_map(|rule| {
                    Some(Candidate {
                        table: Table::Email,
                        rule_id: rule.rule_id.clone(),
                        row: row_of_block(rule, packages.get(&rule.connection_id)?)?,
                    })
                }),
        )
        .collect();
    let Some(path) = journal.filter(|_| !candidates.is_empty()) else {
        return Ok(candidates);
    };
    // A restored store can hold a rule that the person took back or that is shared already.
    // It stops things here, but nobody says it again to the other computers.
    let last = LastWords::read(path).map_err(|error| unreadable_journal(error.message))?;
    let mut said = Vec::new();
    for candidate in candidates.drain(..) {
        let lifted = match candidate.table {
            Table::Target => restrictions::deny_rule_is_lifted(conn, &last, &candidate.rule_id)?,
            Table::Email => restrictions::email_block_is_lifted(conn, &last, &candidate.rule_id)?,
        };
        if !lifted {
            said.push(candidate);
        }
    }
    Ok(said)
}
