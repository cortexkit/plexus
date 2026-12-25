use super::{cards, matching_row_on_conn, FederatedRowKey};
use crate::federated::card::{CallerIdentity, Record, State};
use crate::federated::matcher::{Call, Effect};
use crate::federated::{canonicalize_claim, new_row_id, FederatedCaller};
use crate::governance::{Denial, PolicyDenial};
use crate::scope::{ScopeReader, ScopeStatus};
use crate::storage::target_rules::{
    add_target_rule_on_conn, match_target_rules_on_conn, AddRuleOutcome, NewTargetRule,
    PairedRuleHolder, PairedRuleOffer, RuleCaller, RuleEffect, RuleOrigin, RuleTarget,
    TargetRuleMatches, ALWAYS_EXACT, ALWAYS_SCOPE,
};
use crate::storage::{PlexusStore, SnapshotGenerations};
use crate::transport::TransmissionState;
use rusqlite::{params, OptionalExtension};
use std::collections::BTreeSet;

/// Requester outcomes remain distinct from choices: a default decline must
/// never be mistaken for an explicit standing denial, even on a stale readback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    AllowOnce,
    AllowAlways,
    AlwaysExact,
    AlwaysScope,
    DenyOnce,
    DenyAlways,
    Expired,
    #[allow(dead_code)] // Timed-out requests are currently reported as expired.
    TimedOut,
    Withdrawn,
    #[allow(dead_code)] // Kept distinct for callers that can report dismissal explicitly.
    Dismissed,
}

impl Answer {
    pub(crate) fn grants(self) -> bool {
        matches!(
            self,
            Self::AllowOnce | Self::AllowAlways | Self::AlwaysExact | Self::AlwaysScope
        )
    }

    pub(crate) fn target_choice(self) -> Option<&'static str> {
        match self {
            Self::AlwaysExact => Some(ALWAYS_EXACT),
            Self::AlwaysScope => Some(ALWAYS_SCOPE),
            _ => None,
        }
    }

    pub(crate) fn standing_effect(self) -> Option<Effect> {
        match self {
            Self::AllowAlways => Some(Effect::Allow),
            Self::DenyAlways => Some(Effect::Deny),
            _ => None,
        }
    }

    pub(crate) fn choice_id(self) -> &'static str {
        match self {
            Self::AllowOnce => "allow_once",
            Self::AllowAlways => "allow_always",
            Self::AlwaysExact => ALWAYS_EXACT,
            Self::AlwaysScope => ALWAYS_SCOPE,
            Self::DenyAlways => "deny_always",
            _ => "deny_once",
        }
    }
}

pub(crate) struct CommitInput<'a> {
    pub caller: &'a FederatedCaller,
    /// The record found for the current binding, scope and schema, not merely
    /// any record whose requester ref appeared in the answer.
    pub record: &'a Record,
    pub answer: Answer,
    /// Collection validates that the original card offered standing choices.
    /// In particular a per-call-only ask under a standing allow cannot mint.
    pub standing_choices_offered: bool,
    pub now_ms: i64,
    pub invoke_grant: Option<InvokeGrant<'a>>,
}

pub(crate) struct InvokeGrant<'a> {
    pub offer: &'a PairedRuleOffer,
    pub args: &'a serde_json::Value,
    /// The Fonso behind the caller, for a shared "Don't allow".
    pub fonso: Option<&'a str>,
    pub snapshot: &'a SnapshotGenerations,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommitOutcome {
    Committed {
        row_id: String,
        effect: Effect,
    },
    TargetCommitted {
        connection_generation: i64,
    },
    /// No authority from this answer may serve a call. File a new card.
    Reask,
    /// Per-call settlement/consumption belongs to the collecting transaction.
    PerCall(Answer),
}

#[derive(Debug)]
pub(crate) struct CommitFailure {
    pub denial: Denial,
    pub transmission: TransmissionState,
    pub denied_by: Option<TargetRuleMatches>,
}

impl From<Denial> for CommitFailure {
    fn from(denial: Denial) -> Self {
        Self {
            denial,
            transmission: TransmissionState::NotSent,
            denied_by: None,
        }
    }
}

pub(crate) fn check_liveness(
    reader: Option<&dyn ScopeReader>,
    caller: &FederatedCaller,
) -> Result<(), Denial> {
    let attributes = &caller.attributes;
    let base = format!(
        "fed-base:{}:{}",
        attributes.peer_fingerprint, attributes.pairing_id
    );
    let description = reader
        .ok_or(Denial::FederatedLivenessUnavailable)?
        .describe("reserved:callosum", &base)
        .map_err(|_| Denial::FederatedLivenessUnavailable)?;
    match description.status {
        ScopeStatus::Live => Ok(()),
        ScopeStatus::Ended => Err(Denial::FederatedPairingEnded),
        ScopeStatus::NotLive if description.owner_synced && description.owner_configured => {
            Err(Denial::FederatedPairingEnded)
        }
        _ => Err(Denial::FederatedLivenessUnavailable),
    }
}

pub(super) fn validate_invoke_grant_on_conn(
    tx: &rusqlite::Transaction<'_>,
    record: &Record,
    grant: &InvokeGrant<'_>,
    now: i64,
    denied_by: &mut Option<TargetRuleMatches>,
) -> rusqlite::Result<Result<(), Denial>> {
    use crate::storage::{
        grants_store::governing_policy, recipients_store::live_declaration_on_conn,
    };
    let binding = &record.binding;
    let unavailable = || Denial::ConsentUnavailable {
        action: binding.action.clone(),
    };
    let holder = PairedRuleHolder::new(binding.caller.clone());
    if record.rule_offer.as_ref() != Some(grant.offer)
        || grant.offer.holder != holder
        || crate::jcs::jcs_sha256(grant.args).ok().as_deref() != Some(&binding.args_digest)
    {
        return Ok(Err(unavailable()));
    }
    let (schema, declaration) = live_declaration_on_conn(
        tx,
        &binding.owner_principal,
        &binding.subject,
        &binding.action,
    )?;
    let policy = governing_policy(
        tx,
        &binding.owner_principal,
        &binding.subject,
        &binding.action,
        now,
    )?;
    if policy
        .as_ref()
        .is_some_and(|policy| policy.effect == "block")
    {
        return Ok(Err(Denial::Policy(PolicyDenial::Blocked)));
    }
    if declaration.hash() != grant.offer.declaration_hash || !grant.offer.valid_under_live_scopes()
    {
        return Ok(Err(Denial::Policy(PolicyDenial::TargetDeclarationChanged)));
    }
    if declaration.is_email_send() != grant.offer.email_sender.is_some() {
        return Ok(Err(unavailable()));
    }
    let targets = if let Some(sender) = &grant.offer.email_sender {
        match crate::consent_card::email::build(grant.args, sender, &binding.action) {
            Ok((_, recipients)) => recipients,
            Err(denial) => return Ok(Err(denial)),
        }
    } else {
        declaration
            .targets
            .as_ref()
            .map(|targets| crate::targets::collect_targets(targets, grant.args))
            .transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?
            .unwrap_or_default()
    };
    let rule_holder = holder.as_rule_holder();
    let caller = RuleCaller {
        holder: &rule_holder,
        fonso: grant.fonso,
    };
    let matches = if declaration.is_email_send() {
        super::target_rules::match_generic_denies_on(
            tx,
            &binding.owner_principal,
            &binding.subject,
            &binding.action,
            caller,
            &targets,
        )?
    } else {
        match_target_rules_on_conn(
            tx,
            &binding.owner_principal,
            &binding.subject,
            &binding.action,
            caller,
            &targets,
        )?
    };
    if matches.first_deny().is_some() {
        *denied_by = Some(matches);
        return Ok(Err(Denial::Policy(PolicyDenial::TargetDenied)));
    }
    let (connection_generation, catalog_generation): (i64, i64) = tx.query_row(
        "SELECT c.generation, a.generation FROM connections c JOIN catalog_actions a
         ON c.principal=a.principal AND c.connection_id=a.connection_id
         WHERE c.principal=?1 AND c.connection_id=?2 AND a.name=?3",
        (&binding.owner_principal, &binding.subject, &binding.action),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let snapshot = grant.snapshot;
    if record.schema_hash.as_deref() != Some(schema.as_str())
        || connection_generation != snapshot.connection
        || catalog_generation != snapshot.catalog_action
        || policy.as_ref().map_or(0, |row| row.generation) != snapshot.policy
        || policy.as_ref().map(|row| &row.policy_id) != snapshot.policy_id.as_ref()
    {
        return Ok(Err(unavailable()));
    }
    Ok(Ok(()))
}

pub(super) fn retire_refused_grant(
    tx: &rusqlite::Transaction<'_>,
    record: &Record,
    denial: &Denial,
) -> rusqlite::Result<()> {
    if matches!(
        denial,
        Denial::Policy(PolicyDenial::TargetDenied | PolicyDenial::TargetDeclarationChanged)
    ) {
        tx.execute(
            "UPDATE federated_card_records SET state='retired' WHERE id=?1",
            [&record.id],
        )?;
    }
    Ok(())
}

impl PlexusStore {
    /// Each standing answer needs its own live describe before acquiring the
    /// store's `with_conn_fenced` transaction. Re-read the record in that
    /// transaction so a concurrent revocation or connection deletion wins.
    /// A successful transaction writes the row,
    /// processed ref and committed state together; reading it again asks anew.
    /// The collector must validate the requester answer and run every non-grant
    /// gate before calling this boundary. This does not reserve or send a call.
    pub(crate) fn commit_federated_standing_answer(
        &self,
        reader: Option<&dyn ScopeReader>,
        input: &CommitInput<'_>,
    ) -> Result<CommitOutcome, Box<CommitFailure>> {
        let effect = input.answer.standing_effect();
        let target_choice = input.answer.target_choice();
        if effect.is_none() && target_choice.is_none() {
            return Ok(CommitOutcome::PerCall(input.answer));
        }
        let unavailable = || Denial::ConsentUnavailable {
            action: input.record.binding.action.clone(),
        };
        let attributes = &input.caller.attributes;
        // Normalize the stamp again instead of trusting separately supplied key
        // or display data, including the caller's cached normalized claim.
        let claim = canonicalize_claim(attributes.remote_claim.as_ref())
            .map_err(|_| CommitFailure::from(unavailable()))?;
        let selector = if claim.claim_kind.is_empty() {
            "claimless"
        } else {
            "exact_claim"
        };
        let identity = CallerIdentity {
            peer_fingerprint: attributes.peer_fingerprint.clone(),
            pairing_id: attributes.pairing_id.clone(),
            peer_class: "computer".into(),
            claim_kind: claim.claim_kind.into(),
            canonical_claim_identity: claim.canonical_claim_identity.clone(),
        };
        if !input.standing_choices_offered
            || !input.record.standing_choices_offered
            || attributes.peer_class != subc_protocol::scope::FederatedPeerClass::Computer
            || !matches!(claim.claim_kind, "" | "agent" | "flow")
            || input.record.binding.caller != identity
            || input.record.selector != selector
            || input.record.card_ref.as_deref().is_none_or(str::is_empty)
        {
            return Err(Box::new(unavailable().into()));
        }

        check_liveness(reader, input.caller).map_err(CommitFailure::from)?;

        let mut denied_by = None;
        self.inner
            .with_conn_fenced(|tx| {
                let Some(record) = cards::read_on_conn(tx, &input.record.id)? else {
                    return Ok(Ok(CommitOutcome::Reask));
                };
                if record.binding != input.record.binding
                    || record.scope != input.record.scope
                    || record.schema_hash != input.record.schema_hash
                    || record.selector != selector
                    || record.card_ref != input.record.card_ref
                    || record.rule_offer != input.record.rule_offer
                    || record.standing_choices_offered != input.record.standing_choices_offered
                {
                    return Ok(Ok(CommitOutcome::Reask));
                }
                let card_ref = record
                    .card_ref
                    .as_deref()
                    .ok_or(rusqlite::Error::InvalidQuery)?;
                let processed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM federated_processed_cards WHERE card_ref=?1)",
                    [card_ref],
                    |row| row.get(0),
                )?;
                if processed {
                    // Keep the committed target card available to the original
                    // call: its reservation can still need that record at claim.
                    if target_choice.is_none() || record.state == State::Pending {
                        tx.execute(
                            "UPDATE federated_card_records SET state='retired' WHERE id=?1",
                            [&record.id],
                        )?;
                    }
                    return Ok(Ok(CommitOutcome::Reask));
                }
                if record.state != State::Pending {
                    return Ok(Ok(CommitOutcome::Reask));
                }
                if input.answer.grants()
                    && (record.rule_offer.is_some() || input.invoke_grant.is_some())
                    && super::super::target_rules::destructive_tool_allow_forbidden_on(
                        tx,
                        &record.binding.owner_principal,
                        &record.binding.subject,
                        &record.binding.action,
                    )?
                {
                    return Ok(Err(Denial::Policy(
                        PolicyDenial::DestructiveToolAllowForbidden,
                    )));
                }
                if input.answer.grants()
                    && (input.invoke_grant.is_some()
                        || record.rule_offer.is_some()
                        || target_choice.is_some())
                {
                    let Some(grant) = &input.invoke_grant else {
                        return Ok(Err(unavailable()));
                    };
                    let call = Call {
                        peer_fingerprint: &identity.peer_fingerprint,
                        pairing_id: &identity.pairing_id,
                        peer_class: &identity.peer_class,
                        claim: attributes.remote_claim.as_ref(),
                        owner_principal: &record.binding.owner_principal,
                        subject: &record.binding.subject,
                        scope: record.scope.as_str(),
                    };
                    if matching_row_on_conn(tx, &call, input.now_ms)?
                        .is_some_and(|row| row.effect == Effect::Deny)
                    {
                        return Ok(Err(Denial::FederatedConsentDenied));
                    }
                    if let Err(denial) = validate_invoke_grant_on_conn(
                        tx,
                        &record,
                        grant,
                        input.now_ms,
                        &mut denied_by,
                    )? {
                        retire_refused_grant(tx, &record, &denial)?;
                        return Ok(Err(denial));
                    }
                    if let Some(choice) = target_choice {
                        if !record.offered_target_choice(choice) {
                            return Ok(Err(unavailable()));
                        }
                        let generation = commit_target_rules(
                            tx,
                            &record,
                            grant.offer,
                            choice,
                            card_ref,
                            input.now_ms,
                        )?;
                        mark_committed(tx, &record, card_ref)?;
                        return Ok(Ok(CommitOutcome::TargetCommitted {
                            connection_generation: generation,
                        }));
                    }
                }
                let effect = effect.ok_or(rusqlite::Error::InvalidQuery)?;
                let key = FederatedRowKey {
                    peer_fingerprint: identity.peer_fingerprint,
                    pairing_id: identity.pairing_id,
                    peer_class: identity.peer_class,
                    selector: selector.into(),
                    claim_kind: identity.claim_kind,
                    canonical_claim_identity: identity.canonical_claim_identity,
                    owner_principal: record.binding.owner_principal.clone(),
                    subject: record.binding.subject.clone(),
                    scope: record.scope.as_str().into(),
                };
                let existing: Option<(String, String, String)> = tx
                    .query_row(
                        "SELECT id,effect,card_refs_json FROM federated_rows
                 WHERE peer_fingerprint=?1 AND pairing_id=?2 AND peer_class=?3 AND selector=?4
                   AND claim_kind=?5 AND canonical_claim_identity=?6 AND owner_principal=?7
                   AND subject=?8 AND scope=?9",
                        key.params(),
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                let effect_text = match effect {
                    Effect::Allow => "allow",
                    Effect::Deny => "deny",
                };
                let row_id = if let Some((id, _, refs)) =
                    existing.as_ref().filter(|(_, old, _)| old == effect_text)
                {
                    let mut refs: BTreeSet<String> = super::super::parse_json_column(refs)?;
                    refs.insert(card_ref.into());
                    tx.execute(
                        "UPDATE federated_rows SET card_refs_json=?2 WHERE id=?1",
                        params![
                            id,
                            serde_json::to_string(&refs).expect("string set is JSON")
                        ],
                    )?;
                    id.clone()
                } else {
                    if let Some((id, _, _)) = existing {
                        self.delete_federated_row_on_conn(tx, &id, Some(&record.id), input.now_ms)?;
                    }
                    let id = new_row_id();
                    let claim_json = claim
                        .claim
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|error| {
                            rusqlite::Error::ToSqlConversionFailure(Box::new(error))
                        })?;
                    tx.execute(
                    "INSERT INTO federated_rows (id,peer_fingerprint,pairing_id,peer_class,selector,
                     claim_kind,canonical_claim_identity,owner_principal,subject,scope,claim_json,
                     peer_name,effect,granted_at_ms,card_ref,card_refs_json)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
                    params![id,key.peer_fingerprint,key.pairing_id,key.peer_class,key.selector,
                        key.claim_kind,key.canonical_claim_identity,key.owner_principal,key.subject,
                        key.scope,claim_json,attributes.peer_name,effect_text,input.now_ms,card_ref,
                        serde_json::to_string(&[card_ref]).expect("string array is JSON")],
                )?;
                    id
                };
                mark_committed(tx, &record, card_ref)?;
                Ok(Ok(CommitOutcome::Committed { row_id, effect }))
            })
            .map_err(|_| CommitFailure::from(Denial::StoreFailure))?
            .map_err(|denial| {
                Box::new(CommitFailure {
                    denied_by,
                    ..CommitFailure::from(denial)
                })
            })
    }
}

fn mark_committed(
    tx: &rusqlite::Transaction<'_>,
    record: &Record,
    card_ref: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO federated_processed_cards(card_ref) VALUES (?1)",
        [card_ref],
    )?;
    tx.execute(
        "UPDATE federated_card_records SET state='committed' WHERE id=?1",
        [&record.id],
    )?;
    Ok(())
}

fn commit_target_rules(
    tx: &rusqlite::Transaction<'_>,
    record: &Record,
    offer: &PairedRuleOffer,
    choice: &str,
    card_ref: &str,
    now: i64,
) -> rusqlite::Result<i64> {
    let binding = &record.binding;
    for offered in &offer.choices[choice] {
        if offered.holder != offer.holder
            || offered.owner != binding.owner_principal
            || offered.connection != binding.subject
            || offered.action != binding.action
            || matches!(offered.target, RuleTarget::Action)
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let outcome = add_target_rule_on_conn(
            tx,
            &offered.owner,
            &offered.connection,
            &NewTargetRule {
                holder: offered.holder.as_rule_holder(),
                action: offered.action.clone(),
                target: offered.target.clone(),
                effect: RuleEffect::Allow,
                made_by: RuleOrigin::Card(card_ref.into()),
            },
            now,
        )?;
        if !matches!(
            outcome,
            AddRuleOutcome::Applied(_) | AddRuleOutcome::Unchanged(_)
        ) {
            return Err(rusqlite::Error::InvalidQuery);
        }
    }
    tx.query_row(
        "SELECT generation FROM connections WHERE principal=?1 AND connection_id=?2",
        (&binding.owner_principal, &binding.subject),
        |row| row.get(0),
    )
}

#[cfg(test)]
#[path = "federated_commit/tests.rs"]
mod tests;
