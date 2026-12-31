//! The "Always allow" of a card, when the person has several computers.
//!
//! It can carry a permission that their device signs, which then counts on all of them. Otherwise
//! its label says that it's for this computer only. While Plexus writes no such permissions, a
//! card says nothing about it.

use std::sync::Arc;

use cortexkit_fleet_guard::CarrierBook;

use super::*;
use crate::consent_card::{email::always_option, ApprovalsNow, Place};
use crate::email::Recipients;
use crate::fleet_guard::unasked::{account_key, account_subject, Unasked, What};
use crate::fleet_guard::{draw_always_allow, PlaceForRecords};
use crate::storage::catalog_plugins::OWNER;
use crate::storage::target_rules::{
    NewTargetRule, Reach, RuleEffect, RuleOffer, RuleOrigin, SignableChoice, ALWAYS_ACTION,
    ALWAYS_EXACT,
};

/// The person's other computers, as far as the "Always allow" of a card has to know them.
pub struct OtherComputers {
    /// Where a permission counts that is signed now. `None` when it would count nowhere, for
    /// example while this computer has to catch up with the others.
    pub place: Option<PlaceForRecords>,
}

/// What the module knows about the person's group of computers.
pub trait PersonsComputers: Send + Sync {
    /// `None` for a person with this computer only.
    fn others(&self, store: &PlexusStore) -> Option<OtherComputers>;
    /// The keys that a signature is checked with, and the group, if Connected Devices has given
    /// them.
    fn key_book(&self) -> Option<Arc<CarrierBook>>;
    fn new_record_id(&self) -> String;
    fn now_ms(&self) -> i64;
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    /// Let the "Always allow" of cards count on the person's other computers, too.
    pub fn with_persons_computers(mut self, computers: Arc<dyn PersonsComputers>) -> Self {
        self.persons_computers = Some(computers);
        self
    }

    /// Say where the lasting choices of a new offer count, and draw up what the person can sign.
    pub(super) fn reach_other_computers(
        &self,
        approvals: Option<&ApprovalsNow<'_>>,
        connection: &ConnectionRecord,
        offer: &mut RuleOffer,
    ) {
        if !offer.has_lasting_choice() {
            return;
        }
        let Some(others) = self
            .persons_computers
            .as_ref()
            .and_then(|computers| computers.others(&self.store))
        else {
            return;
        };
        // An address is never cut, so there may be no room to say where the choice counts.
        let too_long = offer
            .email_rule()
            .is_some_and(|(_, _, address)| always_option(address, Place::Here).is_none());
        if too_long {
            offer.choices.remove(ALWAYS_EXACT);
            return;
        }
        let signed = match (others.place, approvals) {
            (None, _) => Err("no_place"),
            (_, None) => Err("approvals_away"),
            (Some(place), Some(approvals)) => {
                self.signable_choice(approvals, connection, offer, &place)
            }
        };
        if let Err(reason) = &signed {
            tracing::info!(
                target: "governance",
                connection_id = %connection.connection_id,
                %reason,
                "the \"Always allow\" of a card counts on this computer only"
            );
        }
        offer.reach = Some(Reach {
            signed: signed.ok(),
        });
    }

    fn signable_choice(
        &self,
        approvals: &ApprovalsNow<'_>,
        connection: &ConnectionRecord,
        offer: &RuleOffer,
        place: &PlaceForRecords,
    ) -> Result<SignableChoice, &'static str> {
        // Only a plugin from the Catalog has a name that means the same on another computer.
        let package = self
            .store
            .catalog_package_of(&connection.connection_id)
            .filter(|_| connection.principal == OWNER)
            .ok_or("not_from_the_catalog")?;
        let agent_id = offer.holder.agent_id().ok_or("no_fonso")?.to_owned();
        let plugin = self.service_label(&connection.app_key);
        let (choice, tool, what, subject, name) = match offer.email_rule() {
            Some((sender, rule, address)) => {
                let account = account_key(&sender.address);
                let subject = account_subject(&package, &account);
                let name = crate::permissions::account_name(&plugin, &account);
                let to = Recipients::Exact(address.to_owned());
                let what = What::Email { account, to };
                (ALWAYS_EXACT, &rule.action, what, subject, name)
            }
            None => {
                let Some([rule]) = offer.choices.get(ALWAYS_ACTION).map(Vec::as_slice) else {
                    return Err("choice_unsupported");
                };
                // A "no" can have arrived since the rules were matched for this call.
                let allow = NewTargetRule {
                    holder: rule.holder.as_rule_holder(),
                    action: rule.action.clone(),
                    target: rule.target.clone(),
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                };
                let covered =
                    self.store
                        .covering_target_deny(&rule.owner, &rule.connection, &allow);
                if !matches!(covered, Ok(None)) {
                    return Err("denied");
                }
                let what = What::Tool(rule.action.clone());
                (ALWAYS_ACTION, &rule.action, what, package.clone(), plugin)
            }
        };
        // Whether the person signs with a tap or with "Verify it's you" is between Approvals and
        // the app.
        if !approvals.takes_grants() {
            return Err("approvals_too_old");
        }
        let (definition_digest, reads) = self
            .store
            .definition_to_sign(&connection.connection_id, &package, tool, &what)
            .map_err(|_| "tool_unreadable")?
            .ok_or("tool_unsupported")?;
        let unasked = Unasked {
            agent_id,
            package,
            what,
            definition_digest,
        };
        let computers = self.persons_computers.as_ref().ok_or("no_place")?;
        let drawn = draw_always_allow(
            &self.store,
            place,
            &unasked,
            reads,
            computers.now_ms(),
            &mut || computers.new_record_id(),
        )
        .ok_or("removed_or_not_drawable")?;
        Ok(SignableChoice {
            choice: choice.into(),
            record_b64url: drawn.record_b64url,
            payload_b64url: drawn.payload_b64url,
            subject_names: [(subject, name)].into(),
        })
    }
}
