use super::{LocalRuleHolder, RuleHolder, RuleTarget};
use crate::consent_card::{OPTION_APPROVE, OPTION_DENY};
use crate::federated::card::CallerIdentity;
use crate::manifest::{ActionWords, TargetDeclaration, TargetKind};
use crate::targets::{Target, TargetScope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const ALWAYS_EXACT: &str = "always_exact";
pub(crate) const ALWAYS_SCOPE: &str = "always_scope";
pub(crate) const ALWAYS_ACTION: &str = "always_action";

#[derive(Default, Serialize)]
pub(crate) struct Declaration {
    pub targets: Option<Vec<TargetDeclaration>>,
    pub words: Option<ActionWords>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_allowed: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_fixed: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_send: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

impl Declaration {
    pub(crate) fn is_email_send(&self) -> bool {
        self.email_send == Some(true)
    }

    pub(crate) fn prepare_args(
        &self,
        args: &mut serde_json::Value,
    ) -> Result<(), crate::governance::Denial> {
        use crate::governance::Denial;

        if let Some(code) = &self.unavailable {
            return Err(Denial::ActionUnavailable { code: code.clone() });
        }
        if self.args_allowed.is_none() && self.args_fixed.is_none() {
            return Ok(());
        }
        let fields = args
            .as_object_mut()
            .ok_or_else(|| Denial::EmailArgumentUnsupported {
                field: "args".into(),
            })?;
        let unsupported = |field: &str| Denial::EmailArgumentUnsupported {
            field: field.into(),
        };
        if let Some(fixed) = &self.args_fixed {
            for (field, value) in fixed {
                // Omitting a parameter can let the server add content the
                // person didn't approve (for example Gmail adding a signature).
                match fields.entry(field.clone()) {
                    serde_json::map::Entry::Vacant(slot) => {
                        slot.insert(value.clone());
                    }
                    serde_json::map::Entry::Occupied(slot) if slot.get() == value => {}
                    serde_json::map::Entry::Occupied(_) => return Err(unsupported(field)),
                }
            }
        }
        if let Some(allowed) = &self.args_allowed {
            if let Some(field) = fields.keys().find(|field| !allowed.contains(field)) {
                return Err(unsupported(field));
            }
        }
        Ok(())
    }

    pub(crate) fn hash(&self) -> String {
        let value =
            serde_json::to_value(self).expect("reviewed targets and words are serializable");
        crate::jcs::sha256_tagged(
            &crate::jcs::canonicalize_exact_integers(&value)
                .expect("reviewed action declarations are valid JSON"),
        )
    }
}

/// Choices and exact rule payloads fixed at filing time. Empty payloads are
/// meaningful: a once approval and a decline must also have been offered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuleOffer<H = LocalRuleHolder> {
    pub holder: H,
    pub declaration_hash: String,
    /// The action declares destinations, so a lasting choice names those.
    #[serde(rename = "complete_preview")]
    pub declares_targets: bool,
    /// The heading over the arguments on the card. Stored because a tool's title
    /// can change while the person reads, and the digest of a temporary preview
    /// covers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_label: Option<String>,
    /// The digest of the text that a local card was filed with. The words around
    /// the arguments can change while the card is open, with an update or when
    /// one is undone, and the person's answer counts for the text that they read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_sender: Option<crate::email::Account>,
    /// Set on every record of a paired computer's call. It says `false` only when an
    /// older version made the record for a card with a stored preview.
    #[serde(
        default,
        rename = "paired_email_transient",
        skip_serializing_if = "Option::is_none"
    )]
    pub paired_temporary: Option<bool>,
    /// The card exists because the service asked for a confirmation. Stored so
    /// that filing the card again says so again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_asked: bool,
    /// Set when the person has other computers for which a lasting choice could
    /// count, too. Each choice then says where it counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<Reach>,
    pub words: Option<ActionWords>,
    pub choices: BTreeMap<String, Vec<OfferedRule<H>>>,
}

/// Where the lasting choices of a card count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Reach {
    /// The one choice that can count on several computers. Every other one is
    /// for this computer only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<SignableChoice>,
}

/// A choice with the permission that the person's device signs for it. Made once
/// for a request, because a card that is filed again has to show the same one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SignableChoice {
    pub choice: String,
    pub record_b64url: String,
    pub payload_b64url: String,
    /// Names for what the permission is about, by the ids in its payload.
    pub subject_names: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OfferedRule<H = LocalRuleHolder> {
    pub holder: H,
    pub owner: String,
    pub connection: String,
    pub action: String,
    #[serde(flatten)]
    pub target: RuleTarget,
}

pub(crate) type PairedRuleOffer = RuleOffer<PairedRuleHolder>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PairedRuleHolder {
    pub caller: CallerIdentity,
    pub selector: String,
}

impl PairedRuleHolder {
    pub(crate) fn new(caller: CallerIdentity) -> Self {
        let selector = if caller.claim_kind.is_empty() {
            "claimless"
        } else {
            "exact_claim"
        };
        Self {
            caller,
            selector: selector.into(),
        }
    }

    pub(crate) fn as_rule_holder(&self) -> RuleHolder {
        RuleHolder::Paired {
            caller: self.caller.clone(),
            selector: self.selector.clone(),
        }
    }
}

impl RuleOffer {
    pub(crate) fn once(holder: LocalRuleHolder, declaration: &Declaration) -> Self {
        Self::new(holder, declaration, [OPTION_APPROVE, OPTION_DENY])
    }

    pub(crate) fn local_card<'a>(
        mut self,
        owner: &str,
        connection: &str,
        action: &str,
        uncovered: impl Iterator<Item = &'a Target>,
    ) -> Self {
        if self.holder.agent_id().is_none() {
            return self;
        }
        if self.declares_targets {
            self.add_target_choices(owner, connection, action, uncovered);
        } else {
            let rule = self.rule(owner, connection, action, RuleTarget::Action);
            self.choices.insert(ALWAYS_ACTION.into(), vec![rule]);
        }
        self
    }

    /// Offer a lasting email rule for `address`, already in the form a rule
    /// stores. It is kept as an ordinary offered rule, but an answer saves it
    /// as an email rule: a generic rule never lets mail out.
    pub(crate) fn offer_email_rule(
        &mut self,
        owner: &str,
        connection: &str,
        action: &str,
        address: String,
    ) {
        let rule = self.rule(
            owner,
            connection,
            action,
            RuleTarget::Target {
                kind: TargetKind::Email,
                scope: TargetScope::Exact,
                value: address,
            },
        );
        self.choices.insert(ALWAYS_EXACT.into(), vec![rule]);
    }

    /// Whether an answer can leave something behind.
    pub(crate) fn has_lasting_choice(&self) -> bool {
        [ALWAYS_EXACT, ALWAYS_SCOPE, ALWAYS_ACTION]
            .iter()
            .any(|choice| self.choices.contains_key(*choice))
    }

    /// The sender, rule and recipient address of an offered email rule.
    pub(crate) fn email_rule(&self) -> Option<(&crate::email::Account, &OfferedRule, &str)> {
        let sender = self.email_sender.as_ref()?;
        let [rule] = self.choices.get(ALWAYS_EXACT)?.as_slice() else {
            return None;
        };
        match &rule.target {
            RuleTarget::Target {
                kind: TargetKind::Email,
                scope: TargetScope::Exact,
                value,
            } => Some((sender, rule, value)),
            _ => None,
        }
    }
}

impl<H: Clone + PartialEq> RuleOffer<H> {
    pub(crate) fn new(
        holder: H,
        declaration: &Declaration,
        choices: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        Self {
            holder,
            declaration_hash: declaration.hash(),
            declares_targets: declaration.targets.is_some(),
            preview_label: None,
            preview_digest: None,
            email_sender: None,
            paired_temporary: None,
            service_asked: false,
            reach: None,
            words: declaration.words.clone(),
            choices: choices.into_iter().map(|id| (id.into(), vec![])).collect(),
        }
    }

    fn rule(
        &self,
        owner: &str,
        connection: &str,
        action: &str,
        target: RuleTarget,
    ) -> OfferedRule<H> {
        OfferedRule {
            holder: self.holder.clone(),
            owner: owner.into(),
            connection: connection.into(),
            action: action.into(),
            target,
        }
    }

    pub(crate) fn add_target_choices<'a>(
        &mut self,
        owner: &str,
        connection: &str,
        action: &str,
        uncovered: impl Iterator<Item = &'a Target>,
    ) {
        let mut uncovered = uncovered.collect::<BTreeSet<_>>().into_iter();
        if let Some(first) = uncovered.next() {
            let mut domain = first.kind.domain_scope(&first.value);
            let exact = std::iter::once(first)
                .chain(uncovered)
                .map(|target| {
                    if target.kind != first.kind
                        || target.kind.domain_scope(&target.value) != domain
                    {
                        domain = None;
                    }
                    self.rule(
                        owner,
                        connection,
                        action,
                        RuleTarget::Target {
                            kind: target.kind,
                            scope: TargetScope::Exact,
                            value: target.value.clone(),
                        },
                    )
                })
                .collect();
            self.choices.insert(ALWAYS_EXACT.into(), exact);
            if let Some(domain) = domain {
                self.choices.insert(
                    ALWAYS_SCOPE.into(),
                    vec![self.rule(
                        owner,
                        connection,
                        action,
                        RuleTarget::Target {
                            kind: first.kind,
                            scope: TargetScope::Domain,
                            value: domain.to_owned(),
                        },
                    )],
                );
            }
        }
    }

    /// The heading the card for this offer was filed with.
    pub(crate) fn filed_label(&self) -> &str {
        match (&self.preview_label, &self.email_sender) {
            (Some(label), _) => label,
            (None, Some(_)) => crate::consent_card::email::LABEL,
            (None, None) => crate::consent_card::preview::UNSTORED_LABEL,
        }
    }

    pub(crate) fn signable(&self, choice: &str) -> Option<&SignableChoice> {
        let signed = self.reach.as_ref()?.signed.as_ref();
        signed.filter(|signed| signed.choice == choice)
    }

    pub(crate) fn same_context(&self, other: &Self) -> bool {
        self.holder == other.holder && self.declaration_hash == other.declaration_hash
    }

    pub(crate) fn valid_under_live_scopes(&self) -> bool {
        self.choices.values().flatten().all(|rule| match &rule.target {
            RuleTarget::Action => true,
            RuleTarget::Target { kind, scope, value } => {
                kind.normalize_rule_value(*scope, value).as_deref() == Some(value.as_str())
                    && (*scope != TargetScope::Domain || self.choices.get(ALWAYS_EXACT).is_some_and(|exact| {
                        exact.iter().all(|exact| matches!(&exact.target,
                            RuleTarget::Target { kind: exact_kind, scope: TargetScope::Exact, value: exact_value }
                                if exact_kind == kind && kind.domain_scope(exact_value) == Some(value.as_str())))
                    }))
            }
        })
    }
}
