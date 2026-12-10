use super::{LocalRuleHolder, RuleTarget};
use crate::consent_card::{OPTION_APPROVE, OPTION_DENY};
use crate::manifest::{ActionWords, TargetDeclaration};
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
}

impl Declaration {
    pub(crate) fn hash(&self) -> String {
        let value =
            serde_json::to_value(self).expect("reviewed targets and words are serializable");
        crate::jcs::sha256_tagged(
            &crate::jcs::canonicalize(&value)
                .expect("reviewed targets and words contain only strings"),
        )
    }
}

/// Choices and exact rule payloads fixed at filing time. Empty payloads are
/// meaningful: a once approval and a decline must also have been offered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuleOffer {
    pub holder: LocalRuleHolder,
    pub declaration_hash: String,
    pub complete_preview: bool,
    pub words: Option<ActionWords>,
    pub choices: BTreeMap<String, Vec<OfferedRule>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OfferedRule {
    pub holder: LocalRuleHolder,
    pub owner: String,
    pub connection: String,
    pub action: String,
    #[serde(flatten)]
    pub target: RuleTarget,
}

impl RuleOffer {
    pub(crate) fn once(holder: LocalRuleHolder, declaration: &Declaration) -> Self {
        Self {
            holder,
            declaration_hash: declaration.hash(),
            complete_preview: declaration.targets.is_some(),
            words: declaration.words.clone(),
            choices: [
                (OPTION_APPROVE.into(), vec![]),
                (OPTION_DENY.into(), vec![]),
            ]
            .into(),
        }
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
        let rule = |target| OfferedRule {
            holder: self.holder.clone(),
            owner: owner.to_owned(),
            connection: connection.to_owned(),
            action: action.to_owned(),
            target,
        };
        let mut uncovered = uncovered.collect::<BTreeSet<_>>().into_iter();
        if !self.complete_preview {
            self.choices
                .insert(ALWAYS_ACTION.into(), vec![rule(RuleTarget::Action)]);
        } else if let Some(first) = uncovered.next() {
            let mut domain = first.kind.domain_scope(&first.value);
            let exact = std::iter::once(first)
                .chain(uncovered)
                .map(|target| {
                    if target.kind != first.kind
                        || target.kind.domain_scope(&target.value) != domain
                    {
                        domain = None;
                    }
                    rule(RuleTarget::Target {
                        kind: target.kind,
                        scope: TargetScope::Exact,
                        value: target.value.clone(),
                    })
                })
                .collect();
            self.choices.insert(ALWAYS_EXACT.into(), exact);
            if let Some(domain) = domain {
                self.choices.insert(
                    ALWAYS_SCOPE.into(),
                    vec![rule(RuleTarget::Target {
                        kind: first.kind,
                        scope: TargetScope::Domain,
                        value: domain.to_owned(),
                    })],
                );
            }
        }
        self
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
