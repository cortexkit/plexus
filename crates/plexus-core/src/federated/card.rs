//! Body construction and call-bound tracking data for federated consent.
//! Filing, waiting and applying answers belong to the authorization path.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::FederatedCaller;
use crate::consent_card::{
    file_temporary_preview, preview, request_body, service_label, CardPreview, ParkedApproval,
};
use crate::jcs::{self, JcsError};
use crate::scope::CallScope;
use crate::storage::target_rules::{Declaration, PairedRuleHolder, PairedRuleOffer};
use crate::storage::{CatalogAction, ConnectionRecord, PlexusStore};
use crate::targets::Target;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Read,
    Write,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Only identity fields participate; names, attribution and route epochs do not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerIdentity {
    pub peer_fingerprint: String,
    pub pairing_id: String,
    pub peer_class: String,
    pub claim_kind: String,
    pub canonical_claim_identity: String,
}

impl From<&FederatedCaller> for CallerIdentity {
    fn from(caller: &FederatedCaller) -> Self {
        Self {
            peer_fingerprint: caller.attributes.peer_fingerprint.clone(),
            pairing_id: caller.attributes.pairing_id.clone(),
            peer_class: "computer".into(),
            claim_kind: caller.claim.claim_kind.into(),
            canonical_claim_identity: caller.claim.canonical_claim_identity.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallBinding {
    pub caller: CallerIdentity,
    pub owner_principal: String,
    pub subject: String,
    pub action: String,
    pub args_digest: String,
}

impl CallBinding {
    /// SHA-256 over the RFC 8785 object containing the entire binding and scope.
    /// The schema hash is checked separately when finding a pending record.
    pub fn dedup_key(&self, scope: Scope) -> Result<String, JcsError> {
        jcs::jcs_sha256(&json!({"binding": self, "scope": scope}))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Consumed,
    Declined,
    Expired,
    Withdrawn,
    Committed,
    Retired,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Consumed => "consumed",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::Committed => "committed",
            Self::Retired => "retired",
        }
    }
}

/// One requester correlation id, one call binding and at most one Cingulate ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub binding: CallBinding,
    pub selector: String,
    pub scope: Scope,
    pub filed_scope: Value,
    pub schema_hash: Option<String>,
    pub state: State,
    pub card_ref: Option<String>,
    /// Persist the original choice set; later row changes cannot widen it.
    pub standing_choices_offered: bool,
    pub(crate) rule_offer: Option<crate::storage::target_rules::PairedRuleOffer>,
}

impl Record {
    pub(crate) fn offered_always_allow(&self) -> bool {
        self.standing_choices_offered
            && self
                .rule_offer
                .as_ref()
                .is_none_or(|offer| offer.choices.contains_key("allow_always"))
    }

    pub(crate) fn binds_invoke(
        &self,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        args_hash: &str,
    ) -> bool {
        self.binding.owner_principal == connection.principal
            && self.binding.subject == connection.connection_id
            && self.binding.action == action.name
            && self.binding.args_digest == args_hash
            && self.schema_hash.as_deref() == Some(action.schema_hash.as_str())
            && self.scope.as_str() == action.risk
    }

    pub(crate) fn offered_target_choice(&self, choice: &str) -> bool {
        self.standing_choices_offered
            && self
                .rule_offer
                .as_ref()
                .and_then(|offer| offer.choices.get(choice))
                .is_some_and(|rules| !rules.is_empty())
    }
}

/// Context from the admitted route, not from tool arguments. A standing allow
/// with effective `ask_first` sets `per_call_only`, suppressing standing choices.
pub struct Context<'a> {
    pub caller: &'a FederatedCaller,
    pub filed_scope: &'a CallScope,
    pub expires_in_ms: i64,
    pub per_call_only: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum Search {
    Web,
    Code,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    UnsupportedRisk,
    UnsupportedPeerClass,
    Jcs(JcsError),
}

impl From<JcsError> for BuildError {
    fn from(error: JcsError) -> Self {
        Self::Jcs(error)
    }
}

/// The lasting grants a paired computer's card may offer. Each is offered only
/// where the stored answer spares the person the next card.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LastingGrants {
    /// "Always allow". It is stored for every read, or every write, of the
    /// connection. An action that asks first ignores it, and it never covers a
    /// destination.
    pub connection: bool,
    /// A rule for the destinations this call names, or for their domain.
    pub destinations: bool,
}

impl LastingGrants {
    pub(crate) fn for_action(
        action: &CatalogAction,
        declaration: &Declaration,
        asks_first: bool,
    ) -> Self {
        let destructive = action.tool_label.as_deref() == Some("destructive");
        Self {
            connection: !destructive && !asks_first && declaration.targets.is_none(),
            destinations: !destructive,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreparedCard {
    pub record: Record,
    pub body: Value,
}

impl PreparedCard {
    pub(crate) fn with_invoke_offer<'a>(
        mut self,
        declaration: &Declaration,
        uncovered: impl Iterator<Item = &'a Target>,
        lasting: LastingGrants,
    ) -> Self {
        let binding = &self.record.binding;
        let mut offer = PairedRuleOffer::new(
            PairedRuleHolder::new(binding.caller.clone()),
            declaration,
            if declaration.is_email_send() {
                [
                    crate::consent_card::OPTION_APPROVE,
                    crate::consent_card::OPTION_DENY,
                ]
            } else {
                ["allow_once", "deny_once"]
            },
        );
        if self.record.standing_choices_offered {
            offer.choices.insert("deny_always".into(), vec![]);
            if lasting.destinations {
                offer.add_target_choices(
                    &binding.owner_principal,
                    &binding.subject,
                    &binding.action,
                    uncovered,
                );
            }
            if lasting.connection {
                offer.choices.insert("allow_always".into(), vec![]);
            } else if let Some(options) = self.body["options"].as_array_mut() {
                options.retain(|option| option["id"] != "allow_always");
            }
        }
        self.record.rule_offer = Some(offer);
        self
    }

    /// File the call's own arguments as a temporary preview in place of the
    /// stored one. Approvals keeps the text only while the card is pending, so
    /// nothing a paired computer sent stays in its history.
    pub(crate) fn with_temporary_preview(
        mut self,
        preview: &CardPreview,
        reads_complete: bool,
    ) -> Self {
        file_temporary_preview(&mut self.body, preview, reads_complete);
        self
    }

    /// Construct an unfiled pending record and its body. This makes no store
    /// change, liveness query or requester call, including for flow/run claims.
    pub fn invoke(
        store: &PlexusStore,
        context: &Context<'_>,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        args: &Value,
        preview: &CardPreview,
    ) -> Result<Self, BuildError> {
        let scope = match action.risk.as_str() {
            "read" => Scope::Read,
            "write" => Scope::Write,
            _ => return Err(BuildError::UnsupportedRisk),
        };
        let service = service_label(store, &connection.app_key);
        let action_label = crate::governance::action_label(action, &action.name);
        let risk_shown = action.risk_shown();
        let verb = match (scope, risk_shown) {
            (Scope::Read, _) => "read from",
            (Scope::Write, "destructive") => "change or delete data in",
            (Scope::Write, _) => "make changes in",
        };
        let prompt = format!("{verb} {service} ({action_label})");
        Self::build(
            context,
            Inputs {
                owner_principal: &connection.principal,
                subject: &connection.connection_id,
                action: &action.name,
                action_label: action_label.as_ref(),
                service_label: &service,
                scope,
                risk_shown,
                schema_hash: Some(&action.schema_hash),
                prompt: &prompt,
                args,
                preview,
            },
        )
    }

    /// Construct a search card from the tool's arguments, never a backend's
    /// action or arguments. Searches have an empty owner and read scope.
    pub fn search(context: &Context<'_>, search: Search, args: &Value) -> Result<Self, BuildError> {
        let (tool, label, prompt) = match search {
            Search::Web => ("web_search", "Web search", "search the web"),
            Search::Code => (
                "code_search",
                crate::code_search::DISPLAY_LABEL,
                "search public code on GitHub",
            ),
        };
        Self::build(
            context,
            Inputs {
                owner_principal: "",
                subject: tool,
                action: tool,
                action_label: label,
                service_label: label,
                scope: Scope::Read,
                risk_shown: Scope::Read.as_str(),
                schema_hash: None,
                prompt,
                args,
                preview: &CardPreview::build(preview::LABEL, args, &[])?,
            },
        )
    }

    fn build(context: &Context<'_>, input: Inputs<'_>) -> Result<Self, BuildError> {
        if context.caller.attributes.peer_class
            != subc_protocol::scope::FederatedPeerClass::Computer
        {
            return Err(BuildError::UnsupportedPeerClass);
        }
        let claim = &context.caller.claim;
        let binding = CallBinding {
            caller: CallerIdentity::from(context.caller),
            owner_principal: input.owner_principal.into(),
            subject: input.subject.into(),
            action: input.action.into(),
            args_digest: jcs::jcs_sha256(input.args)?,
        };
        let dedup_key = binding.dedup_key(input.scope)?;
        let record = Record {
            id: crate::storage::new_id("fedcard"),
            binding,
            selector: if claim.claim_kind.is_empty() {
                "claimless"
            } else {
                "exact_claim"
            }
            .into(),
            scope: input.scope,
            filed_scope: serde_json::to_value(context.filed_scope)
                .expect("CallScope contains only JSON-representable fields"),
            schema_hash: input.schema_hash.map(str::to_owned),
            state: State::Pending,
            card_ref: None,
            standing_choices_offered: !context.per_call_only
                && matches!(claim.claim_kind, "" | "agent" | "flow"),
            rule_offer: None,
        };
        let body = request_body(
            &ParkedApproval {
                request_id: &record.id,
                dedup_key: &dedup_key,
                action_label: input.action_label,
                service_label: input.service_label,
                risk: input.risk_shown,
                args: input.args,
                preview: input.preview,
                temporary_preview: false,
                reads_complete: false,
                args_digest: &record.binding.args_digest,
                expires_in_ms: context.expires_in_ms,
                email: false,
                email_scope: None,
            },
            input.prompt,
            Value::Array(choice_options(record.standing_choices_offered)),
            "deny_once",
        );
        Ok(Self { record, body })
    }
}

pub(crate) fn choice_options(standing: bool) -> Vec<Value> {
    if standing {
        vec![
            json!({"id":"allow_once","label":"Allow this time","effect":"grant"}),
            json!({"id":"allow_always","label":"Always allow","effect":"grant"}),
            json!({"id":"deny_once","label":"Don't allow","effect":"decline"}),
            json!({"id":"deny_always","label":"Don't allow, and don't ask again","effect":"decline"}),
        ]
    } else {
        vec![
            json!({"id":"allow_once","label":"Allow this time","effect":"grant"}),
            json!({"id":"deny_once","label":"Don't allow","effect":"decline"}),
        ]
    }
}

struct Inputs<'a> {
    owner_principal: &'a str,
    subject: &'a str,
    action: &'a str,
    action_label: &'a str,
    service_label: &'a str,
    scope: Scope,
    /// Words the card only; `scope` is what an answer counts for.
    risk_shown: &'a str,
    schema_hash: Option<&'a str>,
    prompt: &'a str,
    args: &'a Value,
    preview: &'a CardPreview,
}

#[cfg(test)]
mod tests;
