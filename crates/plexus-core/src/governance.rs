//! Complete-mediation governance and RESERVE → REVALIDATE → DISPATCH.
//!
//! This module is deliberately transport-agnostic. It reads only redacted
//! projections from the store, resolves a credential through the trait seam,
//! and hands the short-lived payload to a transport implementation.

pub mod assigned_mail;
mod dispatch;
mod gates;
mod held_approvals;
mod lasting_choice;
pub use lasting_choice::{OtherComputers, PersonsComputers};
mod open_questions;
use open_questions::Caller;
pub use open_questions::{SettledCall, CONSENT_OUTDATED};
#[cfg(test)]
mod plugin_tests;
mod reservation;

use held_approvals::RetriedApproval;
use reservation::{approval_scope_of, reservation_record};

use std::{borrow::Cow, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::consent_card::{
    execution_from_dispatch, CardPreview, ConsentCards, ParkedApproval, APPROVED_NOT_EXECUTED,
    CONSENT_CARD_DECIDER_PREFIX,
};
use crate::credentials::{
    CredentialError, CredentialSource, PermanentCredentialError, ResolvedCredential,
    TransientCredentialError,
};
use crate::decision_plane::{
    compute_grant_hash, reversibility_class_for_risk, verify_grant_hash, DecisionEnvelope,
    DecisionPlane, DecisionPlaneError, GrantHashInput, OutcomeReport, OutcomeTerminal, Verdict,
};
use crate::fingerprint;
use crate::github::credential::{
    BotCredentialDenial, BotCredentialFailure, HandleReadRefusalLog, VaultRefusalLog,
};
use crate::jcs;
use crate::manifest::{Risk, Tier};
use crate::scope::{
    approval_scope_verdict, ApprovalScope, ApprovalScopeVerdict, CallScope, ScopeReadError,
    ScopeReader, SCOPE_UNVERIFIABLE,
};
use crate::storage::{
    ActionRequestRecord, AuditRecord, CatalogAction, ConnectionRecord, EnsuredRequest, GrantRecord,
    PinnedGrant, PlexusStore, RelayOrigin, ReservationRecord, SnapshotGenerations,
    REQUEST_CANCELLED,
};
use crate::transport::{
    Retryability, TransmissionState, Transport, TransportRequest, TransportResponse,
};

/// Bounded retries when the decision plane rejects an outcome report.
/// How many times a decision-outcome report is attempted before the failure is
/// audited instead. Exported so a test can derive its fixture from the real
/// value rather than hardcoding 3 — a test that hardcodes the count silently
/// stops reaching the exhausted path when the constant changes.
pub const OUTCOME_REPORT_ATTEMPTS: usize = 3;

const APPROVAL_TTL_MS: i64 = 300_000;
const RESERVATION_TTL_MS: i64 = 60_000;
const PROJECTION_PRINCIPAL: &str = "reserved:basal";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    S1,
    S2,
    S3,
    S4,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
            Self::S4 => "S4",
        }
    }
}

/// Receipt-claim metadata stays separate from catalog arguments so internal
/// lease details cannot become part of a GitHub request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptClaim {
    pub agent_id: String,
    pub request_nonce: String,
    pub claim_owner: String,
    pub effect_index: usize,
    pub(crate) deletion_comment: Option<Value>,
}

/// Origin is internal authority, never decoded from caller arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOrigin {
    Ordinary,
    Facade,
}

/// Identifies the agent's approval associated with a facade operation. The
/// original facade request, not each mapped catalog call, owns its snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptApproval {
    pub action_request_id: String,
    pub agent_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub request_id: String,
    pub actor: String,
    pub principal: String,
    pub connection_id: String,
    pub action: String,
    pub args: Value,
    /// Agent attribution from a daemon stamp or a trusted repository binding.
    /// It does not replace the module principal used by policy and grant gates.
    pub attributed_agent_id: Option<String>,
    pub bound_agent_handle: Option<String>,
    pub expected_schema_hash: Option<String>,
    pub approved_request_id: Option<String>,
    /// Which kind of authority this call is claiming. An interactive call
    /// claims `invoke`; a scheduled poll claims `poll`. The gates only ever
    /// consider grants of the claimed kind, which is the only place the
    /// distinction between "you may read when you ask" and "a timer may read
    /// every N seconds" can live — no gate reads `actor`, so attribution
    /// alone cannot express it.
    authority_kind: String,
    poll_connection_owner: Option<String>,
    /// The daemon scope the call's route was bound under. Written on the
    /// call's audit rows and on any approval request it raises.
    scope: Option<CallScope>,
    /// Whether the scope may make an ordinary invoke act as its agent. False
    /// for calls such as `web_search` where the scope's agent is attribution
    /// only.
    scope_grants_agent: bool,
    // The local run stamp used to authorize a named plugin call. Kept apart
    // from ordinary delegation, including when a held call is restored.
    plugin_run_id: Option<String>,
    /// A named plugin read made by a flow that acts as its Fonso. Like a
    /// code run, it needs the Fonso's plugin grant and the carrier's module
    /// grant, but it never files an approval card.
    plugin_flow: bool,
    reject_plugin_connections: bool,
    /// A tool call that arrives over a route can file an approval card only
    /// when the daemon stamped a session or plugin run that can own the card.
    /// Authorization called from
    /// inside plexus can hold a cardless request only when consent cards are
    /// not configured; a composed daemon refuses unscoped approval requests.
    requires_session_consent: bool,
    supports_per_call_approval: bool,
    /// The key the carrier (`principal`) gave this call. Stored on the
    /// approval request the call raises, so the carrier or its scope's owner
    /// can withdraw the call by it.
    call_key: Option<String>,
    /// The call from which this call was relayed, as the relay stated it.
    /// Written on the call's audit rows and on any approval request it raises, for
    /// attribution only: no gate, key or lookup reads it.
    relay_origin: Option<RelayOrigin>,
    /// The agent a worker scope says it is working for (the stamp's
    /// `on_behalf_of_agent`). Records attribution and can only narrow Gmail
    /// access. It never gives the worker that agent's grants or credentials.
    on_behalf_of_agent: Option<String>,
    origin: RequestOrigin,
    receipt_approval: Option<ReceiptApproval>,
    receipt: Option<ReceiptClaim>,
    ownership_proof: Option<crate::github::facade::effects::OwnershipProof>,
    /// The bound repository a crate-internal GitHub read already resolved from
    /// the binding table, used by the repository resolver in place of a
    /// `repository` argument. It lives here so the routing field is not sent
    /// to the vendor, which does not declare it. No caller argument or wire
    /// field can set it.
    resolved_repository: Option<String>,
    resolved_github_search_repositories: Option<Vec<String>>,
    diagnostic_tool: String,
    federated_caller: Option<crate::federated::FederatedCaller>,
    federated_row_id: Option<String>,
    federated_card_ref: Option<String>,
    pub(crate) federated_held_reply: bool,
    pub(crate) federated_deadline: Option<std::time::Instant>,
    pub(crate) federated_search_use: Option<crate::web_search::federated::SearchUse>,
    federated_answer: Option<(
        crate::federated::card::Record,
        crate::storage::federated_store::commit::Answer,
    )>,
    federated_search: Option<crate::federated::card::CallBinding>,
    /// The service answered this call's first attempt by asking the person for
    /// a confirmation. An effective `allow` then counts as `ask_first`, so a
    /// card collects the consent the answer needs. Every stricter gate decides
    /// as it would without this.
    service_asked: bool,
    /// The service leaves this plugin tool out of its list. The call is judged
    /// up to the permissions and goes no further.
    unlisted_tool: bool,
    /// The sign-in has none of the permissions that the plugin declares. The
    /// call is judged up to the policy and goes no further.
    no_permission: bool,
    /// The tool's name for a call whose carrier reads `late_results`. Such a
    /// call doesn't wait for the person: it's kept, and its result comes later.
    held_program_tool: Option<String>,
}

/// Authority claimed by an interactive call an agent or operator made.
pub const AUTHORITY_INVOKE: &str = "invoke";
const TARGET_DENIED_CODE: &str = "target_denied";
pub const TARGET_DENIED_MESSAGE: &str =
    "The person has forbidden this call. Do not try another way or ask again.";

/// What a Fonso reads when a person's answer or setting stopped its call. "Done" and not "sent",
/// because a service may have asked for the confirmation itself.
pub fn stopped_by_the_person(code: &str) -> Option<&'static str> {
    Some(match code {
        "consent_denied" => {
            "The person said no to this call. Nothing was done. Don't try it again unless they ask for it."
        }
        "consent_expired" => {
            "Nobody answered the card in time. Nothing was done. Make the same call again if it is still needed."
        }
        "consent_withdrawn" => "The card was closed before the person answered. Nothing was done.",
        "policy_blocked" => "The person's settings block this action. Nothing was done.",
        "catalog_action_disabled" => "This action is switched off. Nothing was done.",
        "connection_disabled" | "connection_revoked" => {
            "The connection to this service is turned off. Nothing was done."
        }
        "resource_filter_value_denied" => {
            "The limits set for this connection don't allow this. Nothing was done."
        }
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestStatus {
    Pending,
    Approved,
    Consumed,
    Denied,
    Expired,
    Cancelled,
    Unknown,
}

impl RequestStatus {
    fn of(status: &str) -> Self {
        match status {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "consumed" => Self::Consumed,
            "denied" => Self::Denied,
            "expired" => Self::Expired,
            REQUEST_CANCELLED => Self::Cancelled,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PolicyEffect {
    Allow,
    AskFirst,
    Block,
}

impl PolicyEffect {
    pub(crate) fn of(effect: &str) -> Self {
        match effect {
            "allow" => Self::Allow,
            "ask_first" => Self::AskFirst,
            _ => Self::Block,
        }
    }
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AskFirst => "ask_first",
            Self::Block => "block",
        }
    }
}

/// Web search and code search can't wait for a per-call approval, so an
/// `ask_first` policy on them is refused rather than filing a card. The search
/// tools check this before they start, and authorization checks it again with
/// this same predicate, so a policy changed between the two checks still can't
/// file a card that no tool call would ever wait for.
pub(crate) fn per_call_approval_unsupported(effect: &str, supports_per_call: bool) -> bool {
    effect == "ask_first" && !supports_per_call
}

/// Authority claimed by a scheduled poll that nobody asked for. Kept distinct
/// from `invoke` because the authority chain gates a call's SHAPE (who, which
/// connection, which action, what risk) and says nothing about its frequency or
/// lifetime — which is exactly the dimension a timer adds. Without a separate
/// kind, one interactive consent silently authorizes unbounded unattended
/// invocations for unbounded time.
pub const AUTHORITY_POLL: &str = "poll";

/// Authority to CONSUME the events another principal's subscriptions already
/// collected: read one by its key, and see the watches that collect them.
///
/// Every other read in this store is scoped to the principal that owns the row,
/// which is correct and is also why a consumer could not exist. The operator
/// ceremony runs as `Principal::Direct`, so subscriptions are owned by `direct`,
/// while a supervised consumer authenticates as `Principal::Reserved` and sees a
/// correctly empty lane. Without this kind the only way for a consumer to see
/// anything is to run its own parallel ceremony -- its own connection, its own
/// credential binding, its own duplicate subscriptions -- which doubles the
/// polling of the same vendor to deliver the same rows twice.
///
/// STRICTLY LESS AUTHORITY THAN THE KINDS BESIDE IT. It cannot poll, invoke,
/// subscribe, or reach a credential; the vendor call already happened and was
/// already paid for under someone else's authority. What it grants is sight of
/// the result.
///
/// Kept as its OWN kind rather than folded into `poll` for the same reason poll
/// is not folded into invoke: a distinct kind cannot be satisfied by authority
/// minted for a different purpose. An operator granting a background poll is not
/// thereby exporting its results to a third party.
pub const AUTHORITY_EVENTS_CONSUME: &str = "events_consume";

impl AuthorizationRequest {
    pub(crate) fn routing_context(&self) -> Value {
        let mut routing = serde_json::json!({"repository": self.resolved_repository, "tool": self.diagnostic_tool, "supports_per_call_approval": self.supports_per_call_approval});
        if let Some(run_id) = &self.plugin_run_id {
            routing["plugin_run_id"] = serde_json::json!(run_id);
        }
        if let Some(agent) = &self.on_behalf_of_agent {
            routing["on_behalf_of_agent"] = serde_json::json!(agent);
        }
        routing
    }
    pub fn new(
        principal: impl Into<String>,
        connection_id: impl Into<String>,
        action: impl Into<String>,
        args: Value,
    ) -> Self {
        let principal = principal.into();
        Self {
            request_id: new_request_id(),
            actor: principal.clone(),
            principal,
            connection_id: connection_id.into(),
            action: action.into(),
            args,
            attributed_agent_id: None,
            bound_agent_handle: None,
            expected_schema_hash: None,
            approved_request_id: None,
            authority_kind: AUTHORITY_INVOKE.to_string(),
            poll_connection_owner: None,
            scope: None,
            scope_grants_agent: false,
            plugin_run_id: None,
            plugin_flow: false,
            reject_plugin_connections: false,
            requires_session_consent: false,
            supports_per_call_approval: true,
            call_key: None,
            relay_origin: None,
            on_behalf_of_agent: None,
            origin: RequestOrigin::Ordinary,
            receipt_approval: None,
            receipt: None,
            ownership_proof: None,
            resolved_repository: None,
            resolved_github_search_repositories: None,
            diagnostic_tool: "invoke".into(),
            federated_caller: None,
            federated_search: None,
            federated_row_id: None,
            federated_card_ref: None,
            federated_held_reply: false,
            federated_deadline: None,
            federated_search_use: None,
            federated_answer: None,
            service_asked: false,
            unlisted_tool: false,
            no_permission: false,
            held_program_tool: None,
        }
    }

    /// This call again, to be made if the service answers it by asking the
    /// person for a confirmation. None when a card could not collect that
    /// confirmation, or when this already is that second attempt.
    ///
    /// The second attempt has its own request id, because audit rows of one
    /// attempt share an id. The id is built from the first one, so the row that
    /// files the card can be matched with the attempt the service questioned.
    fn after_service_asks(&self) -> Option<Self> {
        let can_ask = !self.service_asked
            && self.has_consent_scope()
            && self
                .scope
                .as_ref()
                .is_some_and(|scope| scope.flow_id.is_none())
            && self.supports_per_call_approval
            && self.origin == RequestOrigin::Ordinary
            && self.authority_kind == AUTHORITY_INVOKE
            && self.federated_caller.is_none();
        can_ask.then(|| Self {
            request_id: format!("confirm_{}", self.request_id),
            service_asked: true,
            ..self.clone()
        })
    }

    /// Claim scheduled-poll authority instead of interactive invoke authority.
    /// This low-level transition is private so callers must use the checked
    /// poll constructor on [`GovernanceEngine`].
    fn for_poll(mut self, subscription_id: &str) -> Self {
        self.authority_kind = AUTHORITY_POLL.to_string();
        self.actor = format!("trigger:{subscription_id}");
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = request_id.into();
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = actor.into();
        self
    }

    pub(crate) fn with_diagnostic_tool(mut self, tool: &str) -> Self {
        self.diagnostic_tool = tool.into();
        self
    }

    pub fn with_schema_hash(mut self, schema_hash: impl Into<String>) -> Self {
        self.expected_schema_hash = Some(schema_hash.into());
        self
    }

    pub(crate) fn without_per_call_approval(mut self) -> Self {
        self.supports_per_call_approval = false;
        self
    }

    /// Attribute a trusted, resolved bot binding to its agent and handle.
    pub fn with_bound_agent(
        mut self,
        agent_id: impl Into<String>,
        handle: impl Into<String>,
    ) -> Self {
        self.attributed_agent_id = Some(agent_id.into());
        self.bound_agent_handle = Some(handle.into());
        self
    }

    pub fn approved_from(mut self, request_id: impl Into<String>) -> Self {
        self.approved_request_id = Some(request_id.into());
        self
    }

    /// Attribute the call to the agent named by the route's daemon scope stamp.
    pub fn with_attributed_agent(mut self, agent_id: impl Into<String>) -> Self {
        self.attributed_agent_id = Some(agent_id.into());
        self.bound_agent_handle = None;
        self
    }

    /// The call was made on a route bound under `scope`. When the scope
    /// delegates to its agent under an authorized owner
    /// ([`CallScope::acting_agent`]), an ordinary invoke is judged as that
    /// agent: it needs the agent's own grant on top of the module grant.
    pub fn with_scope(mut self, scope: CallScope) -> Self {
        self.scope = Some(scope);
        self.scope_grants_agent = true;
        self
    }

    /// The call was made under `scope`, but the scope's agent is attribution
    /// only: no agent grant is ever required. The scope is still written on
    /// the audit rows.
    pub fn with_scope_attribution_only(mut self, scope: CallScope) -> Self {
        self.scope = Some(scope);
        self.scope_grants_agent = false;
        self
    }

    /// Attach the daemon scope and run ID from a named plugin tool's bind.
    /// Neither value can come from the tool's arguments.
    pub fn with_plugin_run_scope(mut self, scope: CallScope, run_id: String) -> Self {
        self.scope = Some(scope);
        self.scope_grants_agent = false;
        self.plugin_run_id = Some(run_id);
        self
    }

    /// Attach the flow scope from a named plugin tool's bind. The flow acts
    /// as the Fonso stamped on it ([`CallScope::plugin_flow_agent`]); neither
    /// value can come from the tool's arguments.
    pub fn with_plugin_flow_scope(mut self, scope: CallScope) -> Self {
        self.scope = Some(scope);
        self.scope_grants_agent = false;
        self.plugin_flow = true;
        self
    }

    /// Whether this is a named plugin call that must act as a Fonso: a code
    /// run's or a flow's.
    pub(crate) fn is_named_plugin_call(&self) -> bool {
        self.plugin_run_id.is_some() || self.plugin_flow
    }

    /// Generic facade invoke must not reach a plugin installed after the
    /// facade classified the target but before governance looked it up.
    pub fn without_plugin_connections(mut self) -> Self {
        self.reject_plugin_connections = true;
        self
    }

    fn has_consent_scope(&self) -> bool {
        if self.plugin_flow {
            // Flows have no one to show a card to.
            false
        } else if self.plugin_run_id.is_some() {
            self.acting_agent().is_some()
        } else {
            ConsentCards::available_scope(self.scope.as_ref())
        }
    }

    pub fn scope(&self) -> Option<&CallScope> {
        self.scope.as_ref()
    }

    /// The carrier gave this call `call_key`. If the call is held for
    /// approval, the request is stored under `(carrier, call_key)` and can be
    /// withdrawn by that key. A call without a key still runs as before, but
    /// cannot be withdrawn.
    pub fn with_call_key(mut self, call_key: impl Into<String>) -> Self {
        self.call_key = Some(call_key.into());
        self
    }

    /// The call was relayed from `relay_origin`. It is recorded on the audit
    /// rows and on any approval request the call raises, and changes nothing
    /// else: the request is still keyed by [`Self::with_call_key`].
    pub fn with_relay_origin(mut self, relay_origin: RelayOrigin) -> Self {
        self.relay_origin = Some(relay_origin);
        self
    }

    /// Record the agent a worker scope works for on this call's audit rows.
    /// This can restrict mail access, but grants nothing and is never the acting agent.
    pub fn with_on_behalf_of_agent(mut self, agent: impl Into<String>) -> Self {
        self.on_behalf_of_agent = Some(agent.into());
        self
    }

    /// The agent an ordinary invoke must also hold a grant for, if any.
    pub fn acting_agent(&self) -> Option<&str> {
        if self.federated_caller.is_some()
            || self.origin != RequestOrigin::Ordinary
            || self.authority_kind != AUTHORITY_INVOKE
        {
            return None;
        }
        let scope = self.scope.as_ref()?;
        if self
            .plugin_run_id
            .as_deref()
            .is_some_and(|id| !id.is_empty())
        {
            // Code runs do not delegate ordinary connector authority. Only
            // a named plugin call may act as the stamped agent without
            // `delegates`, and the plugin and module grants must both pass.
            scope.plugin_run_agent()
        } else if self.plugin_flow {
            scope.plugin_flow_agent()
        } else if self.scope_grants_agent {
            scope.acting_agent()
        } else {
            None
        }
    }

    /// Attach facts from an admitted federated bind, never from tool arguments.
    pub fn with_federated_caller(mut self, caller: crate::federated::FederatedCaller) -> Self {
        self.federated_caller = Some(caller);
        self.attributed_agent_id = None;
        self.bound_agent_handle = None;
        self
    }

    /// Record whether the federated route declared that it can hold a reply.
    /// This is not a tool argument or an authority grant.
    pub fn with_federated_held_reply(mut self, declared: bool) -> Self {
        self.federated_held_reply = declared;
        self
    }

    pub(crate) fn with_federated_search(
        mut self,
        binding: crate::federated::card::CallBinding,
    ) -> Self {
        self.federated_search = Some(binding);
        self
    }

    pub fn origin(&self) -> RequestOrigin {
        self.origin
    }

    pub(crate) fn ownership_proof(
        &self,
    ) -> Option<&crate::github::facade::effects::OwnershipProof> {
        self.ownership_proof.as_ref()
    }

    /// Route by a repository the caller already resolved from the binding
    /// table instead of a `repository` argument. Crate-internal: only plexus's
    /// own GitHub read path may state the route out of band.
    pub(crate) fn with_resolved_repository(mut self, repository: impl Into<String>) -> Self {
        self.resolved_repository = Some(repository.into());
        self
    }

    pub(crate) fn resolved_repository(&self) -> Option<&str> {
        self.resolved_repository.as_deref()
    }

    pub(crate) fn with_resolved_github_search(mut self, repositories: Vec<String>) -> Self {
        self.resolved_github_search_repositories = Some(repositories);
        self
    }

    pub(crate) fn resolved_github_search(&self) -> bool {
        self.resolved_github_search_repositories().is_some()
    }

    pub(crate) fn resolved_github_search_repositories(&self) -> Option<&[String]> {
        self.resolved_github_search_repositories.as_deref()
    }
}

/// Only the facade router can mint this internal origin; ordinary invoke
/// arguments have no path to it.
pub(crate) mod facade_origin {
    use super::{AuthorizationRequest, ReceiptApproval, ReceiptClaim, RequestOrigin};

    /// Trusted crate-internal facade routing calls this after scope checks;
    /// no request argument or wire field can construct this origin.
    pub(crate) fn request(
        mut request: AuthorizationRequest,
        approval: Option<ReceiptApproval>,
    ) -> AuthorizationRequest {
        request.origin = RequestOrigin::Facade;
        request.receipt_approval = approval;
        request
    }

    /// Only the verified facade can attach an effect's durable claim. The
    /// catalog args remain untouched and are safe to hand to the transport.
    pub(crate) fn receipt_request(
        mut request: AuthorizationRequest,
        approval: Option<ReceiptApproval>,
        claim: ReceiptClaim,
        proof: crate::github::facade::effects::OwnershipProof,
    ) -> AuthorizationRequest {
        request.origin = RequestOrigin::Facade;
        request.receipt_approval = approval;
        request.receipt = Some(claim);
        request.ownership_proof = Some(proof);
        request
    }
}

/// Refusal returned before a poll request can claim scheduled authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollAuthorizationRefusal {
    ActionNotFound,
    ActionRiskNotRead,
    ActionQuarantined,
    ActionDisabled,
    ActionUnavailable(String),
    StoreFailure,
}

/// The call carried by [`Denial::NeedsDecisionPlane`]. No decision plane is
/// configured in production, so every S3/S4 call is refused with this
/// envelope; [`DecisionEnvelope`] is what a configured plane would be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionPlaneEnvelope {
    pub request_id: String,
    pub connection_id: String,
    pub action: String,
    pub args_hash: String,
    pub schema_hash: String,
    pub severity: Severity,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionDenial {
    NotFound,
    Disabled,
    Revoked,
    Pending,
    Unhealthy,
    /// The plugin has no sign-in, or its service ended the one it had.
    SignInNeeded {
        /// The whole sentence for the caller. It names the plugin.
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogDenial {
    NotFound,
    Quarantined,
    Disabled,
    SchemaMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantDenial {
    Missing,
    Expired,
    RiskCeiling,
    ActionSelector,
    ConnectionAdminRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDenial {
    Blocked,
    DestructiveToolAllowForbidden,
    TargetDenied,
    TargetDeclarationChanged,
    AskFirst,
    ApprovalMissing,
    ApprovalExpired,
    ApprovalShapeMismatch,
    /// The approval already authorized a dispatch. An ordinary approval is
    /// single-use: it is consumed when its reservation is claimed for sending,
    /// so a retry with the same approval must not send the call again.
    ApprovalConsumed,
    /// An operator tried to approve a request that was already approved or
    /// denied. Distinct from an expired request, which was never decided.
    ApprovalAlreadyDecided,
    /// The request was withdrawn by its carrier or its scope's owner, so it
    /// can never be approved or sent.
    ApprovalWithdrawn,
    /// The carrier already used this call's `call_key` for a request that
    /// cannot take this call: another call, or this call after its request
    /// was decided, withdrawn, sent or expired. A key names one call, so no
    /// second request is raised under it.
    CallKeyReused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeverityDenial {
    DecisionDenied { reason: String },
    GrantHashMismatch,
    DecisionPlaneFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceDenial {
    MissingRequiredFilter(String),
    ValueNotAllowed(String),
    WriteFiltersAbsent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialDenial {
    Missing,
    StoreUnavailable,
    Permanent(PermanentCredentialError),
    AuthRequired,
    Transient(TransientCredentialError),
}

impl CredentialDenial {
    fn reason_code(&self) -> &'static str {
        match self {
            Self::Missing => "credential_missing",
            Self::StoreUnavailable => "credential_store_unavailable",
            Self::Permanent(_) => "credential_permanent",
            Self::AuthRequired => "credential_auth_required",
            Self::Transient(reason) => transient_credential_code(*reason),
        }
    }
}

/// The code when the sign-in is kept on another of the person's computers and
/// that computer can't be reached.
pub const CREDENTIAL_HOME_UNREACHABLE: &str = "credential_home_unreachable";

/// Name WHICH transient credential failure occurred, rather than collapsing
/// them into one code.
///
/// They have different remedies. A locked vault clears by itself. A sign-in
/// that is kept on another of the person's computers works again when that
/// computer can be reached.
///
/// `credential_route_failed` is everything else. Either the vault was never
/// reached, for example because this module calls it by a name that it no longer
/// has, or it answered with a temporary failure of its own, such as a renewal
/// that didn't work. An operator who sees this code checks the route to the
/// vault first and the vault's own health second.
fn transient_credential_code(reason: TransientCredentialError) -> &'static str {
    match reason {
        TransientCredentialError::RefreshFailed => "credential_route_failed",
        TransientCredentialError::VaultLocked => "credential_vault_locked",
        TransientCredentialError::ContextOverflow => "credential_context_overflow",
        TransientCredentialError::HomeUnreachable => CREDENTIAL_HOME_UNREACHABLE,
    }
}

/// Authorization denials are typed and carry no vendor or credential text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverDenial {
    StoreFailure,
    RepositoryUnbound,
    RequestFieldForbidden { field: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// This computer doesn't hold the `watch.github` role that the poll or
    /// relay call needs.
    GithubWatchNotHeld {
        state: Value,
    },
    /// The caller's own deadline passed before the call was sent.
    RequestDeadlineExceeded,
    Connection(ConnectionDenial),
    PluginToolUnavailable,
    LimitedToAssignedMail,
    MailLimitsUnknown,
    AgentMove(crate::storage::github_store::agent_move::BotMoveGate),
    AgentResidenceUnavailable,
    AgentScopeRequired,
    Catalog(CatalogDenial),
    Resolver(ResolverDenial),
    BotActionRequiresFacade,
    OwnershipProofMissing,
    CredentialMaterialForbidden,
    ConsentUnavailable {
        action: String,
    },
    EmailSendCardRequired,
    /// The answer to a send card saved a lasting email rule for `address`, and
    /// the send was then refused for the reason in `denial`. Codes and retry
    /// advice are those of the inner denial; only the message adds the rule.
    AfterSavedEmailRule {
        address: String,
        denial: Box<Denial>,
    },
    FederatedConsentDenied,
    FederatedPairingEnded,
    FederatedLivenessUnavailable,
    AccessPending {
        elicitation_id: String,
        service: String,
        action: String,
    },
    ConsentRefused {
        code: &'static str,
        elicitation_id: String,
    },
    Grant(GrantDenial),
    GrantRefusal(crate::grant_refusal::GrantRefusal),
    PluginAgentGrantAbsent(crate::grant_refusal::GrantRefusal),
    PluginAccessNotCheckedYet {
        plugin: String,
    },
    Policy(PolicyDenial),
    Severity(Box<SeverityDenial>),
    NeedsDecisionPlane(Box<DecisionPlaneEnvelope>),
    ResourceFilter(ResourceDenial),
    Credential(CredentialDenial),
    ActionRequestCreated {
        request_id: String,
    },
    /// A top-level argument the action's pinned schema does not declare. The
    /// field is the argument's name, never its value.
    ArgumentUndeclared {
        field: String,
    },
    EmailArgumentUnsupported {
        field: String,
    },
    /// A recipient or subject that reads differently on the card than it is.
    EmailArgumentMisleading {
        field: &'static str,
        problem: crate::email::MisleadingText,
    },
    ActionUnavailable {
        code: String,
    },
    EmailSenderUnverified,
    RecipientArgumentInvalid {
        pointer: String,
    },
    ApprovalPreviewTooLong {
        action: String,
        length: usize,
        limit: usize,
    },
    StoreFailure,
}

pub struct AuthorityEvaluation {
    pub grant: Option<GrantRecord>,
    pub agent_grant_pin: Option<PinnedGrant>,
    pub policy: Option<crate::storage::PolicyRecord>,
    pub policy_inputs: Option<PolicyInputs>,
    pub policy_effect: &'static str,
}

fn grant_denial(
    request: &AuthorizationRequest,
    layer: crate::grant_refusal::Layer,
    reason: GrantDenial,
) -> Denial {
    use crate::grant_refusal::Cause;
    let flow = request
        .scope
        .as_ref()
        .is_some_and(|scope| scope.flow_id.is_some());
    let layered_missing = reason == GrantDenial::Missing && request.acting_agent().is_some();
    if !flow && !layered_missing {
        return Denial::Grant(reason);
    }
    let cause = match reason {
        GrantDenial::Missing => Cause::Missing,
        GrantDenial::Expired => Cause::Expired,
        GrantDenial::ActionSelector => Cause::ActionSelector,
        GrantDenial::RiskCeiling => Cause::RiskCeiling,
        other => return Denial::Grant(other),
    };
    Denial::GrantRefusal(layered_grant_refusal(request, layer, cause))
}

fn layered_grant_refusal(
    request: &AuthorizationRequest,
    layer: crate::grant_refusal::Layer,
    cause: crate::grant_refusal::Cause,
) -> crate::grant_refusal::GrantRefusal {
    use crate::grant_refusal::{GrantRefusal, GrantTarget, Layer};
    let grantee = match layer {
        Layer::Module => &request.principal,
        Layer::Agent => request
            .acting_agent()
            .or(request.attributed_agent_id.as_deref())
            .unwrap_or(""),
    };
    let tool = if request.origin == RequestOrigin::Facade {
        "github"
    } else {
        request.diagnostic_tool.as_str()
    };
    GrantRefusal::new(
        GrantTarget::new(
            layer,
            grantee,
            tool,
            Some(&request.connection_id),
            &request.action,
        ),
        cause,
    )
}

impl Denial {
    pub fn reason_code(&self) -> &str {
        match self {
            Self::ActionUnavailable { code } => code,
            Self::AfterSavedEmailRule { denial, .. } => denial.reason_code(),
            _ => self.static_reason_code(),
        }
    }

    pub(crate) fn static_reason_code(&self) -> &'static str {
        match self {
            Self::AfterSavedEmailRule { denial, .. } => denial.static_reason_code(),
            Self::GithubWatchNotHeld { .. } => GITHUB_WATCH_NOT_HELD,
            Self::RequestDeadlineExceeded => "request_deadline_exceeded",
            Self::PluginToolUnavailable => "plugin_tool_unavailable",
            Self::LimitedToAssignedMail => crate::mail_limit::LIMITED_CODE,
            Self::MailLimitsUnknown => crate::mail_limit::UNKNOWN_CODE,
            Self::AgentMove(gate) => gate.code(),
            Self::AgentResidenceUnavailable => "stale_authority",
            Self::AgentScopeRequired => "agent_scope_required",
            Self::BotActionRequiresFacade => "bot_action_requires_facade",
            Self::OwnershipProofMissing => "ownership_proof_missing",
            Self::CredentialMaterialForbidden => "credential_material_forbidden",
            Self::ConsentUnavailable { .. } | Self::EmailSendCardRequired => "consent_unavailable",
            Self::FederatedConsentDenied => "consent_denied",
            Self::FederatedPairingEnded => "federated_pairing_ended",
            Self::FederatedLivenessUnavailable => "federated_liveness_unavailable",
            Self::AccessPending { .. } => "access_pending",
            Self::ConsentRefused { code, .. } => code,
            Self::RecipientArgumentInvalid { .. } => "recipient_argument_invalid",
            Self::EmailArgumentUnsupported { .. } | Self::EmailArgumentMisleading { .. } => {
                "email_argument_unsupported"
            }
            Self::ActionUnavailable { .. } => "action_unavailable",
            Self::EmailSenderUnverified => "email_sender_unverified",
            Self::ApprovalPreviewTooLong { .. } => "approval_preview_too_long",
            Self::Resolver(reason) => match reason {
                ResolverDenial::StoreFailure => "store_failure",
                ResolverDenial::RepositoryUnbound => "repository_unbound",
                ResolverDenial::RequestFieldForbidden { .. } => "request_field_forbidden",
            },
            Self::Connection(reason) => match reason {
                ConnectionDenial::NotFound => "connection_not_found",
                ConnectionDenial::Disabled => "connection_disabled",
                ConnectionDenial::Revoked => "connection_revoked",
                ConnectionDenial::Pending => "connection_pending",
                ConnectionDenial::Unhealthy => "connection_unhealthy",
                ConnectionDenial::SignInNeeded { .. } => "sign_in_needed",
            },
            Self::Catalog(reason) => match reason {
                CatalogDenial::NotFound => "catalog_action_not_found",
                CatalogDenial::Quarantined => "catalog_action_quarantined",
                CatalogDenial::Disabled => "catalog_action_disabled",
                CatalogDenial::SchemaMismatch => "catalog_schema_mismatch",
            },
            Self::GrantRefusal(refusal) | Self::PluginAgentGrantAbsent(refusal) => refusal.code(),
            Self::PluginAccessNotCheckedYet { .. } => "access_not_checked_yet",
            Self::Grant(reason) => match reason {
                GrantDenial::Missing => "grant_missing",
                GrantDenial::Expired => "grant_expired",
                GrantDenial::RiskCeiling => "grant_risk_ceiling",
                GrantDenial::ActionSelector => "grant_action_selector",
                GrantDenial::ConnectionAdminRequired => "connection_admin_required",
            },
            Self::Policy(reason) => match reason {
                PolicyDenial::Blocked => "policy_blocked",
                PolicyDenial::TargetDenied => TARGET_DENIED_CODE,
                PolicyDenial::DestructiveToolAllowForbidden => "destructive_tool_allow_forbidden",
                PolicyDenial::TargetDeclarationChanged => "target_declaration_changed",
                PolicyDenial::AskFirst => "policy_ask_first",
                PolicyDenial::ApprovalMissing => "approval_missing",
                PolicyDenial::ApprovalExpired => "approval_expired",
                PolicyDenial::ApprovalShapeMismatch => "approval_shape_mismatch",
                PolicyDenial::ApprovalConsumed => "approval_consumed",
                PolicyDenial::ApprovalAlreadyDecided => "approval_already_decided",
                PolicyDenial::ApprovalWithdrawn => "approval_withdrawn",
                PolicyDenial::CallKeyReused => "call_key_reused",
            },
            Self::Severity(reason) => match reason.as_ref() {
                SeverityDenial::DecisionDenied { .. } => "decision_denied",
                SeverityDenial::GrantHashMismatch => "grant_hash_mismatch",
                SeverityDenial::DecisionPlaneFailure => "decision_plane_failure",
            },
            Self::NeedsDecisionPlane(_) => "needs_decision_plane",
            Self::ResourceFilter(reason) => match reason {
                ResourceDenial::MissingRequiredFilter(_) => "resource_filter_missing",
                ResourceDenial::ValueNotAllowed(_) => "resource_filter_value_denied",
                ResourceDenial::WriteFiltersAbsent => "write_filters_absent",
            },
            Self::Credential(reason) => match reason {
                CredentialDenial::Missing => "credential_missing",
                CredentialDenial::StoreUnavailable => "credential_store_unavailable",
                CredentialDenial::Permanent(_) => "credential_permanent",
                CredentialDenial::AuthRequired => "credential_auth_required",
                CredentialDenial::Transient(reason) => transient_credential_code(*reason),
            },
            Self::ActionRequestCreated { .. } => "action_request_created",
            Self::ArgumentUndeclared { .. } => "argument_undeclared",
            Self::StoreFailure => "store_failure",
        }
    }

    /// Gate decisions are terminal. Credential transient failures are exposed
    /// as bounded-retryable only by the dispatch outcome, never by replaying a
    /// previously denied reservation.
    pub fn terminal(&self) -> bool {
        !matches!(self, Self::MailLimitsUnknown)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn retryability(&self) -> Retryability {
        if self.clears_by_waiting() {
            Retryability::AutoRetryable
        } else {
            Retryability::Terminal
        }
    }

    /// Return true when a temporary failure, not missing authority, caused the
    /// refusal. The store or vault may be unreadable, this instance may lack
    /// the lease to serve connector calls, the approval service may not answer,
    /// or the connection may be unhealthy. Keep the user's approved request
    /// pending and retry until its approval expires, rather than retiring a
    /// request whose approval remains valid.
    pub(crate) fn clears_by_waiting(&self) -> bool {
        match self {
            Self::AfterSavedEmailRule { denial, .. } => denial.clears_by_waiting(),
            Self::StoreFailure
            | Self::MailLimitsUnknown
            | Self::FederatedLivenessUnavailable
            | Self::Resolver(ResolverDenial::StoreFailure)
            | Self::GithubWatchNotHeld { .. }
            | Self::RequestDeadlineExceeded
            | Self::PluginToolUnavailable
            | Self::PluginAccessNotCheckedYet { .. }
            | Self::AgentMove(crate::storage::github_store::agent_move::BotMoveGate::Moving)
            | Self::AgentResidenceUnavailable
            | Self::Credential(CredentialDenial::Transient(_))
            | Self::Credential(CredentialDenial::StoreUnavailable)
            | Self::Connection(ConnectionDenial::Unhealthy) => true,
            Self::Severity(reason) => {
                matches!(reason.as_ref(), SeverityDenial::DecisionPlaneFailure)
            }
            _ => false,
        }
    }

    /// What a Fonso reads when the sign-in couldn't be had for the moment. The
    /// call wasn't refused, and it goes through when it is made again later.
    pub fn sign_in_out_of_reach(&self) -> Option<&'static str> {
        use crate::credentials::TransientCredentialError as Reason;
        let Self::Credential(CredentialDenial::Transient(reason)) = self else {
            return None;
        };
        Some(match reason {
            Reason::VaultLocked => {
                "Credential Vault is locked or isn't answering right now. Nothing was sent. The same call goes through once it answers."
            }
            Reason::HomeUnreachable => {
                "The sign-in is kept on another of the person's computers, and that computer can't be reached right now. Nothing was sent. The same call goes through once it can."
            }
            Reason::RefreshFailed | Reason::ContextOverflow => {
                "The sign-in couldn't be renewed right now. Nothing was sent. Make the same call again in a minute."
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TransportOutcome {
    Completed { response: Option<Value> },
    VendorFailed { code: String, message: String },
    OutcomeUnknown,
    NotSent { code: String, message: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct DispatchOutcome {
    pub reservation_id: String,
    pub reconciliation: Option<crate::reconciliation::WriteReconciliationStatus>,
    pub transmission: TransmissionState,
    pub retryability: Retryability,
    // A read can start a fresh dispatch even when the previous reservation
    // or write receipt cannot be retried.
    pub(crate) read_retry_override: Option<bool>,
    /// The address of the lasting email rule that this send's card answer saved.
    pub(crate) saved_email_rule: Option<String>,
    /// Optional vendor retry delay in milliseconds, when the transport supplied one.
    pub retry_after_ms: Option<u64>,
    pub error_signal: Option<crate::manifest::ErrorSignal>,
    /// See [`crate::transport::TransportResponse::rejected_query`].
    pub(crate) rejected_query: Option<crate::transport::RejectedQuery>,
    /// See [`crate::transport::TransportResponse::service_message`].
    pub service_message: Option<crate::service_message::ServiceMessage>,
    /// See [`crate::transport::TransportResponse::scope_challenge`].
    pub scope_challenge: Option<crate::scope_challenge::ScopeChallenge>,
    /// Why the outcome is unknown, for a program on this computer.
    pub unknown_cause: Option<&'static str>,
    pub outcome: TransportOutcome,
}

/// Plain words for a reply about an email that did not go out, or may not have,
/// after the person's answer saved a rule for `address`.
pub fn saved_email_rule_note(address: &str, unknown: bool) -> String {
    let result = if unknown {
        "it is unknown whether this email was sent"
    } else {
        "this email was not sent"
    };
    format!("The rule that always allows emails to {address} is saved, but {result}")
}

impl DispatchOutcome {
    /// What the caller must know besides the outcome itself: a lasting rule was
    /// saved although this send did not complete.
    pub fn saved_email_rule_note(&self) -> Option<String> {
        if matches!(self.outcome, TransportOutcome::Completed { .. }) {
            return None;
        }
        let unknown = execution_from_dispatch(self) == crate::consent_card::OUTCOME_UNKNOWN;
        self.saved_email_rule
            .as_deref()
            .map(|address| saved_email_rule_note(address, unknown))
    }

    fn not_sent(
        reservation: &Reservation,
        code: String,
        message: String,
        retryability: Retryability,
    ) -> Self {
        Self {
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
            unknown_cause: None,
            reconciliation: None,
            reservation_id: reservation.reservation_id.clone(),
            transmission: TransmissionState::NotSent,
            retryability,
            read_retry_override: None,
            saved_email_rule: None,
            outcome: TransportOutcome::NotSent { code, message },
        }
    }

    fn with_read_retryable(mut self, retryable: bool) -> Self {
        self.read_retry_override = Some(retryable);
        self
    }

    pub(crate) fn not_sent_read_retryable(&self) -> bool {
        self.read_retry_override
            .unwrap_or(self.retryability != Retryability::Terminal)
    }
}

/// In-memory portion of a persisted single-use reservation. It contains args
/// only for the current call and never serializes them into audit output.
#[derive(Debug, Clone, PartialEq)]
pub struct Reservation {
    pub reservation_id: String,
    /// Principal that owns the connection and every persisted invoke row.
    pub principal: String,
    /// Principal that submitted the call authorized by the owner's grant.
    pub acting_principal: String,
    pub actor: String,
    pub attributed_agent_id: Option<String>,
    pub bound_agent_handle: Option<String>,
    pub connection_id: String,
    pub app_key: String,
    pub action: String,
    pub args: Value,
    /// The grant that authorized this reservation, carried so revalidation can
    /// pin that exact row rather than a maximum across matching grants.
    pub grant_id: String,
    /// Keep the exact authorized arguments to detect dispatch-time changes:
    /// JSON Canonicalization Scheme hashes can round distinct large integers
    /// to the same binary64 value.
    pub approved_args: Value,
    pub approved_args_hash: String,
    /// Strict JCS hash of args used to recompute the decision plane's grant_hash.
    pub args_snapshot_hash: String,
    pub schema_hash: String,
    pub risk: Risk,
    pub severity: Severity,
    pub snapshot: SnapshotGenerations,
    pub expires_at_ms: i64,
    pub request_id: String,
    pub credential_fingerprint: String,
    /// Present when this reservation was authorized by the decision plane.
    pub decision_id: Option<String>,
    pub grant_hash: Option<String>,
    /// Stable logical-write id (`action_request` row) when decision-authorized.
    pub intent_id: Option<String>,
    /// For a facade-originated call, save authorization state before ownership
    /// reads so a later change can prevent transmission.
    pub authority_baseline: Option<AuthorityBaseline>,
    pub receipt: Option<ReceiptClaim>,
    pub origin: RequestOrigin,
    /// The daemon scope the call's route was bound under, written on the
    /// dispatch audit row as it was on the authorization row.
    pub scope: Option<CallScope>,
    /// The call from which the reserved call was relayed, written on the
    /// dispatch audit row as it was on the authorization row.
    pub relay_origin: Option<RelayOrigin>,
    /// The worker scope's `on_behalf_of_agent`, written on the dispatch audit
    /// row as it was on the authorization row. Attribution only.
    pub on_behalf_of_agent: Option<String>,
    /// For a call made as an agent, the agent grant that authorized it.
    pub agent_grant: Option<PinnedGrant>,
    /// When this reservation runs a stored approval raised under a scope, that
    /// scope. It is re-checked with the daemon just before the claim.
    pub approval_scope: Option<ApprovalScope>,
    pub federated_caller: Option<crate::federated::FederatedCaller>,
    pub federated_row_id: Option<String>,
    pub federated_card_ref: Option<String>,
    pub(crate) federated_search_use: bool,
    pub(crate) federated_read_setting: Option<(String, String)>,
    pub(crate) target_rule_check: Option<crate::storage::target_rules::TargetRuleCheck>,
    pub(crate) relies_on_gated_grant: bool,
    /// Whether the person consented to this exact call: an approved card for
    /// these arguments, or a live "Always allow" rule covering it. Passed to
    /// the transport, which may answer a vendor's in-call approval request
    /// only when consent was given.
    pub consent: crate::transport::DispatchConsent,
    /// What this reservation's dispatch did with a vendor's in-call approval
    /// request, for the audit row and for the held call that made it.
    pub vendor_approval: crate::transport::VendorApprovalRecord,
}

impl Reservation {
    pub(crate) fn uses_credential(&self) -> bool {
        self.credential_fingerprint != anonymous_credential_fingerprint()
    }
}

impl AuditRecord {
    /// An audit row about a reservation, with the fields every such row records
    /// the same way: owner, caller, agent, connection, app key, action and
    /// request id, plus the given decision, reason code and gate. The bound
    /// handle is recorded as the app handle only for facade calls, where it is
    /// the app's own identity; for other calls it is only the agent's handle.
    /// Risk, severity, outcome and the remaining fields are left unset for the
    /// caller to fill.
    pub fn for_reservation(
        reservation: &Reservation,
        decision: &str,
        reason_code: &str,
        gate: &str,
    ) -> Self {
        Self {
            principal: reservation.principal.clone(),
            actor: reservation.actor.clone(),
            acting_principal: reservation.acting_principal.clone(),
            agent_id: reservation.attributed_agent_id.clone(),
            app_handle_id: if reservation.origin == RequestOrigin::Facade {
                reservation.bound_agent_handle.clone()
            } else {
                None
            },
            agent_handle: reservation.bound_agent_handle.clone(),
            connection_id: Some(reservation.connection_id.clone()),
            app_key: Some(reservation.app_key.clone()),
            action: Some(reservation.action.clone()),
            risk: None,
            severity: None,
            decision: decision.to_string(),
            reason_code: reason_code.to_string(),
            gate: Some(gate.to_string()),
            args_redaction_summary: None,
            outcome: None,
            latency_ms: None,
            request_id: Some(reservation.request_id.clone()),
            credential_fingerprint: None,
            provider_account_fingerprint: None,
            attempt_no: None,
            vendor_request_id: None,
            idempotency_key_fingerprint: None,
            response_class: None,
            reconciliation_of: None,
        }
    }
}

/// A grant selector distinguishes module rows from agent-specific rows.
/// An agent-specific grant never substitutes for a module grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGrantKey<'a> {
    pub connection_id: &'a str,
    pub principal: &'a str,
    pub agent_id: Option<&'a str>,
}

/// A module row (no agent) must name the calling module. An agent row states
/// what that agent may do, so it matches on connection and agent alone,
/// whichever module carries the agent's call.
pub fn grant_key_matches(row: &AgentGrantKey<'_>, sought: &AgentGrantKey<'_>) -> bool {
    row.principal != "*"
        && sought.principal != "*"
        && row.connection_id == sought.connection_id
        && row.agent_id == sought.agent_id
        && (row.agent_id.is_some() || row.principal == sought.principal)
}

/// Pick one layer's grant for `action` out of a connection's scoped grant rows:
/// the module layer when `agent_id` is `None`, the named agent's own layer
/// otherwise. Only rows owned by the connection's principal and of the
/// requested authority kind count.
///
/// Grants are additive: among the rows of one layer, any live row naming the
/// action admits it. `grant_candidate` is the same selection `matching_grant`
/// uses for ordinary invokes, so refusal reasons read the same on every path.
/// The returned row is the most relevant one, not a verdict; pass it to
/// [`scoped_grant_refusal`] for that.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scoped_grant(
    rows: &[ScopedGrantRow],
    connection: &ConnectionRecord,
    principal: &str,
    agent_id: Option<&str>,
    authority_kind: &str,
    action: &str,
    now: i64,
    requested_risk: Option<&str>,
) -> Option<GrantRecord> {
    crate::storage::grant_candidate(
        rows.iter()
            .filter(|row| {
                grant_key_matches(
                    &AgentGrantKey {
                        connection_id: &row.grant.connection_id,
                        principal: &row.grant.grantee_principal,
                        agent_id: row.agent_id.as_deref(),
                    },
                    &AgentGrantKey {
                        connection_id: &connection.connection_id,
                        principal,
                        agent_id,
                    },
                ) && row.grant.principal == connection.principal
                    && row.grant.authority_kind == authority_kind
            })
            .map(|row| &row.grant),
        action,
        now,
        requested_risk,
    )
    .cloned()
}

/// Why the grant [`scoped_grant`] picked does not admit `action` at `now`, or
/// `None` when it does.
pub(crate) fn scoped_grant_refusal(
    grant: Option<&GrantRecord>,
    action: &str,
    action_risk: &str,
    now: i64,
) -> Option<GrantDenial> {
    match grant {
        None => Some(GrantDenial::Missing),
        Some(grant) if grant.expires_at.is_some_and(|expires| expires <= now) => {
            Some(GrantDenial::Expired)
        }
        Some(grant) if !grant.authorizes(action, now) => Some(GrantDenial::ActionSelector),
        Some(grant) if !risk_within_ceiling(action_risk, &grant.risk_ceiling) => {
            Some(GrantDenial::RiskCeiling)
        }
        Some(_) => None,
    }
}

/// A stored `allow`, `ask_first` or `block` setting, as it governs one action.
#[derive(Debug, Clone, Copy)]
pub struct PolicySetting<'a> {
    effect: &'a str,
    /// The setting names the action, instead of every action (`*`).
    exact: bool,
}

impl<'a> PolicySetting<'a> {
    pub fn new(selector: &str, effect: &'a str) -> Self {
        Self {
            effect,
            exact: selector != "*",
        }
    }
}

/// Select the stricter effect; without a module policy the catalog default
/// remains in force even if an agent policy explicitly allows the operation.
///
/// Nobody reviewed the tools of a server's own list, so an `allow` for every
/// tool doesn't stop one from asking first: it would cover tools the service
/// adds later. An `allow` that names the tool does, unless the tool is labelled
/// destructive.
pub fn catalog_policy_effect(
    action: &CatalogAction,
    module: Option<PolicySetting<'_>>,
    agent: Option<&str>,
) -> &'static str {
    let effect = compose_policy_effect(
        module.map_or(
            if action.ask_first {
                "ask_first"
            } else {
                "allow"
            },
            |setting| setting.effect,
        ),
        agent,
    );
    let named = module.is_some_and(|setting| setting.exact)
        && action.tool_label.as_deref() != Some("destructive");
    if effect == "allow" && action.tool_label.is_some() && action.ask_first && !named {
        "ask_first"
    } else {
        effect
    }
}

pub fn compose_policy_effect(module_or_default: &str, agent_effect: Option<&str>) -> &'static str {
    PolicyEffect::of(module_or_default)
        .max(agent_effect.map_or(PolicyEffect::Allow, PolicyEffect::of))
        .as_str()
}

/// Authority state captured when a facade receipt is claimed, compared again
/// before its governed reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityBaseline {
    pub app_handle_generation: i64,
    pub repo_binding_generation: i64,
    pub credential_generation: i64,
    pub handle_enabled: bool,
    pub agent_grant_generation: i64,
    pub module_grant_generation: i64,
    pub policy_effect_hash: String,
}

/// Hash of the policy state an authority baseline pins: the module policy's
/// stored effect (absent when no module policy row exists), the agent policy's
/// effect, and the catalog action's ask_first flag. Facade receipts persist
/// this value, so its inputs and their order must not change.
pub fn policy_effect_hash(
    module_effect: Option<&str>,
    agent_effect: Option<&str>,
    ask_first: bool,
) -> Result<String, jcs::JcsError> {
    jcs::jcs_sha256(&serde_json::json!([module_effect, agent_effect, ask_first]))
}

/// Each authority dimension's baseline field and the refusal it produces, in
/// the order they are checked: the first changed dimension names the refusal.
/// [`compare_authority_baseline`] checks these on typed values, and the GitHub
/// facade checks them on the JSON baseline it persisted in a receipt.
pub(crate) const AUTHORITY_DIMENSIONS: [(&str, &str); 7] = [
    ("handle_enabled", "handle_disabled"),
    ("repo_binding_generation", "repository_rebound"),
    ("agent_grant_generation", "agent_grant_revoked"),
    ("module_grant_generation", "module_grant_revoked"),
    ("policy_effect_hash", "policy_changed"),
    ("credential_generation", "credential_rotated"),
    ("app_handle_generation", "handle_row_changed"),
];

/// The first changed dimension determines the refusal even when several move.
///
/// This compares live typed baselines and refuses a disabled handle whatever
/// was captured; the facade's receipt check compares persisted JSON instead,
/// where any difference, including a key the stored row lacks, refuses.
pub fn compare_authority_baseline(
    original: &AuthorityBaseline,
    current: &AuthorityBaseline,
) -> Result<(), &'static str> {
    if !current.handle_enabled {
        return Err("handle_disabled");
    }
    if original.repo_binding_generation != current.repo_binding_generation {
        return Err("repository_rebound");
    }
    if original.agent_grant_generation != current.agent_grant_generation {
        return Err("agent_grant_revoked");
    }
    if original.module_grant_generation != current.module_grant_generation {
        return Err("module_grant_revoked");
    }
    if original.policy_effect_hash != current.policy_effect_hash {
        return Err("policy_changed");
    }
    if original.credential_generation != current.credential_generation {
        return Err("credential_rotated");
    }
    if original.app_handle_generation != current.app_handle_generation {
        return Err("handle_row_changed");
    }
    Ok(())
}

/// Known pre-transmit refusal codes emitted by governed reservations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(test, feature = "test-support"))]
pub enum FacadeNotSentCode {
    AbortedStaleAuthorization,
    GrantHashMismatch,
    ReservationExpired,
    CredentialMissing,
}

#[cfg(any(test, feature = "test-support"))]
impl FacadeNotSentCode {
    #[cfg(any(test, feature = "test-support"))]
    pub fn transport_code(self) -> &'static str {
        match self {
            Self::AbortedStaleAuthorization => "aborted_stale_authorization",
            Self::GrantHashMismatch => "grant_hash_mismatch",
            Self::ReservationExpired => "reservation_expired",
            Self::CredentialMissing => "credential_missing",
        }
    }

    pub fn refusal(self) -> &'static str {
        match self {
            Self::AbortedStaleAuthorization => "stale_authority{authorization_snapshot_stale}",
            Self::GrantHashMismatch => "stale_authority{grant_hash_mismatch}",
            Self::ReservationExpired => "stale_authority{reservation_expired}",
            Self::CredentialMissing => "handle_credential_unresolvable",
        }
    }
}

/// Convert a transport refusal code to a stable facade error without exposing
/// the provider's response message.
#[cfg(any(test, feature = "test-support"))]
pub fn facade_not_sent(code: &str) -> Option<&'static str> {
    let parsed = match code {
        "aborted_stale_authorization" => FacadeNotSentCode::AbortedStaleAuthorization,
        "grant_hash_mismatch" => FacadeNotSentCode::GrantHashMismatch,
        "reservation_expired" => FacadeNotSentCode::ReservationExpired,
        "credential_missing" => FacadeNotSentCode::CredentialMissing,
        _ => return None,
    };
    Some(parsed.refusal())
}

/// Explicitly match every inner denial variant so new variants require a
/// deliberate facade refusal mapping.
pub fn pipeline_denial(denial: &Denial, gate: &str) -> String {
    let name = match denial {
        Denial::GrantRefusal(refusal) | Denial::PluginAgentGrantAbsent(refusal) => {
            return refusal.code().into()
        }
        Denial::AfterSavedEmailRule { denial, .. } => return pipeline_denial(denial, gate),
        Denial::GithubWatchNotHeld { .. } => GITHUB_WATCH_NOT_HELD,
        Denial::RequestDeadlineExceeded => "request_deadline_exceeded",
        Denial::PluginToolUnavailable => "plugin_tool_unavailable",
        Denial::LimitedToAssignedMail | Denial::MailLimitsUnknown => {
            return denial.reason_code().into()
        }
        Denial::PluginAccessNotCheckedYet { .. } => "access_not_checked_yet",
        Denial::AgentMove(gate) => return gate.code().into(),
        Denial::AgentResidenceUnavailable => return "stale_authority".into(),
        Denial::AgentScopeRequired => "agent_scope_required",
        Denial::ConsentUnavailable { .. } | Denial::EmailSendCardRequired => "consent_unavailable",
        Denial::AccessPending { .. } => "access_pending",
        Denial::ConsentRefused { code, .. } => code,
        Denial::FederatedConsentDenied => "consent_denied",
        Denial::FederatedPairingEnded => "federated_pairing_ended",
        Denial::FederatedLivenessUnavailable => "federated_liveness_unavailable",
        Denial::RecipientArgumentInvalid { .. } => "recipient_argument_invalid",
        Denial::EmailArgumentMisleading { field, .. } => {
            return pipeline_denial(
                &Denial::EmailArgumentUnsupported {
                    field: (*field).into(),
                },
                gate,
            )
        }
        Denial::EmailArgumentUnsupported { field } => {
            return format!(
            "pipeline_denied{{gate: {gate}, denial: email_argument_unsupported, field: {field}}}"
        )
        }
        Denial::ActionUnavailable { code } => code,
        Denial::EmailSenderUnverified => "email_sender_unverified",
        Denial::ApprovalPreviewTooLong { .. } => "approval_preview_too_long",
        Denial::Connection(reason) => match reason {
            ConnectionDenial::NotFound => "Connection(NotFound)",
            ConnectionDenial::Disabled => "Connection(Disabled)",
            ConnectionDenial::Revoked => "Connection(Revoked)",
            ConnectionDenial::Pending => "Connection(Pending)",
            ConnectionDenial::Unhealthy => "Connection(Unhealthy)",
            ConnectionDenial::SignInNeeded { .. } => "sign_in_needed",
        },
        Denial::Catalog(reason) => match reason {
            CatalogDenial::NotFound => "Catalog(NotFound)",
            CatalogDenial::Quarantined => "Catalog(Quarantined)",
            CatalogDenial::Disabled => "Catalog(Disabled)",
            CatalogDenial::SchemaMismatch => "Catalog(SchemaMismatch)",
        },
        Denial::Resolver(reason) => match reason {
            ResolverDenial::StoreFailure => "StoreFailure",
            ResolverDenial::RepositoryUnbound => "Resolver(RepositoryUnbound)",
            ResolverDenial::RequestFieldForbidden { .. } => "Resolver(RequestFieldForbidden)",
        },
        Denial::BotActionRequiresFacade => "BotActionRequiresFacade",
        Denial::OwnershipProofMissing => "OwnershipProofMissing",
        Denial::CredentialMaterialForbidden => "CredentialMaterialForbidden",
        Denial::Grant(reason) => match reason {
            GrantDenial::Missing => "Grant(Missing)",
            GrantDenial::Expired => "Grant(Expired)",
            GrantDenial::RiskCeiling => "Grant(RiskCeiling)",
            GrantDenial::ActionSelector => "Grant(ActionSelector)",
            GrantDenial::ConnectionAdminRequired => "Grant(ConnectionAdminRequired)",
        },
        Denial::Policy(reason) => match reason {
            PolicyDenial::Blocked => "Policy(Blocked)",
            PolicyDenial::TargetDenied => TARGET_DENIED_CODE,
            PolicyDenial::DestructiveToolAllowForbidden => "destructive_tool_allow_forbidden",
            PolicyDenial::TargetDeclarationChanged => "target_declaration_changed",
            PolicyDenial::AskFirst => "Policy(AskFirst)",
            PolicyDenial::ApprovalMissing => "Policy(ApprovalMissing)",
            PolicyDenial::ApprovalExpired => "Policy(ApprovalExpired)",
            PolicyDenial::ApprovalShapeMismatch => "Policy(ApprovalShapeMismatch)",
            PolicyDenial::ApprovalConsumed => "Policy(ApprovalConsumed)",
            PolicyDenial::ApprovalAlreadyDecided => "Policy(ApprovalAlreadyDecided)",
            PolicyDenial::ApprovalWithdrawn => "Policy(ApprovalWithdrawn)",
            PolicyDenial::CallKeyReused => "Policy(CallKeyReused)",
        },
        Denial::Severity(reason) => match reason.as_ref() {
            SeverityDenial::DecisionDenied { .. } => "Severity(DecisionDenied)",
            SeverityDenial::GrantHashMismatch => "Severity(GrantHashMismatch)",
            SeverityDenial::DecisionPlaneFailure => "Severity(DecisionPlaneFailure)",
        },
        Denial::NeedsDecisionPlane(_) => "NeedsDecisionPlane",
        Denial::ResourceFilter(reason) => match reason {
            ResourceDenial::MissingRequiredFilter(_) => "ResourceFilter(MissingRequiredFilter)",
            ResourceDenial::ValueNotAllowed(_) => "ResourceFilter(ValueNotAllowed)",
            ResourceDenial::WriteFiltersAbsent => "ResourceFilter(WriteFiltersAbsent)",
        },
        Denial::Credential(reason) => match reason {
            CredentialDenial::Missing => "Credential(Missing)",
            CredentialDenial::StoreUnavailable => "Credential(StoreUnavailable)",
            CredentialDenial::Permanent(_) => "Credential(Permanent)",
            CredentialDenial::AuthRequired => "Credential(AuthRequired)",
            CredentialDenial::Transient(_) => "Credential(Transient)",
        },
        Denial::ActionRequestCreated { .. } => "ActionRequestCreated",
        Denial::StoreFailure => "StoreFailure",
        // The only denial that names its field, so the caller learns which
        // argument to drop. It is an argument name, never a value.
        Denial::ArgumentUndeclared { field } => {
            return format!(
                "pipeline_denied{{gate: {gate}, denial: ArgumentUndeclared, field: {field}}}"
            )
        }
    };
    format!("pipeline_denied{{gate: {gate}, denial: {name}}}")
}

/// One grant table projection; a null agent_id is exclusively a module grant.
#[derive(Debug, Clone)]
pub struct ScopedGrantRow {
    pub grant: GrantRecord,
    pub agent_id: Option<String>,
}

/// Handle authority projection contains a credential reference, not a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleAuthority {
    pub app_handle_id: String,
    pub agent_id: String,
    pub app_handle_generation: i64,
    pub repo_binding_generation: i64,
    pub credential_generation: i64,
    pub enabled: bool,
    pub credential_reference: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PolicyInputs {
    pub module_effect: Option<String>,
    pub agent_effect: Option<String>,
    pub module_generation: i64,
}

/// Bind an existing approval to the agent that claimed the facade receipt;
/// a mapped catalog action may have different arguments from that receipt.
#[derive(Debug, Clone)]
pub struct ReceiptApprovalRow {
    pub action_request_id: String,
    pub agent_id: String,
    pub status: String,
    pub expires_at_ms: i64,
}

/// Resolve repository bindings and handle catalog authority before loading a
/// connection. Reject repository fields that could select a different wire path.
pub trait GovernanceSeams: Send + Sync {
    /// Build vendor arguments from checked internal routing, never caller queries.
    fn prepare_invoke(&self, _request: &mut AuthorizationRequest) -> Result<(), ResolverDenial> {
        Ok(())
    }
    fn resolve_invoke(&self, request: &AuthorizationRequest) -> Result<(), ResolverDenial>;
    fn facade_only(&self, action: &CatalogAction) -> bool;

    /// Read the current handle state, including only its credential reference.
    fn handle_row(
        &self,
        _connection: &ConnectionRecord,
    ) -> Result<Option<HandleAuthority>, Denial> {
        Ok(None)
    }

    /// Return both module (null agent_id) and agent-keyed rows for this call.
    fn grant_rows(
        &self,
        _connection: &ConnectionRecord,
        _request: &AuthorizationRequest,
    ) -> Result<Vec<ScopedGrantRow>, Denial> {
        Ok(Vec::new())
    }

    /// Read the current generations for the same two grant selectors.
    fn grant_generations(
        &self,
        _connection: &ConnectionRecord,
        _principal: &str,
        _agent_id: &str,
        _action: &str,
    ) -> Result<(i64, i64), Denial> {
        Err(Denial::Grant(GrantDenial::Missing))
    }

    /// Read module and agent policy inputs for this action, without replacing
    /// the catalog's ask_first default when no module policy exists.
    fn policy_inputs(
        &self,
        _connection: &ConnectionRecord,
        _agent_id: &str,
        _action: &CatalogAction,
    ) -> Result<PolicyInputs, Denial> {
        Err(Denial::StoreFailure)
    }

    /// Return an existing approval. Creating one belongs to the worker that
    /// claimed the receipt, not to an inner catalog invoke.
    fn receipt_approval(
        &self,
        _connection: &ConnectionRecord,
        _id: &str,
    ) -> Result<Option<ReceiptApprovalRow>, Denial> {
        Ok(None)
    }

    /// A facade effect may reserve only after all required ownership reads
    /// have returned. Read actions do not require this barrier.
    fn ownership_reads_complete(&self, _request: &AuthorizationRequest) -> bool {
        false
    }

    /// Compare the receipt's claim owner before sending. Return false if
    /// another worker took over while the first worker performed reads.
    fn pre_transmit(&self, _reservation: &Reservation) -> bool {
        false
    }

    /// Called when a send that `pre_transmit` marked will not happen after all
    /// (the handle credential could not be prepared), so the receipt does not
    /// claim a GitHub write may have occurred.
    fn abandon_transmit(&self, _reservation: &Reservation) {}
}

pub struct GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    store: Arc<PlexusStore>,
    credential_source: Arc<C>,
    transport: Arc<T>,
    github_policy_tokens: Option<Arc<dyn crate::github::credential::GithubPolicyTokens>>,
    github_vault_refusals: Arc<VaultRefusalLog>,
    handle_read_refusals: Arc<HandleReadRefusalLog>,
    decision_plane: Option<Arc<dyn DecisionPlane>>,
    seams: Option<Arc<dyn GovernanceSeams>>,
    /// Asks the daemon for a scope's current state when a stored approval
    /// raised under a scope is about to execute. Without one, such an
    /// approval is held unsent: its scope cannot be confirmed.
    scope_reader: Option<Arc<dyn ScopeReader>>,
    /// Files a consent card with Cingulate, the fleet's consent module that
    /// puts approval questions on the user's phone, for each call held for
    /// approval (`ask_first`), and acts on the user's answers to those cards.
    /// Without one, only the operator can decide a held call, through the
    /// `requests` tool.
    consent_cards: Option<Arc<ConsentCards>>,
    /// Lets a card's "Always allow" count on the person's other computers. Without it, every
    /// card is about this computer.
    persons_computers: Option<Arc<dyn PersonsComputers>>,
    /// The daemon's machine id, supplied after HELLO. Local Gmail send cards
    /// omit their app routing scope until this is known.
    machine_id: Option<String>,
    safety_settings: crate::safety_settings::SafetySettings,
    consent_wait_hook: Option<Arc<dyn ConsentWaitHook>>,
    /// Asked with the connection an act would use; answers the denial when the
    /// act must not start or be sent now.
    dispatch_guard: Option<DispatchGuard>,
    /// Whether the caller of the call this engine runs still waits for its
    /// reply; see [`Self::with_caller_waits`].
    caller_waits: Option<CallerWaits>,
    call_observer: Option<CallObserver>,
    github_agent_registry: Option<Arc<dyn crate::agent_registry::AgentRegistry>>,
    grant_revoke_gate: Option<Arc<crate::permissions::GrantRevokeGate>>,
    connector_usage_owner: Option<crate::usage::Attribution>,
    /// Who gets the outcome of an approved call that this engine sends.
    caller: Caller,
    /// Confirms an authorized write's target is still current before it is
    /// sent; see [`Self::with_freshness_check`].
    freshness_check: Option<FreshnessCheck>,
    /// The wall clock, in Unix milliseconds, that every expiry this engine
    /// judges is read on: grants, policies, approvals, approval holds and
    /// reservations, including the reservation claim in the store. It is
    /// [`crate::storage::now_ms`] unless a test replaces it with a clock it
    /// moves itself; see [`Self::with_clock`].
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

#[derive(Clone, Copy)]
struct GithubBotLeg<'a> {
    agent: &'a str,
    handle: &'a str,
    repository: &'a str,
    binding: Option<&'a crate::github::vocabulary::ActionBinding>,
}

type SearchUsage<'a> = &'a dyn Fn(&TransportResponse) -> Option<crate::usage::Report<'a>>;

/// The pre-dispatch check that an authorized call's target is still current.
/// `Err((code, message))` refuses the call as not sent with that code.
pub type FreshnessCheck = Arc<dyn Fn(&Reservation) -> Result<(), (String, String)> + Send + Sync>;

/// A check outside this engine that every act passes before it is authorized
/// and again before it is sent, asked with the act's connection id. It refuses
/// a GitHub watch call on a computer that doesn't hold the `watch.github` role,
/// and any call whose caller has already run out of time.
pub type DispatchGuard = Arc<dyn Fn(&str) -> Option<Denial> + Send + Sync>;

/// Answers whether the caller of one call still waits for its reply.
pub type CallerWaits = Arc<dyn Fn() -> bool + Send + Sync>;

/// How a dispatched call ended, as far as it says whether the server is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEnd {
    /// The server answered the call, if only with an error of the tool.
    Answered,
    /// Nothing was sent.
    NotSent,
    /// Anything else: a refused request, a timeout or an unknown outcome.
    Other,
}

/// Told the owner, the connection and the end of every dispatched call, and of
/// one that couldn't be sent because its sign-in is kept on a computer that can't
/// be reached. It runs on the caller's thread, so it must not block.
pub type CallObserver = Arc<dyn Fn(&str, &str, CallEnd) + Send + Sync>;

/// The code for a poll or relay call stopped because this computer doesn't
/// hold the `watch.github` role.
pub const GITHUB_WATCH_NOT_HELD: &str = "github_watch_not_held";

/// Older builds recorded a role loss under this code. Rows that carry it stay
/// in the store, so whatever reads a stored code accepts both.
pub(crate) const LEGACY_ROLE_NOT_HELD: &str = "connector_home_not_held";

/// The reply for a call whose own deadline passed before it was sent.
pub fn request_deadline_refusal() -> Value {
    json!({"error":{"code":"request_deadline_exceeded", "transmission":"not_sent", "message":REQUEST_DEADLINE_MESSAGE}})
}

const REQUEST_DEADLINE_MESSAGE: &str = "request deadline passed; recall the approved call to retry";

/// Lets an executor yield scarce work capacity while the user decides. The
/// after-wait callback runs before consent revalidation or vendor dispatch.
pub trait ConsentWaitHook: Send + Sync {
    fn before_wait(&self);
    fn after_wait(&self);
}

impl<C, T> Clone for GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            credential_source: Arc::clone(&self.credential_source),
            transport: Arc::clone(&self.transport),
            github_policy_tokens: self.github_policy_tokens.clone(),
            github_vault_refusals: Arc::clone(&self.github_vault_refusals),
            handle_read_refusals: Arc::clone(&self.handle_read_refusals),
            decision_plane: self.decision_plane.clone(),
            seams: self.seams.clone(),
            scope_reader: self.scope_reader.clone(),
            consent_cards: self.consent_cards.clone(),
            persons_computers: self.persons_computers.clone(),
            machine_id: self.machine_id.clone(),
            safety_settings: self.safety_settings.clone(),
            consent_wait_hook: self.consent_wait_hook.clone(),
            dispatch_guard: self.dispatch_guard.clone(),
            caller_waits: self.caller_waits.clone(),
            call_observer: self.call_observer.clone(),
            github_agent_registry: self.github_agent_registry.clone(),
            grant_revoke_gate: self.grant_revoke_gate.clone(),
            connector_usage_owner: self.connector_usage_owner.clone(),
            caller: self.caller.clone(),
            freshness_check: self.freshness_check.clone(),
            now_ms: Arc::clone(&self.now_ms),
        }
    }
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    pub fn new(store: Arc<PlexusStore>, credential_source: Arc<C>, transport: Arc<T>) -> Self {
        Self {
            store,
            credential_source,
            transport,
            github_policy_tokens: None,
            github_vault_refusals: Arc::default(),
            handle_read_refusals: Arc::default(),
            decision_plane: None,
            seams: None,
            scope_reader: None,
            consent_cards: None,
            persons_computers: None,
            machine_id: None,
            safety_settings: Default::default(),
            consent_wait_hook: None,
            dispatch_guard: None,
            caller_waits: None,
            call_observer: None,
            github_agent_registry: None,
            grant_revoke_gate: None,
            connector_usage_owner: None,
            caller: Caller::Waits,
            freshness_check: None,
            now_ms: Arc::new(crate::storage::now_ms),
        }
    }

    pub fn with_grant_revoke_gate(
        mut self,
        gate: Arc<crate::permissions::GrantRevokeGate>,
    ) -> Self {
        self.grant_revoke_gate = Some(gate);
        self
    }

    pub fn grant_revoke_gate(&self) -> Option<&Arc<crate::permissions::GrantRevokeGate>> {
        self.grant_revoke_gate.as_ref()
    }

    fn standing_allows_ready(&self) -> bool {
        self.grant_revoke_gate().is_none_or(|gate| gate.ready())
    }

    fn wait_for_standing_allows(&self) -> bool {
        self.grant_revoke_gate().is_none_or(|gate| gate.wait())
    }

    pub fn set_github_policy_tokens(
        &mut self,
        tokens: Arc<dyn crate::github::credential::GithubPolicyTokens>,
    ) {
        self.github_policy_tokens = Some(tokens);
    }

    /// Stand in for a vault that gives these keys, and whose view of the bots'
    /// repositories is what the store has.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_test_github_policy_tokens(
        mut self,
        tokens: impl crate::github::credential::GithubPolicyTokens + 'static,
    ) -> Self {
        self.store.assume_github_vault_view();
        self.set_github_policy_tokens(Arc::new(tokens));
        self
    }

    /// Judge every expiry on `now_ms` instead of the real wall clock, so a
    /// test can move time past a deadline instead of sleeping until it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_clock(mut self, now_ms: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.now_ms = now_ms;
        self
    }

    /// The engine's clock reading, in Unix milliseconds.
    fn now_ms(&self) -> i64 {
        (self.now_ms)()
    }

    /// Attach the freshness check [`Self::dispatch_checked`] runs between
    /// authorization and dispatch. It runs only for a call that has already
    /// been authorized, so a caller without authority never causes the vendor
    /// contact the check may make.
    pub fn with_freshness_check(mut self, check: FreshnessCheck) -> Self {
        self.freshness_check = Some(check);
        self
    }

    /// Ask `guard` before reservations, approvals and dispatches, replacing any
    /// earlier guard. Asking again before the send stops a call when the role
    /// is lost, or the caller's time runs out, after it was authorized.
    pub fn with_dispatch_guard(mut self, guard: DispatchGuard) -> Self {
        self.dispatch_guard = Some(guard);
        self
    }

    /// Ask `waits` before a card that Approvals lost is filed again. Every
    /// filing rings the person's phone, so it must not happen for a call that
    /// was cancelled or whose route is gone.
    pub fn with_caller_waits(mut self, waits: CallerWaits) -> Self {
        self.caller_waits = Some(waits);
        self
    }

    fn caller_still_waits(&self, deadline: std::time::Instant) -> bool {
        std::time::Instant::now() < deadline
            && self.caller_waits.as_ref().is_none_or(|waits| waits())
    }

    /// Tell `observer` how each dispatched call ended.
    pub fn with_call_observer(mut self, observer: CallObserver) -> Self {
        self.call_observer = Some(observer);
        self
    }

    pub fn with_github_agent_registry(
        mut self,
        registry: Arc<dyn crate::agent_registry::AgentRegistry>,
    ) -> Self {
        self.github_agent_registry = Some(registry);
        self
    }

    fn check_bot_dispatch(
        &self,
        owner: &str,
        connection: &str,
        residence: bool,
    ) -> Result<(), Denial> {
        use crate::{agent_registry::BotResidence, storage::github_store::agent_move::BotMoveGate};
        // Development fixtures also exercise linked handle rows under legacy
        // ids. Production handles are registered under github-handle-*.
        let Some(agent) = self
            .store
            .github_dispatch_agent(owner, connection)
            .map_err(|_| Denial::StoreFailure)?
        else {
            if self.github_agent_registry.is_some() && connection.starts_with("github-handle-") {
                return Err(Denial::Connection(ConnectionDenial::NotFound));
            }
            return Ok(());
        };
        if let Some(gate) = self
            .store
            .github_bot_move_gate(&agent)
            .map_err(|_| Denial::StoreFailure)?
        {
            return Err(Denial::AgentMove(gate));
        }
        if !residence
            || crate::github::moved_bot::is_legacy_dispatch_for(&agent)
            || crate::transport::github_watch_leg(connection)
                == Some(crate::transport::GithubWatchLeg::Watching)
        {
            return Ok(());
        }
        let verdict = self
            .github_agent_registry
            .as_ref()
            .map(|registry| registry.bot_residence(&agent));
        // The residence registry can block. The bot may freeze during the
        // lookup while the agent who owns it still lives on this computer.
        if let Some(gate) = self
            .store
            .github_bot_move_gate(&agent)
            .map_err(|_| Denial::StoreFailure)?
        {
            return Err(Denial::AgentMove(gate));
        }
        match verdict {
            None | Some(BotResidence::Local) => Ok(()),
            Some(BotResidence::Remote(remote)) => Err(Denial::AgentMove(BotMoveGate::Moved {
                holder_box: remote.map(|holder| holder.holder_box),
                archive: None,
            })),
            Some(BotResidence::Archived(archive)) => Err(Denial::AgentMove(BotMoveGate::Moved {
                holder_box: None,
                archive,
            })),
            Some(BotResidence::Moving) => Err(Denial::AgentMove(BotMoveGate::Moving)),
            Some(BotResidence::NotHere | BotResidence::Unavailable) => {
                Err(Denial::AgentResidenceUnavailable)
            }
        }
    }

    pub(crate) fn dispatch_guard_denial(&self, connection_id: &str) -> Option<Denial> {
        if crate::transport::github_watch_leg(connection_id)
            == Some(crate::transport::GithubWatchLeg::Bootstrap)
        {
            return None;
        }
        self.dispatch_guard
            .as_ref()
            .and_then(|guard| guard(connection_id))
    }

    /// Attach the consent-card filer: every call held for approval from now
    /// on is also filed as a card the user can answer from their phone.
    pub fn with_consent_cards(mut self, cards: Arc<ConsentCards>) -> Self {
        self.consent_cards = Some(cards);
        self.close_cards_of_ended_requests(&|| false);
        self
    }

    /// Close the cards of requests that the store ended by itself, because the
    /// service changed the tool or an approval ran out unused. Closing one also
    /// wakes the call that waits for it.
    pub fn close_cards_of_ended_requests(&self, budget_expired: &impl Fn() -> bool) {
        if self.consent_cards.is_none() {
            return;
        }
        self.close_cards_left_open(budget_expired);
        while !budget_expired() {
            match self.store.take_card_withdrawal() {
                Ok(Some(request)) => self.withdraw_consent_card(&request),
                Ok(None) => return,
                Err(error) => {
                    tracing::warn!(target: "consent", %error, "could not read the cards to close");
                    return;
                }
            }
        }
    }

    /// Apply the assignment owner's facts before acknowledging any restriction.
    /// Cards are closed after the store has ended their requests and waiting calls.
    pub fn apply_mail_limits(
        &self,
        snapshot: crate::mail_limit::OwnerSnapshot<'_>,
    ) -> Result<(), cortexkit_store::StoreError> {
        self.store.apply_mail_limits(snapshot)?;
        self.close_cards_of_ended_requests(&|| false);
        Ok(())
    }

    pub fn consent_card_client(&self) -> Option<&ConsentCards> {
        self.consent_cards.as_deref()
    }

    /// Supply the machine id from the daemon's HELLO reply. Local Gmail send
    /// cards filed before it is known omit `scope` rather than blocking the send.
    pub fn with_machine_id(mut self, machine_id: Option<String>) -> Self {
        self.machine_id = machine_id;
        self
    }

    fn local_email_scope<'a>(
        &'a self,
        connection_id: &'a str,
    ) -> Option<crate::consent_card::email::EmailScope<'a>> {
        let computer = self
            .machine_id
            .as_deref()
            .filter(|id| !id.trim().is_empty())?;
        Some(crate::consent_card::email::EmailScope {
            connection_id,
            computer,
        })
    }

    pub fn safety_settings(&self) -> &crate::safety_settings::SafetySettings {
        &self.safety_settings
    }

    /// Attach executor capacity management around pending consent waits.
    pub fn with_consent_wait_hook(mut self, hook: Arc<dyn ConsentWaitHook>) -> Self {
        self.consent_wait_hook = Some(hook);
        self
    }

    /// Attach the daemon scope reader used to re-check a stored approval's
    /// scope just before the approval is claimed for sending.
    pub fn with_scope_reader(mut self, reader: Arc<dyn ScopeReader>) -> Self {
        self.scope_reader = Some(reader);
        self
    }

    /// Ask the daemon for a scope's current state, uncached. Without a scope
    /// reader the answer is a read error, so a caller that must confirm the
    /// scope before sending sends nothing.
    pub fn describe_scope(
        &self,
        owner: &str,
        scope_ref: &str,
    ) -> Result<crate::scope::ScopeDescription, ScopeReadError> {
        match self.scope_reader.as_ref() {
            Some(reader) => reader.describe(owner, scope_ref),
            None => Err(ScopeReadError(
                "no daemon scope reader is configured".to_string(),
            )),
        }
    }

    /// Attach an external decision-plane implementation. Without one, S3/S4 still
    /// deny with [`Denial::NeedsDecisionPlane`] (module composition decides).
    pub fn with_decision_plane(mut self, plane: Arc<dyn DecisionPlane>) -> Self {
        self.decision_plane = Some(plane);
        self
    }

    /// Attach the repository/handle resolver and handle catalog projection.
    /// These run before connection load and before module grant matching.
    pub fn with_governance_seams(mut self, seams: Arc<dyn GovernanceSeams>) -> Self {
        self.seams = Some(seams);
        self
    }

    pub fn store(&self) -> &Arc<PlexusStore> {
        &self.store
    }

    /// List operator permissions using this engine's daemon scope reader.
    pub fn list_permissions(
        &self,
        agent_id: Option<&str>,
        needs_check: crate::permissions::NeedsCheck,
        now: i64,
    ) -> Result<Vec<Value>, crate::permissions::ListError> {
        crate::permissions::list_with_scope_reader(
            &self.store,
            self.scope_reader.as_deref(),
            agent_id,
            needs_check,
            now,
        )
    }

    /// Construct the only kind of request a poller may submit. The catalog is
    /// read at construction time, before authorization gates run, so a timer
    /// cannot manufacture a request for an action that is no longer an active
    /// read. The caller supplies the subscription's pinned schema hash; the
    /// normal catalog gate then rejects a concurrent schema change as well.
    pub fn poll_authorization_request(
        &self,
        principal: impl Into<String>,
        connection_id: impl Into<String>,
        action: impl Into<String>,
        args: Value,
        subscription_id: &str,
        expected_schema_hash: impl Into<String>,
    ) -> Result<AuthorizationRequest, PollAuthorizationRefusal> {
        let principal = principal.into();
        let connection_id = connection_id.into();
        let action = action.into();
        let catalog_action = self
            .store
            .catalog_action(&principal, &connection_id, &action)
            .map_err(|_| PollAuthorizationRefusal::StoreFailure)?
            .ok_or(PollAuthorizationRefusal::ActionNotFound)?;
        match catalog_action.status.as_str() {
            "active" => {}
            "quarantined" => return Err(PollAuthorizationRefusal::ActionQuarantined),
            "disabled" => return Err(PollAuthorizationRefusal::ActionDisabled),
            status => {
                return Err(PollAuthorizationRefusal::ActionUnavailable(
                    status.to_string(),
                ));
            }
        }
        if catalog_action.risk != "read" {
            return Err(PollAuthorizationRefusal::ActionRiskNotRead);
        }
        Ok(
            AuthorizationRequest::new(principal, connection_id, action, args)
                .with_schema_hash(expected_schema_hash)
                .for_poll(subscription_id),
        )
    }

    pub fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    pub(crate) fn github_watch_read_request(
        &self,
        connection: &str,
        action: &str,
        args: Value,
        schema_hash: &str,
        scope: Option<&CallScope>,
    ) -> Result<AuthorizationRequest, PollAuthorizationRefusal> {
        use crate::github_watch::{BASAL, OWNER};
        let mut request = self
            .poll_authorization_request(
                OWNER,
                connection,
                action,
                args,
                "github-watch",
                schema_hash,
            )?
            .without_per_call_approval()
            .with_diagnostic_tool("github_watch");
        if let Some(scope) = scope {
            request.principal = BASAL.into();
            request.actor = BASAL.into();
            request.poll_connection_owner = Some(OWNER.into());
            request = request.with_scope_attribution_only(scope.clone());
        }
        Ok(request)
    }

    pub fn credential_source(&self) -> &Arc<C> {
        &self.credential_source
    }

    /// Inspect grant and policy authority for a proposed flow, without authorizing
    /// or reserving a call. The proposed scope is never persisted as a daemon stamp.
    /// This is only a grant- and policy-level projection: it does not check
    /// arguments, standing rules, resource filters, credentials or severity. An
    /// `allow` here is not permission to dispatch; execution runs every gate.
    pub fn would_ask(
        &self,
        agent: Option<&str>,
        flow: &str,
        stamped_scope: Option<&CallScope>,
        tool: &str,
        connection_id: &str,
        action_name: &str,
    ) -> Result<&'static str, Denial> {
        let scope = stamped_scope.cloned().unwrap_or_else(|| CallScope {
            owner: PROJECTION_PRINCIPAL.into(),
            scope_ref: "grant-projection".into(),
            scope_epoch: 0,
            kind: None,
            parent: None,
            parent_state: None,
            agent_id: agent.map(str::to_owned),
            flow_id: Some(flow.into()),
            delegates: agent.is_some(),
            owner_authorized: true,
        });
        let mut request = AuthorizationRequest::new(
            PROJECTION_PRINCIPAL,
            connection_id,
            action_name,
            serde_json::json!({}),
        )
        .with_scope(scope)
        .with_diagnostic_tool(tool);
        if tool == "github" && crate::github::reads::ACTIONS.contains(&action_name) {
            request.scope_grants_agent = false;
        } else if tool == "github" {
            request.origin = RequestOrigin::Facade;
            let agent = agent.ok_or_else(|| {
                grant_denial(
                    &request,
                    crate::grant_refusal::Layer::Agent,
                    GrantDenial::Missing,
                )
            })?;
            request = request.with_bound_agent(agent, "grant-projection");
        }
        let connection = self
            .store
            .connection_for_invoke(PROJECTION_PRINCIPAL, connection_id)
            .map_err(|_| Denial::StoreFailure)?;
        let Some(connection) = connection else {
            if self
                .store
                .connection_id_exists(connection_id)
                .map_err(|_| Denial::StoreFailure)?
            {
                return Err(Denial::GrantRefusal(
                    crate::grant_refusal::GrantRefusal::new(
                        crate::grant_refusal::GrantTarget::new(
                            crate::grant_refusal::Layer::Module,
                            PROJECTION_PRINCIPAL,
                            tool,
                            Some(connection_id),
                            action_name,
                        ),
                        crate::grant_refusal::Cause::Missing,
                    ),
                ));
            }
            return Err(Denial::Connection(ConnectionDenial::NotFound));
        };
        let action = self
            .store
            .catalog_action(&connection.principal, connection_id, action_name)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::Catalog(CatalogDenial::NotFound))?;
        if let Some(reason) = catalog_denial(&action, None) {
            return Err(Denial::Catalog(reason));
        }
        self.evaluate_authority(&request, &connection, &action, self.now_ms())
            .map(|value| value.policy_effect)
    }

    pub fn authorize(&self, request: AuthorizationRequest) -> Result<Reservation, Denial> {
        self.authorize_inner(request, false)?
            .ok_or(Denial::StoreFailure)
    }

    /// Run the dispatch gates without reserving, reading consent or credentials.
    /// Search must pass these even when a shared cache can answer the call.
    pub(crate) fn preflight_federated_search(
        &self,
        request: AuthorizationRequest,
    ) -> Result<(), Denial> {
        if request.federated_caller.is_none() || request.federated_search.is_none() {
            return Err(Denial::StoreFailure);
        }
        self.authorize_inner(request, true).map(|_| ())
    }

    /// Check a call to a plugin tool that the service leaves out of its list
    /// because the sign-in is too narrow. The Fonso's and the module's
    /// permission are judged as for a listed tool that changes data. Nothing is
    /// reserved or sent, and either outcome leaves its audit row.
    pub fn check_unlisted_tool(&self, mut request: AuthorizationRequest) -> Result<(), Denial> {
        request.unlisted_tool = true;
        self.authorize_inner(request, true).map(|_| ())
    }

    /// Check a call to a listed tool of a plugin whose sign-in has none of the
    /// permissions that the plugin declares, so that only a caller who may use
    /// the tool learns why it can't work. No card is filed and nothing is
    /// reserved or sent. Either outcome leaves its audit row.
    pub fn check_tool_without_permission(
        &self,
        mut request: AuthorizationRequest,
    ) -> Result<(), Denial> {
        request.no_permission = true;
        self.authorize_inner(request, true).map(|_| ())
    }

    pub fn revalidate_and_dispatch(&self, reservation: &Reservation) -> DispatchOutcome {
        self.dispatch_reserved(reservation, None, None, None)
    }

    pub(crate) fn dispatch_metered_search(
        &self,
        reservation: &Reservation,
        usage: SearchUsage<'_>,
    ) -> DispatchOutcome {
        self.dispatch_reserved(reservation, None, None, Some(usage))
    }

    pub(crate) fn revalidate_and_dispatch_github_leg(
        &self,
        reservation: &Reservation,
        agent: &str,
        handle: &str,
        repository: &str,
        run_deadline_ms: Option<u64>,
        binding: Option<&crate::github::vocabulary::ActionBinding>,
    ) -> DispatchOutcome {
        self.dispatch_reserved(
            reservation,
            run_deadline_ms,
            Some(GithubBotLeg {
                agent,
                handle,
                repository,
                binding,
            }),
            None,
        )
    }

    pub(crate) fn bind_repo_get_suffix(
        &self,
        repository: &str,
        args: &Value,
        digest: Option<&str>,
    ) -> Result<crate::github::vocabulary::ActionBinding, &'static str> {
        self.github_policy_tokens
            .as_ref()
            .ok_or(crate::github::vocabulary::UNSUPPORTED)?
            .bind_repo_get_suffix(repository, args, digest)
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn authorize_and_dispatch_github_leg_for_test(
        &self,
        request: AuthorizationRequest,
        agent: &str,
        handle: &str,
        repository: &str,
    ) -> Result<DispatchOutcome, Denial> {
        let reservation = self.authorize(
            request
                .with_resolved_repository(repository)
                .with_attributed_agent(agent),
        )?;
        Ok(self.revalidate_and_dispatch_github_leg(
            &reservation,
            agent,
            handle,
            repository,
            None,
            None,
        ))
    }

    fn dispatch_reserved(
        &self,
        reservation: &Reservation,
        run_deadline_ms: Option<u64>,
        github_leg: Option<GithubBotLeg<'_>>,
        search_usage: Option<SearchUsage<'_>>,
    ) -> DispatchOutcome {
        if let Some(outcome) = self.check_dispatch_fences(reservation, false) {
            return outcome;
        }
        // Decision-authorized path: recompute grant_hash over args about to dispatch.
        if let (Some(decision_id), Some(expected_grant_hash)) =
            (&reservation.decision_id, &reservation.grant_hash)
        {
            let args_hash = match jcs::jcs_sha256(&reservation.args) {
                Ok(hash) => hash,
                Err(_) => {
                    self.abandon_unsent_reservation(reservation);
                    self.audit_dispatch_denial(reservation, "grant_hash_mismatch");
                    return self.maybe_report_decision_outcome(
                        reservation,
                        DispatchOutcome::not_sent(
                            reservation,
                            "grant_hash_mismatch".to_string(),
                            "args could not be canonicalized before dispatch".to_string(),
                            Retryability::Terminal,
                        ),
                        OutcomeTerminal::Refused {
                            reason: "grant_hash_mismatch".to_string(),
                        },
                    );
                }
            };
            match compute_grant_hash(GrantHashInput {
                decision_id,
                app_key: &reservation.app_key,
                action: &reservation.action,
                args_snapshot_hash: &args_hash,
                schema_hash: &reservation.schema_hash,
            }) {
                Ok(computed) if computed == *expected_grant_hash => {}
                _ => {
                    self.abandon_unsent_reservation(reservation);
                    self.audit_dispatch_denial(reservation, "grant_hash_mismatch");
                    return self.maybe_report_decision_outcome(
                        reservation,
                        DispatchOutcome::not_sent(
                            reservation,
                            "grant_hash_mismatch".to_string(),
                            "grant_hash no longer matches dispatch args".to_string(),
                            Retryability::Terminal,
                        ),
                        OutcomeTerminal::Refused {
                            reason: "grant_hash_mismatch".to_string(),
                        },
                    );
                }
            }
        }

        if let Some(bound) = reservation.approval_scope.as_ref() {
            if let Some(outcome) = self.recheck_approval_scope(reservation, bound) {
                return outcome;
            }
        }

        let stale = reservation.args != reservation.approved_args;
        // Read the connection and fetch a vault-bound credential BEFORE the
        // claim. The claim consumes the reservation and any approval behind
        // it, so a store or vault failure found only after it would spend the
        // user's approval on a call that never left, and a retry would meet
        // `approval_consumed`. Found here, the reservation is abandoned and the
        // approval stays usable. A reservation that cannot be claimed anyway
        // (stale or expired) skips this and is refused by the claim below.
        let claimable = !stale && self.now_ms() < reservation.expires_at_ms;
        if !claimable {
            self.abandon_unsent_reservation(reservation);
        }
        let prepared = if claimable {
            match self.prepare_dispatch_credential(reservation, github_leg.is_some()) {
                Ok(prepared) => Some(prepared),
                Err(outcome) => return *outcome,
            }
        } else {
            None
        };
        // Credential preparation can block on the vault or a token exchange.
        // An approval's scope or a paired computer's pairing that ends during
        // that wait must stop the send, so read it again now, before the claim
        // consumes the approval. No store transaction is open here, so the
        // daemon read does not hold the store writer.
        if prepared.is_some() {
            if let Some(outcome) = self.recheck_live_authority(reservation) {
                return outcome;
            }
        }
        let claimed = if claimable {
            // Credential preparation can outlast the caller's deadline, the
            // Fonso's stay on this computer or the role a watch call needs, so
            // check again before the claim consumes the approval.
            if let Some(outcome) = self.check_dispatch_fences(reservation, false) {
                return outcome;
            }
            let claim = self.with_claim_terms(reservation, |terms| {
                self.store.claim_reservation(
                    &reservation_record(reservation),
                    &reservation.request_id,
                    &*self.now_ms,
                    terms,
                )
            });
            match claim {
                Ok(crate::storage::ReservationClaim::Claimed(schema)) => Some(schema),
                Ok(crate::storage::ReservationClaim::Refused(loss)) => {
                    let expired = self.now_ms() >= reservation.expires_at_ms;
                    return self.refuse_lost_authority(reservation, loss, expired);
                }
                Err(error) => {
                    // The claim's transaction did not commit, so neither the
                    // reservation nor an approval behind it was consumed.
                    // Reporting this as stale or expired would misname it.
                    tracing::error!(
                        target: "governance",
                        reservation_id = %reservation.reservation_id,
                        %error,
                        "reservation claim failed"
                    );
                    return self
                        .refuse_store_failure(reservation, "the reservation could not be claimed");
                }
            }
        } else {
            None
        };
        let Some(input_schema) = claimed else {
            let expired = self.now_ms() >= reservation.expires_at_ms;
            return self.refuse_lost_authority(
                reservation,
                crate::storage::AuthorityLoss::Stale,
                expired,
            );
        };

        // Every claimed reservation was prepared above; the refusal here only
        // keeps a future reordering from sending without a credential.
        let Some(PreparedCredential {
            connection,
            material,
            vault_credential,
        }) = prepared
        else {
            return self.deny_before_transmit(reservation, "credential_missing".into());
        };
        // Refuse authority movement before credential preparation, then check
        // again after it: a slow token exchange must not reopen the send window.
        if let Some(outcome) = self.revalidate_receipt_authority(reservation, &connection) {
            return outcome;
        }
        let (handle, app_credential) = match material {
            CredentialMaterial::Bound(handle) => (Some(handle), false),
            // A vendor whose reviewed manifest waives the credential is called
            // anonymously: there is no handle to exchange for a secret here,
            // and none to report a provider auth failure against below.
            CredentialMaterial::Waived => (None, false),
            CredentialMaterial::GithubApp => (None, true),
        };
        // The transport reports into this cell whether the vendor asked for
        // approval mid-call. It starts empty, so it only ever describes the
        // dispatch below.
        let vendor_approval = &reservation.vendor_approval;
        vendor_approval.clear();
        let request = TransportRequest {
            request_id: reservation.request_id.clone(),
            connection_id: reservation.connection_id.clone(),
            action: reservation.action.clone(),
            args: reservation.args.clone(),
            input_schema: Some(Arc::new(input_schema)),
            credential_fingerprint: reservation.credential_fingerprint.clone(),
            consent: reservation.consent,
            vendor_approval: vendor_approval.clone(),
        };
        let deletion = reservation
            .receipt
            .as_ref()
            .and_then(|claim| Some((claim, claim.deletion_comment.as_ref()?)));
        if reservation.authority_baseline.is_some()
            && deletion.is_none()
            && self
                .seams
                .as_ref()
                .is_some_and(|seams| !seams.pre_transmit(reservation))
        {
            return self.deny_before_transmit(
                reservation,
                if reservation.receipt.is_some() {
                    "nonce_in_flight"
                } else {
                    "aborted_stale_authorization"
                }
                .into(),
            );
        }
        let handle_authority = match self
            .seams
            .as_ref()
            .map(|seams| seams.handle_row(&connection))
        {
            Some(Ok(handle)) => handle,
            // A store read failure, not a vault answer: retrying can clear it.
            Some(Err(_)) => {
                self.abandon_marked_transmit(reservation);
                return self
                    .deny_before_transmit(
                        reservation,
                        crate::github::credential::UNRESOLVABLE_TRANSIENT.into(),
                    )
                    .with_read_retryable(true);
            }
            None => None,
        };
        let credential = match (handle_authority.as_ref(), handle.as_ref(), github_leg) {
            (Some(authority), _, Some(leg)) => {
                match self.prepare_github_bot_leg(reservation, authority, leg) {
                    Ok(token) => token,
                    Err(failure) => {
                        self.abandon_marked_transmit(reservation);
                        return self.deny_without_bot_key(
                            reservation,
                            &failure,
                            leg.binding
                                .map_or(reservation.action.as_str(), |binding| binding.action()),
                            leg.repository,
                            &authority.app_handle_id,
                        );
                    }
                }
            }
            (Some(authority), _, None) if reservation.risk == Risk::Read => {
                match self.prepare_non_bot_handle_read(reservation, &connection, authority) {
                    Ok(token) => token,
                    Err(failure) => {
                        self.handle_read_refusals.log(
                            &authority.app_handle_id,
                            &reservation.action,
                            &failure,
                        );
                        self.abandon_marked_transmit(reservation);
                        let (action, repository) = Self::handle_read_target(reservation)
                            .unwrap_or((&reservation.action, String::new()));
                        return self.deny_without_bot_key(
                            reservation,
                            &failure,
                            action,
                            &repository,
                            &authority.app_handle_id,
                        );
                    }
                }
            }
            (Some(_), _, None) => {
                self.abandon_marked_transmit(reservation);
                return self.deny_before_transmit(
                    reservation,
                    Denial::BotActionRequiresFacade.reason_code().into(),
                );
            }
            // Losing an App authority row during preparation must not turn an
            // authenticated App call into an anonymous vendor request.
            (None, _, _) if app_credential || github_leg.is_some() => {
                self.abandon_marked_transmit(reservation);
                return self.deny_before_transmit(reservation, "credential_missing".into());
            }
            (None, None, _) => ResolvedCredential::anonymous(),
            // Fetched from the vault before the claim (see above).
            (None, Some(_), _) => match vault_credential {
                Some(credential) => credential,
                None => return self.deny_before_transmit(reservation, "credential_missing".into()),
            },
        };
        if github_leg.is_some()
            && self.store.github_vault_view()
                == crate::storage::github_bot_grants::VaultView::Waiting
        {
            self.abandon_marked_transmit(reservation);
            return self
                .deny_before_transmit(
                    reservation,
                    crate::github::credential::UNRESOLVABLE_TRANSIENT.into(),
                )
                .with_read_retryable(true);
        }
        // GitHub bot writes prepare their request key after marking
        // the write receipt, without consuming an approval. If the call may no
        // longer be sent, clear that mark and send nothing.
        if let Some(outcome) =
            self.check_dispatch_fences(reservation, reservation.receipt.is_some())
        {
            return outcome;
        }
        if let Some(outcome) = self.check_run_deadline(reservation, run_deadline_ms) {
            return outcome;
        }
        let occurred_at_ms = self.now_ms();
        let credential_used = handle.is_some() || app_credential;
        let response = {
            // Names the call to shutdown while it is on the wire, when the
            // scheduler sent it outside a poll (approval retries, write
            // reconciliation, public rechecks). Elsewhere this records nothing.
            let _watched =
                crate::poller::enter_watched_call(&reservation.connection_id, &reservation.action);
            let _admission = match self
                .store
                .admit_github_dispatch(&reservation.principal, &reservation.connection_id)
            {
                Ok(admission) => admission,
                Err(_) => {
                    self.abandon_marked_transmit(reservation);
                    return self
                        .deny_before_transmit(reservation, "store_failure".into())
                        .with_read_retryable(true);
                }
            };
            // Marked before the wait below, not after: a caller that gives up
            // during the wait cannot stop the call, so it must not be told
            // that nothing will be sent.
            crate::transport::mark_call_leaving();
            // The transport can make this call wait behind an earlier one on
            // the same connection, long enough for any of its authority to
            // end. It asks for this recheck once that wait is over, before
            // anything is sent. The dispatch is already admitted, so a bot
            // move cannot start between the recheck and the send.
            let mut refused = None;
            let response = self.transport.dispatch_after_check(
                request,
                &credential,
                reservation.origin == RequestOrigin::Facade,
                &mut || {
                    refused = self.recheck_before_send(reservation, &connection, run_deadline_ms);
                    if let Some((claim, comment)) = deletion.filter(|_| refused.is_none()) {
                        if let Err(code) = self.store.mark_github_comment_dispatch(
                            claim,
                            &reservation.action,
                            &reservation.request_id,
                            crate::storage::now_ms(),
                            comment,
                        ) {
                            refused = Some(self.deny_before_transmit(reservation, code.into()));
                        }
                    }
                    refused.is_none()
                },
            );
            if let Some(outcome) = refused {
                return outcome;
            }
            response
        };
        if let Some(observer) = &self.call_observer {
            let end = match response.transmission {
                _ if response.service_answered() => CallEnd::Answered,
                TransmissionState::NotSent => CallEnd::NotSent,
                _ => CallEnd::Other,
            };
            observer(&reservation.principal, &reservation.connection_id, end);
        }
        if github_leg.is_some() {
            if let Some(tokens) = &self.github_policy_tokens {
                tokens.record_leg();
            }
        }
        let lost_github_watch = response.transmission == TransmissionState::NotSent
            && response.error_code.as_deref() == Some(GITHUB_WATCH_NOT_HELD);
        if lost_github_watch {
            self.abandon_marked_transmit(reservation);
            self.abandon_unsent_reservation(reservation);
        }
        // The reviewed manifest may name the Model Catalog row a connector
        // action is billed as; without one the report keeps the app key and
        // action name. Read it only when a connector report can be written.
        let manifest = (search_usage.is_none() && self.connector_usage_owner.is_some())
            .then(|| {
                self.store
                    .parsed_manifest(crate::storage::CATALOG_PRINCIPAL, &connection.app_key)
                    .ok()
                    .flatten()
                    .and_then(Result::ok)
            })
            .flatten();
        let billed_as = manifest
            .as_deref()
            .and_then(|manifest| {
                manifest
                    .actions_baseline
                    .iter()
                    .find(|action| action.name == reservation.action)
            })
            .and_then(|action| action.usage.as_ref());
        let usage = || {
            // Name the vault credential this dispatch resolved the key from,
            // not one read separately, so a rebind cannot mislabel the call.
            let auth_selection = handle
                .as_ref()
                .map(|crate::credentials::ConnectionCredentialBinding::Reference(id)| id.as_str());
            if response.transmission == TransmissionState::NotSent {
                None
            } else if let Some(build) = search_usage {
                build(&response).map(|report| report.with_auth_selection(auth_selection))
            } else {
                self.connector_usage_owner
                    .as_ref()
                    .filter(|_| credential_used)
                    .map(|owner| {
                        crate::usage::Report::request(
                            &reservation.request_id,
                            billed_as
                                .map_or(connection.app_key.as_str(), |row| row.provider.as_str()),
                            billed_as.map_or(reservation.action.as_str(), |row| row.model.as_str()),
                            occurred_at_ms,
                            Some(owner),
                        )
                        .with_auth_selection(auth_selection)
                    })
            }
        };
        if response.service_answered() {
            if let Some(handle) = handle.as_ref() {
                handle.report_accepted(self.credential_source.as_ref());
            }
        }
        if response.provider_auth_status() == Some(401) {
            if handle_authority.is_some() {
                // A key for one request does not identify a version of the
                // App record, so there is nothing to report to the vault.
                self.audit_dispatch_result(
                    reservation,
                    &response,
                    vendor_approval.event(),
                    usage().as_ref(),
                );
                // The request reached the vendor, which refused the token: for
                // the decision plane that is an executed call that failed, the
                // same as any other vendor failure below.
                return self.maybe_report_decision_outcome(
                    reservation,
                    DispatchOutcome {
                        retry_after_ms: response.retry_after_ms,
                        error_signal: response.error_signal,
                        rejected_query: response.rejected_query.clone(),
                        service_message: response.service_message.clone(),
                        scope_challenge: response.scope_challenge.clone(),
                        unknown_cause: None,
                        reconciliation: None,
                        reservation_id: reservation.reservation_id.clone(),
                        transmission: response.transmission,
                        retryability: Retryability::Terminal,
                        read_retry_override: None,
                        saved_email_rule: None,
                        outcome: TransportOutcome::VendorFailed {
                            code: "handle_credential_rejected".into(),
                            message: "installation token rejected".into(),
                        },
                    },
                    OutcomeTerminal::Executed {
                        outcome_ref: format!("req:{}", reservation.request_id),
                    },
                );
            }
            if let Some(handle) = handle.as_ref() {
                handle.report_auth_failure(self.credential_source.as_ref(), &credential);
            }
        }
        let outcome = outcome_from_transport(&response);
        self.audit_dispatch_result(
            reservation,
            &response,
            vendor_approval.event(),
            usage().as_ref(),
        );

        let reconciliation = if matches!(outcome, TransportOutcome::OutcomeUnknown)
            && reservation.risk != Risk::Read
        {
            Some(self.queue_unknown_write(reservation))
        } else {
            None
        };
        let terminal = match &outcome {
            TransportOutcome::Completed { .. } | TransportOutcome::VendorFailed { .. } => {
                OutcomeTerminal::Executed {
                    outcome_ref: format!("req:{}", reservation.request_id),
                }
            }
            TransportOutcome::OutcomeUnknown => OutcomeTerminal::OutcomeUnknown {
                outcome_ref: format!("req:{}", reservation.request_id),
            },
            TransportOutcome::NotSent { code, .. } => OutcomeTerminal::Refused {
                reason: code.clone(),
            },
        };

        let dispatch = DispatchOutcome {
            retry_after_ms: response.retry_after_ms,
            error_signal: response.error_signal,
            rejected_query: response.rejected_query.clone(),
            service_message: response.service_message.clone(),
            scope_challenge: response.scope_challenge.clone(),
            unknown_cause: response
                .error_code
                .as_deref()
                .filter(|_| matches!(outcome, TransportOutcome::OutcomeUnknown))
                .and_then(crate::mcp_route::local_program_text),
            reconciliation,
            reservation_id: reservation.reservation_id.clone(),
            transmission: response.transmission,
            retryability: response.retryability,
            read_retry_override: lost_github_watch.then_some(true),
            saved_email_rule: None,
            outcome,
        };
        self.maybe_report_decision_outcome(reservation, dispatch, terminal)
    }

    /// The held request, when `decider` could approve it right now. Writes
    /// nothing, so a caller can find out whether to ask the person, and about
    /// what, before [`Self::approve_request`] checks everything again.
    pub fn approvable_request(
        &self,
        principal: &str,
        request_id: &str,
        decider: &str,
    ) -> Result<ActionRequestRecord, Denial> {
        let request = self.request_for_approval(principal, request_id, decider)?;
        if RequestStatus::of(&request.status) != RequestStatus::Pending
            || request.is_over(self.now_ms())
        {
            return Err(Denial::Policy(undecidable_reason(&request)));
        }
        Ok(request)
    }

    pub fn approve_request(
        &self,
        principal: &str,
        request_id: &str,
        decider: &str,
    ) -> Result<DispatchOutcome, Denial> {
        let request = self.request_for_approval(principal, request_id, decider)?;
        let bot_linked = self
            .store
            .github_bot_request_linked(principal, request_id)
            .map_err(|_| Denial::StoreFailure)?;
        if !self.store.decide_action_request_as_admin(
            principal,
            request_id,
            true,
            decider,
            &*self.now_ms,
        )? {
            // Only a live pending request can be decided. Re-read the row so
            // the refusal names the state it is actually in rather than calling
            // every non-pending request expired.
            let current = self
                .store
                .action_request(principal, request_id)
                .map_err(|_| Denial::StoreFailure)?
                .ok_or(Denial::Policy(PolicyDenial::ApprovalMissing))?;
            return Err(Denial::Policy(undecidable_reason(&current)));
        }
        // The operator decided through the `requests` tool before the user
        // answered the request's card on their phone: withdraw the card so
        // the phone no longer offers a decision.
        self.withdraw_consent_card(&request);
        if bot_linked {
            // Only bot_request can claim this nonce and send with its receipt.
            self.audit_approval_resolution(&request, decider, crate::scope::APPROVED_WAITING);
            return Ok(DispatchOutcome {
                reservation_id: request_id.into(),
                reconciliation: None,
                transmission: TransmissionState::NotSent,
                retryability: Retryability::AutoRetryable,
                read_retry_override: None,
                saved_email_rule: None,
                retry_after_ms: None,
                error_signal: None,
                rejected_query: None,
                service_message: None,
                scope_challenge: None,
                unknown_cause: None,
                outcome: TransportOutcome::NotSent {
                    code: crate::scope::APPROVED_WAITING.into(),
                    message:
                        "The approval is recorded; retry the GitHub bot request with the same nonce"
                            .into(),
                },
            });
        }
        self.dispatch_approved(request, decider).result
    }

    /// Everything that must hold before `decider` may approve this request,
    /// apart from the request still being open.
    fn request_for_approval(
        &self,
        principal: &str,
        request_id: &str,
        decider: &str,
    ) -> Result<ActionRequestRecord, Denial> {
        let request = self
            .store
            .action_request(principal, request_id)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::Policy(PolicyDenial::ApprovalMissing))?;
        if let Some(denial) = self.dispatch_guard_denial(&request.connection_id) {
            return Err(denial);
        }
        if !self.request_admin(&request, decider)? {
            return Err(Denial::Grant(GrantDenial::ConnectionAdminRequired));
        }
        self.check_bot_dispatch(&request.principal, &request.connection_id, true)?;
        // Only the request's own card shows the whole email. Keep the request
        // pending so the person can answer it there.
        if request
            .rule_offer
            .as_ref()
            .is_some_and(|offer| offer.email_sender.is_some())
        {
            return Err(Denial::EmailSendCardRequired);
        }
        Ok(request)
    }

    /// Try again every approval held unsent because its scope could not be
    /// confirmed, at most `limit` per call. Each runs the same full
    /// re-authorization and scope re-check as when it was approved, so one
    /// whose scope is now live is sent once, one whose scope has ended is
    /// retired, and one past its own expiry is refused `scope_unverifiable`.
    /// Returns how many were tried.
    pub fn retry_waiting_approvals(&self, limit: usize) -> usize {
        self.retry_waiting_approvals_until(limit, || false)
    }

    /// As [`Self::retry_waiting_approvals`], but check the caller's time budget
    /// before starting each retry. Each retry can wait on a daemon read, so a
    /// batch of unanswered scopes must not use up the scheduler pass that follows.
    /// Approvals selected but not reached go back to the front of the
    /// rotation, so the next pass tries them first.
    ///
    /// Before that it closes the cards of requests that ended since the last
    /// pass. Their callers wait for it.
    pub(crate) fn retry_waiting_approvals_until(
        &self,
        limit: usize,
        budget_expired: impl Fn() -> bool,
    ) -> usize {
        self.close_cards_of_ended_requests(&budget_expired);
        let waiting = match self.store.waiting_scoped_approvals(limit) {
            Ok(waiting) => waiting,
            Err(error) => {
                tracing::error!(
                    target: "governance",
                    %error,
                    "could not list approvals waiting on a scope"
                );
                return 0;
            }
        };
        let mut tried = 0;
        let mut waiting = std::collections::VecDeque::from(waiting);
        while let Some(request) = waiting.pop_front() {
            if budget_expired() {
                let untried: Vec<(String, String)> = std::iter::once(request)
                    .chain(waiting.drain(..))
                    .map(|request| (request.principal, request.request_id))
                    .collect();
                if let Err(error) = self.store.release_untried_scoped_approvals(&untried) {
                    tracing::error!(
                        target: "governance",
                        approval_count = untried.len(),
                        %error,
                        "could not return untried waiting approvals to the front of the retry order"
                    );
                }
                break;
            }
            tried += 1;
            let waited = RetriedApproval::of(&request);
            let principal = request.principal.clone();
            let request_id = request.request_id.clone();
            if request.is_over(self.now_ms()) {
                // The approval lapsed while held: nothing will ever send it.
                self.retire_waiting_approval(&waited, SCOPE_UNVERIFIABLE);
                tracing::warn!(
                    target: "governance",
                    %request_id,
                    "approval not run (scope_unverifiable): its scope was not confirmed before it expired"
                );
                continue;
            }
            // While the guard refuses the connection, the approval keeps
            // waiting, without asking the daemon.
            if self.dispatch_guard_denial(&request.connection_id).is_some() {
                continue;
            }
            let decider = request.decider.clone().unwrap_or_else(|| principal.clone());
            if let Some(bound) = approval_scope_of(&request) {
                let answer = self
                    .scope_reader
                    .as_ref()
                    .map(|reader| reader.describe(&bound.owner, &bound.scope_ref))
                    .unwrap_or_else(|| {
                        Err(ScopeReadError(
                            "no daemon scope reader is configured".into(),
                        ))
                    });
                match approval_scope_verdict(&bound, answer.as_ref()) {
                    ApprovalScopeVerdict::Run => {}
                    ApprovalScopeVerdict::Hold(_) => continue,
                    ApprovalScopeVerdict::Refuse(code) => {
                        self.retire_waiting_approval(&waited, code);
                        self.audit_approval_resolution(&request, &decider, code);
                        continue;
                    }
                }
            }
            if self.check_recorded_card(&request).is_err() {
                // While the card can't be read, the approval keeps waiting. One
                // whose card says that the call was sent is consumed by now.
                continue;
            }
            let dispatched = self.dispatch_approved(request, &decider);
            if let (Ok(outcome), true) = (&dispatched.result, dispatched.ended) {
                self.report_retried_approval(&waited, execution_from_dispatch(outcome));
            }
            if let Err(denial) = dispatched.result {
                if denial.clears_by_waiting() {
                    // A passing condition (store, vault, residence, ...)
                    // refused it, not its authority: keep it waiting so a
                    // later pass sends it, until its own expiry above.
                    tracing::warn!(
                        target: "governance",
                        %request_id,
                        reason = %denial.reason_code(),
                        "held approval still waiting: re-authorization hit a passing failure"
                    );
                    continue;
                }
                // Full re-authorization refused the call (a grant revoked, the
                // schema re-pinned, ...). That will not clear by waiting, so
                // the approval is retired with the refusal's name.
                tracing::warn!(
                    target: "governance",
                    %request_id,
                    reason = %denial.reason_code(),
                    "held approval not run: re-authorization refused it"
                );
                self.retire_waiting_approval(&waited, denial.reason_code());
            }
        }
        tried
    }

    pub fn deny_request(
        &self,
        principal: &str,
        request_id: &str,
        decider: &str,
    ) -> Result<bool, Denial> {
        let request = self
            .store
            .action_request(principal, request_id)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::Policy(PolicyDenial::ApprovalMissing))?;
        if !self.request_admin(&request, decider)? {
            return Err(Denial::Grant(GrantDenial::ConnectionAdminRequired));
        }
        self.check_bot_dispatch(&request.principal, &request.connection_id, true)?;
        let denied = self.store.decide_action_request_as_admin(
            principal,
            request_id,
            false,
            decider,
            &*self.now_ms,
        )?;
        if denied {
            self.audit_approval_resolution(&request, decider, "approval_denied");
            self.withdraw_consent_card(&request);
        }
        if !denied
            && self
                .store
                .action_request(principal, request_id)
                .map_err(|_| Denial::StoreFailure)?
                .is_some_and(|current| {
                    RequestStatus::of(&current.status) == RequestStatus::Cancelled
                })
        {
            // Named rather than reported as merely no longer pending, so the
            // approver learns the call was withdrawn.
            return Err(Denial::Policy(PolicyDenial::ApprovalWithdrawn));
        }
        Ok(denied)
    }

    /// Withdraw the call a `tool.withdraw` request names (see
    /// [`crate::withdraw::withdraw_call`]), and retract its consent card when
    /// the withdrawal took effect. The card of a held program's call stays, because its
    /// Fonso can still use the answer, unless a person stopped the program. Then the
    /// store has noted the card for [`Self::close_cards_of_ended_requests`].
    pub fn withdraw_call(
        &self,
        call: &crate::withdraw::WithdrawCall<'_>,
    ) -> Result<crate::withdraw::WithdrawAnswer, crate::withdraw::WithdrawRefusal> {
        let answer = crate::withdraw::withdraw_call(&self.store, call)?;
        if matches!(answer, crate::withdraw::WithdrawAnswer::Withdrawn)
            && self.consent_cards.is_some()
        {
            // `withdraw_call` answers `withdrawn` only for the call held under
            // the named carrier (the module that made the call), or under the
            // caller itself when it named no carrier; look that request up.
            let carrier = call.carrier.unwrap_or(call.caller);
            if self.store.was_held(carrier, call.call_key)? {
                return Ok(answer);
            }
            match self.store.keyed_action_request(carrier, call.call_key) {
                Ok(Some(request)) => self.withdraw_consent_card(&request),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        target: "consent",
                        call_key = %call.call_key,
                        %error,
                        "could not read a withdrawn call to retract its consent card"
                    );
                }
            }
        }
        Ok(answer)
    }

    /// Whether this call was once answered with `held`. A store that can't be
    /// read answers no.
    pub fn was_held(&self, carrier: &str, call_key: &str) -> bool {
        self.store.was_held(carrier, call_key).unwrap_or(false)
    }

    /// Run an agent's invoke and record credential-backed vendor dispatches.
    /// The attribution applies only to this call, including any held approval.
    pub fn invoke_held_with_usage(
        &self,
        request: AuthorizationRequest,
        deadline: std::time::Instant,
        owner: Option<crate::usage::Attribution>,
    ) -> Result<DispatchOutcome, Denial> {
        let mut engine = self.clone();
        engine.connector_usage_owner = Some(owner.unwrap_or_default());
        engine.invoke_held(request, deadline)
    }

    /// Whether `held` belongs to a tool labelled `read` and its approval can no
    /// longer be used: it was spent, or its window closed.
    fn finished_read_card(&self, held: &ActionRequestRecord) -> Result<bool, Denial> {
        let finished = match RequestStatus::of(&held.status) {
            RequestStatus::Consumed | RequestStatus::Expired => true,
            RequestStatus::Pending | RequestStatus::Approved => held.is_over(self.now_ms()),
            _ => false,
        };
        // A catalog row's risk follows the person's own label for the tool,
        // then the server's. An unclassified tool counts as a write.
        Ok(finished
            && self
                .store
                .catalog_action(&held.principal, &held.connection_id, &held.action)
                .map_err(|_| Denial::StoreFailure)?
                .is_some_and(|action| action.risk == "read"))
    }

    /// Keep the tool call open while waiting for the user's answer to its
    /// consent card. Only an explicit approval on that card can authorize the
    /// stored call. An operator who approves through the `requests` tool takes
    /// a separate path that does not use this function.
    pub fn invoke_held(
        &self,
        mut request: AuthorizationRequest,
        deadline: std::time::Instant,
    ) -> Result<DispatchOutcome, Denial> {
        request.requires_session_consent = true;
        if let Some(denial) = self.dispatch_guard_denial(&request.connection_id) {
            return Err(denial);
        }
        if request.federated_caller.is_some() {
            request.federated_deadline = Some(deadline);
            return self
                .authorize(request)
                .map(|reservation| self.dispatch_checked(&reservation));
        }
        // A retry that omitted a reviewed fixed argument must find the same
        // held call as one that supplied the pinned value explicitly.
        if self.consent_cards.is_some() && request.scope.is_some() {
            if request.authority_kind == AUTHORITY_INVOKE
                && !crate::secret_input::contains_secret_input(&request.args)
            {
                if let Some(seams) = &self.seams {
                    seams.prepare_invoke(&mut request).map_err(|reason| {
                        self.audited_refusal(&request, Denial::Resolver(reason))
                    })?;
                }
            }
            if let Some(connection) = self
                .store
                .connection_for_invoke(&request.principal, &request.connection_id)
                .map_err(|_| Denial::StoreFailure)?
            {
                self.check_mail_for_call(
                    &request,
                    &connection.principal,
                    request.approved_request_id.as_deref(),
                )
                .map_err(|denial| self.audited_refusal(&request, denial))?;
                self.check_bot_dispatch(&connection.principal, &connection.connection_id, true)
                    .map_err(|denial| self.audited_refusal(&request, denial))?;
                if let Ok(declaration) = self
                    .store
                    .reviewed_target_declaration(&connection.app_key, &request.action)
                {
                    if let Err(denial) = declaration.prepare_args(&mut request.args) {
                        return Err(self.audited_refusal(&request, denial));
                    }
                }
            }
        }
        if let (Some(cards), Some(scope)) = (&self.consent_cards, request.scope.as_ref()) {
            // The held request this call's own key already names, if any.
            let mut keyed_id = None;
            if let Some(key) = request.call_key.as_deref() {
                if let Some(held) = self
                    .store
                    .keyed_action_request(&request.principal, key)
                    .map_err(|_| Denial::StoreFailure)?
                {
                    // Another program of the same Fonso can have taken the
                    // request over, and this call still waits for it.
                    let same_scope = held
                        .scope
                        .as_ref()
                        .is_some_and(|bound| scope.same_session(&bound.to_call_scope()))
                        || self
                            .store
                            .is_held_in(&request.principal, key, scope)
                            .map_err(|_| Denial::StoreFailure)?;
                    if !held.holds_args(&request.args)
                        || held.connection_id != request.connection_id
                        || held.action != request.action
                        || !same_scope
                        || !self
                            .store
                            .consent_request_context_matches(&held, &request)
                            .map_err(|_| Denial::StoreFailure)?
                    {
                        return Err(self.audited_refusal(
                            &request,
                            Denial::Policy(PolicyDenial::CallKeyReused),
                        ));
                    }
                    keyed_id = Some(held.request_id);
                }
            }
            if request.has_consent_scope() {
                let held = self
                    .store
                    .matching_consent_request(&request, self.now_ms())
                    .map_err(|_| Denial::StoreFailure)?;
                // Sending the same read again does no harm, so a card that has
                // had its use must not refuse it for the rest of the session.
                // A write keeps that refusal, and so does a repeat under the
                // held request's own key: that is the same call, not a new one.
                let finished_read = match &held {
                    Some(held) if keyed_id.as_ref() != Some(&held.request_id) => {
                        self.finished_read_card(held)?
                    }
                    _ => false,
                };
                let held = held.filter(|held| {
                    !(finished_read && RequestStatus::of(&held.status) == RequestStatus::Consumed)
                });
                if let Some(held) = held {
                    self.check_mail_for_call(&request, &held.principal, Some(&held.request_id))
                        .map_err(|denial| self.audited_refusal(&request, denial))?;
                    if request
                        .expected_schema_hash
                        .as_deref()
                        .is_some_and(|pin| pin != held.schema_hash)
                    {
                        return Err(self.audited_refusal(
                            &request,
                            Denial::Catalog(CatalogDenial::SchemaMismatch),
                        ));
                    }
                    let id = held.elicitation_id.as_deref().ok_or(Denial::StoreFailure)?;
                    match self.read_card(cards, &held, scope, id) {
                        // The approval lapsed, so this is a new call. A lapsed
                        // row can hide that the person declined, which only
                        // the card says; that answer still stands.
                        Ok(record) if finished_read && !crate::consent_card::declined(&record) => {}
                        Ok(record) => {
                            if RequestStatus::of(&held.status) == RequestStatus::Consumed {
                                return Err(self.audited_refusal(
                                    &request,
                                    Denial::Policy(PolicyDenial::ApprovalConsumed),
                                ));
                            }
                            if let Some(key) = request.call_key.as_deref() {
                                if !self
                                    .store
                                    .remember_consent_call_key(&held, key)
                                    .map_err(|_| Denial::StoreFailure)?
                                {
                                    return Err(self.audited_refusal(
                                        &request,
                                        Denial::Policy(PolicyDenial::CallKeyReused),
                                    ));
                                }
                            }
                            let held = self.take_over(held, &request)?;
                            if record["state"] == "pending" {
                                let program = request.program_call();
                                return self.join_open_card(cards, held, program, scope, deadline);
                            }
                            return self.finish_consent_until(held, scope, record, deadline);
                        }
                        // The card isn't needed any more once its yes is
                        // written down.
                        Err(_) if self.has_recorded_yes(&held) => {
                            let held = self.take_over(held, &request)?;
                            return self.send_recorded_yes(held);
                        }
                        // Approvals says "not owner" for a card that it has
                        // forgotten altogether, for example after it went back to
                        // an older database. The call then gets a new card.
                        Err(crate::consent_card::ElicitationCallError::Refused {
                            code, ..
                        }) if matches!(
                            code.as_str(),
                            "elicitation_not_found" | "elicitation_not_owner"
                        ) =>
                        {
                            // Nobody can answer the old one any more. If the
                            // new card belongs to the same request, filing it
                            // takes this back.
                            self.leave_question(&held);
                        }
                        Err(_) if self.is_out_of_reach(cards, &held, scope) => {
                            self.leave_question(&held);
                        }
                        Err(error) => {
                            return Err(self.audited_refusal(
                                &request,
                                self.consent_route_denial(&request.action, &error),
                            ))
                        }
                    }
                }
            }
        }
        let scope = request.scope.clone();
        let program = request.program_call();
        let confirmed = self
            .consent_cards
            .as_ref()
            .and_then(|_| request.after_service_asks());
        match self.authorize(request) {
            Ok(reservation) => {
                let outcome = self.dispatch_checked(&reservation);
                // The service wants a confirmation the person has not given,
                // and nothing ran there. Make the call once more as one that
                // asks first. Starting over, instead of only authorizing
                // again, also joins a card that an identical call filed while
                // this one was at the service.
                match confirmed {
                    Some(confirmed)
                        if reservation.vendor_approval.event()
                            == Some(crate::transport::VendorApprovalEvent::NeedsConsent) =>
                    {
                        self.invoke_held(confirmed, deadline)
                    }
                    _ => Ok(outcome),
                }
            }
            Err(Denial::ActionRequestCreated { request_id }) => {
                let stored = self
                    .store
                    .action_request_by_id(&request_id)
                    .map_err(|_| Denial::StoreFailure)?
                    .ok_or(Denial::StoreFailure)?;
                // The tool can have changed while the card was being filed,
                // before the store knew which card to close.
                if RequestStatus::of(&stored.status) == RequestStatus::Cancelled {
                    if let Some(denial) = self.refuse_withdrawn_request(&stored) {
                        self.withdraw_consent_card(&stored);
                        return Err(denial);
                    }
                }
                if stored.elicitation_id.is_none() {
                    self.audit_approval_resolution(
                        &stored,
                        &stored.requester,
                        "consent_unavailable",
                    );
                    return Err(Denial::ConsentUnavailable {
                        action: stored.action,
                    });
                }
                let (Some(cards), Some(scope)) = (&self.consent_cards, scope) else {
                    self.audit_approval_resolution(
                        &stored,
                        &stored.requester,
                        "consent_unavailable",
                    );
                    return Err(Denial::ConsentUnavailable {
                        action: stored.action,
                    });
                };
                self.wait_or_keep(cards, stored, program, &scope, deadline)
            }
            Err(denial) => Err(denial),
        }
    }
}

struct DecisionAuthorization {
    decision_id: String,
    grant_hash: String,
    intent_id: String,
}

/// What a governed call presents to a vendor, as decided by the reviewed
/// manifest. `Waived` is reachable only from `credential_material`.
enum CredentialMaterial {
    GithubApp,
    /// The vendor's reviewed manifest declares it needs no credential at all,
    /// so the call goes out anonymously.
    Waived,
    /// Stored authority to resolve into the vendor secret.
    Bound(crate::credentials::ConnectionCredentialBinding),
}

/// Read by dispatch before it claims a reservation; see
/// `prepare_dispatch_credential`.
struct PreparedCredential {
    connection: ConnectionRecord,
    material: CredentialMaterial,
    /// The secret for `CredentialMaterial::Bound`, fetched from the vault;
    /// `None` for the other kinds.
    vault_credential: Option<ResolvedCredential>,
}

/// Keep the catalog's reviewed title, or turn an untitled action key into a
/// readable label without changing the action name used for authorization.
pub fn action_label<'a>(action: &'a CatalogAction, fallback: &'a str) -> Cow<'a, str> {
    if let Some(title) = crate::text::short_title(action.title.as_deref()) {
        return Cow::Borrowed(title);
    }
    Cow::Owned(name_in_words(fallback))
}

/// An action's name as words: `create_alert_rule` is "Create alert rule".
pub fn name_in_words(name: &str) -> String {
    let words = name.replace(['_', '.'], " ");
    let mut chars = words.chars();
    chars
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .chain(chars)
        .collect()
}

fn connection_fingerprint(connection_id: &str) -> String {
    fingerprint(connection_id.as_bytes())
}

/// The fingerprint an audit row carries for a call that presented no
/// credential. It is derived from the reserved `"none"` ref role rather than
/// from any secret, so it cannot collide with the fingerprint of a real
/// handle and a reader can tell an anonymous call from a credentialed one.
fn anonymous_credential_fingerprint() -> String {
    fingerprint(crate::storage::NO_CREDENTIAL_REF_ROLE.as_bytes())
}

fn outcome_from_transport(response: &TransportResponse) -> TransportOutcome {
    if response.response.is_some() {
        return TransportOutcome::Completed {
            response: response.response.clone(),
        };
    }
    match response.transmission {
        TransmissionState::OutcomeUnknown => TransportOutcome::OutcomeUnknown,
        TransmissionState::NotSent => TransportOutcome::NotSent {
            code: response
                .error_code
                .clone()
                .unwrap_or_else(|| "not_sent".to_string()),
            message: response
                .error_message
                .clone()
                .unwrap_or_else(|| "request was not sent".to_string()),
        },
        TransmissionState::Sent => TransportOutcome::VendorFailed {
            code: response
                .error_code
                .clone()
                .unwrap_or_else(|| "vendor_error".to_string()),
            message: response
                .error_message
                .clone()
                .unwrap_or_else(|| crate::transport::OPERATOR_DIAGNOSTIC_MESSAGE.to_string()),
        },
    }
}

pub(crate) fn connection_denial(connection: &ConnectionRecord) -> Option<ConnectionDenial> {
    match connection.status.as_str() {
        "active" | "degraded" => {
            let healthy_enough = connection
                .health_state
                .get("healthy_enough")
                .or_else(|| connection.health_state.get("healthy"))
                .and_then(Value::as_bool);
            if healthy_enough == Some(false) {
                Some(ConnectionDenial::Unhealthy)
            } else {
                None
            }
        }
        "pending" => Some(ConnectionDenial::Pending),
        "revoked" => Some(ConnectionDenial::Revoked),
        // Every other status is refused as disabled. Among them is
        // `auth_required`, which a plugin has until the person signs in, and a
        // GitHub key's connection until the key is replaced. A plugin's call
        // gets a refusal of its own for it (`connection_refusal`); a search
        // takes another provider and doesn't need one.
        _ => Some(ConnectionDenial::Disabled),
    }
}

/// The first top-level argument, in sorted order, that the action's pinned
/// schema does not declare, or `None` when every argument is declared or the
/// schema does not close its top level.
///
/// Declared means a key of the schema's top-level `properties` object. Only the
/// top level is checked: a declared object argument's own keys are the
/// vendor's schema to validate, and the REST transport places whole top-level
/// arguments, so the top level is where an unreviewed field would reach the
/// vendor.
///
/// A schema is treated as OPEN, and nothing is refused, when it has no
/// `properties` object, when `additionalProperties` is `true` or a schema
/// object, or when it declares `patternProperties`: each of those states that
/// keys beyond the listed ones are part of what was reviewed. An absent
/// `additionalProperties` does not open the schema, because vendor tool schemas
/// routinely omit it while listing every argument they take.
///
/// The open case exists for rows pinned to the placeholder
/// `{"type":"object","additionalProperties":true}`: MCP actions before their
/// first discovery, and REST handle connections seeded before the manifest's
/// `http.args_schema` was pinned at seed time. Startup re-seeding leaves an
/// existing row alone and a handle connection is never refreshed by discovery,
/// so the boot ingest moves an active handle row off the placeholder with
/// `PlexusStore::pin_handle_placeholder_schemas`. A handle row stays open only
/// when its reviewed manifest offers no `http.args_schema`, which the boot logs
/// as a catalog gap. No other governed path relies on an open schema.
fn undeclared_argument(schema: &Value, args: &Value) -> Option<String> {
    if !args.is_object() && !args.is_null() {
        return Some("<arguments must be an object or null>".into());
    }
    let schema = schema.as_object()?;
    let properties = schema.get("properties")?.as_object()?;
    if schema
        .get("additionalProperties")
        .is_some_and(|additional| additional != &Value::Bool(false))
        || schema.contains_key("patternProperties")
    {
        return None;
    }
    args.as_object()?
        .keys()
        .filter(|key| !properties.contains_key(key.as_str()))
        .min()
        .cloned()
}

fn catalog_denial(
    action: &CatalogAction,
    expected_schema_hash: Option<&str>,
) -> Option<CatalogDenial> {
    match action.status.as_str() {
        "active" => {
            if expected_schema_hash.is_some_and(|expected| expected != action.schema_hash) {
                Some(CatalogDenial::SchemaMismatch)
            } else {
                None
            }
        }
        "quarantined" => Some(CatalogDenial::Quarantined),
        "disabled" => Some(CatalogDenial::Disabled),
        _ => Some(CatalogDenial::NotFound),
    }
}

/// Compute the severity used for authorization and federated catalog discovery.
pub fn effective_severity(
    action: &CatalogAction,
    app_key: &str,
    store: &PlexusStore,
) -> Result<Severity, cortexkit_store::StoreError> {
    // Missing or unknown reviewed tiers use the strongest severity. Actual
    // store read failures still propagate; they are not a severity decision.
    let tier_floor = store
        .parsed_manifest(crate::storage::CATALOG_PRINCIPAL, app_key)?
        .and_then(Result::ok)
        .map(|manifest| manifest.tier)
        .unwrap_or(Tier::S4);
    let tier_sev = match tier_floor {
        Tier::S1 => Severity::S1,
        Tier::S2 => Severity::S2,
        Tier::S3 => Severity::S3,
        Tier::S4 => Severity::S4,
    };
    Ok(action_severity(&action.risk, tier_sev))
}

/// The severity of one action: its risk's own severity, raised by its app's
/// tier. The one rule shared by authorization and by catalog freshness, so the
/// two never judge the same action differently.
pub(crate) fn action_severity(risk: &str, tier: Severity) -> Severity {
    let Some(risk) = known_risk(risk) else {
        return Severity::S4;
    };
    let base = match risk {
        Risk::Read => Severity::S1,
        Risk::Destructive => Severity::S3,
        Risk::Write => Severity::S2,
    };
    // Writes/destructive take the full tier floor (S3/S4 → decision plane).
    // Reads use a floor-min of S2: elevated tiers raise reads to S2, not to S3+.
    // So Notion search, a read on an elevated-tier provider, is S2, and a read
    // on an S4 provider like Stripe is still S2, not S4; writes take the full
    // tier.
    if risk != Risk::Read {
        base.max(tier)
    } else {
        base.max(tier.min(Severity::S2))
    }
}

fn resource_denial_with_repositories(
    connection: &ConnectionRecord,
    action: &CatalogAction,
    args: &Value,
    repositories: Option<&[String]>,
) -> Option<ResourceDenial> {
    if connection.app_key == "github_rest" && action.name == "github.issue.search" {
        if let Some(repositories) = repositories {
            if repositories.is_empty() {
                return Some(ResourceDenial::MissingRequiredFilter("repositories".into()));
            }
            for repository in repositories {
                let Some((owner, repo)) = repository.split_once('/').filter(|(owner, repo)| {
                    !owner.is_empty() && !repo.is_empty() && !repo.contains('/')
                }) else {
                    return Some(ResourceDenial::ValueNotAllowed("repositories".into()));
                };
                let mut checked = args.clone();
                let Some(object) = checked.as_object_mut() else {
                    return Some(ResourceDenial::MissingRequiredFilter("repositories".into()));
                };
                object.insert("owner".into(), Value::String(owner.into()));
                object.insert("repo".into(), Value::String(repo.into()));
                if let Some(denial) = resource_denial(connection, action, &checked) {
                    return Some(denial);
                }
            }
            return None;
        }
    }
    resource_denial(connection, action, args)
}

fn resource_denial(
    connection: &ConnectionRecord,
    action: &CatalogAction,
    args: &Value,
) -> Option<ResourceDenial> {
    let filters = &connection.resource_filters;
    let required = filter_keys(filters, "required");
    let write_enabling = filter_keys(filters, "write_enabling");
    // A missing argument must not let vendor defaults escape an allowlist.
    // Dot-delimited paths use the same convention as manifest filter keys.
    // `required` names the resource every call must target, so it binds reads
    // as well as writes; `write_enabling` keys gate writes only.
    let write = is_write(&action.risk);
    // The catalog policy gate still requires consent for server-listed writes
    // without a write-enabling filter. Keep any explicitly configured filters.
    if write && write_enabling.is_empty() && action.tool_label.is_none() {
        return Some(ResourceDenial::WriteFiltersAbsent);
    }
    let enabling: &[&str] = if write { &write_enabling } else { &[] };
    for key in required.iter().chain(enabling.iter()) {
        let Some(value) = resource_path(args, key) else {
            return Some(ResourceDenial::MissingRequiredFilter((*key).to_string()));
        };
        if value.is_null() || (value.as_str() == Some("")) {
            return Some(ResourceDenial::MissingRequiredFilter((*key).to_string()));
        }
    }
    if let Some(values) = filter_values(filters) {
        for (key, allowed) in values {
            if let Some(actual) = resource_path(args, key) {
                let matches = |candidate: &Value| {
                    filter_value_matches(&connection.app_key, key, candidate, actual)
                };
                if !allowed_values(allowed).iter().any(matches) {
                    return Some(ResourceDenial::ValueNotAllowed(key.clone()));
                }
            } else {
                return Some(ResourceDenial::MissingRequiredFilter(key.clone()));
            }
        }
    }
    None
}

/// The argument names one list of a stored filter document holds.
fn filter_keys<'a>(filters: &'a Value, list: &str) -> Vec<&'a str> {
    filters
        .get(list)
        .and_then(Value::as_array)
        .map(|values| values.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn filter_values(filters: &Value) -> Option<&serde_json::Map<String, Value>> {
    filters.get("values").and_then(Value::as_object)
}

/// A filter holds one allowed value or a list of them.
fn allowed_values(allowed: &Value) -> &[Value] {
    allowed
        .as_array()
        .map_or(std::slice::from_ref(allowed), Vec::as_slice)
}

/// Whether `requested` filters let any call through that [`resource_denial`]
/// refuses under `current` ones. It compares restriction by restriction, so a
/// document that drops one restriction counts as wider even if another one it
/// adds would refuse the same calls.
///
/// `server_tools` says whether the connection has tools its own server lists.
/// Their writes run without any write-enabling key, so for them an emptied
/// `write_enabling` list drops a restriction instead of switching writes off.
pub(crate) fn resource_filters_widen(
    app_key: &str,
    current: &Value,
    requested: &Value,
    server_tools: bool,
) -> bool {
    let drops_key = |list: &str| {
        let kept = filter_keys(requested, list);
        filter_keys(current, list)
            .iter()
            .any(|key| !kept.contains(key))
    };
    let writes_widen = match (
        filter_keys(current, "write_enabling").is_empty(),
        filter_keys(requested, "write_enabling").is_empty(),
    ) {
        (true, still_off) => !still_off,
        (false, true) => server_tools,
        (false, false) => drops_key("write_enabling"),
    };
    let values_widen = filter_values(current).is_some_and(|current| {
        current.iter().any(|(key, current)| {
            let Some(requested) = filter_values(requested).and_then(|values| values.get(key))
            else {
                return true;
            };
            allowed_values(requested).iter().any(|value| {
                !allowed_values(current)
                    .iter()
                    .any(|allowed| filter_value_matches(app_key, key, allowed, value))
            })
        })
    });
    drops_key("required") || writes_widen || values_widen
}

fn resource_path<'a>(args: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(args, |value, key| value.get(key))
}

/// Why a request that is no longer open cannot be approved.
fn undecidable_reason(request: &ActionRequestRecord) -> PolicyDenial {
    match RequestStatus::of(&request.status) {
        RequestStatus::Consumed => PolicyDenial::ApprovalConsumed,
        RequestStatus::Approved | RequestStatus::Denied => PolicyDenial::ApprovalAlreadyDecided,
        RequestStatus::Cancelled => PolicyDenial::ApprovalWithdrawn,
        _ => PolicyDenial::ApprovalExpired,
    }
}

/// Whether an argument value equals one allowed by a connection's filter.
/// GitHub owner and repository names are case-insensitive, and the GitHub
/// connections store them lowercase, so `Org/Repo` must match `org/repo`
/// there; every other filter value must match exactly.
pub(crate) fn filter_value_matches(
    app_key: &str,
    key: &str,
    allowed: &Value,
    actual: &Value,
) -> bool {
    let github_name = app_key.starts_with("github") && matches!(key, "owner" | "repo");
    match (allowed, actual) {
        (Value::String(allowed), Value::String(actual)) if github_name => {
            allowed.eq_ignore_ascii_case(actual)
        }
        _ => allowed == actual,
    }
}

fn credential_denial(error: &CredentialError) -> Denial {
    Denial::Credential(match error {
        CredentialError::Permanent(reason) => CredentialDenial::Permanent(*reason),
        CredentialError::AuthRequired => CredentialDenial::AuthRequired,
        CredentialError::Transient(reason) => CredentialDenial::Transient(*reason),
    })
}

fn gate_for_denial(denial: &Denial) -> &'static str {
    match denial {
        Denial::AfterSavedEmailRule { denial, .. } => gate_for_denial(denial),
        Denial::Resolver(_) => "resolver",
        Denial::BotActionRequiresFacade => "catalog",
        Denial::OwnershipProofMissing => "facade",
        Denial::CredentialMaterialForbidden => "credential",
        Denial::Connection(_) | Denial::PluginToolUnavailable => "connection",
        // An undeclared argument is judged against the schema pinned on the
        // catalog row, so it is audited as a catalog gate refusal.
        Denial::Catalog(_)
        | Denial::ArgumentUndeclared { .. }
        | Denial::EmailArgumentUnsupported { .. }
        | Denial::EmailArgumentMisleading { .. }
        | Denial::ActionUnavailable { .. } => "catalog",
        Denial::EmailSenderUnverified => "credential",
        Denial::EmailSendCardRequired => "policy",
        Denial::RecipientArgumentInvalid { .. } => "recipients",
        Denial::ApprovalPreviewTooLong { .. } => "policy",
        Denial::Grant(_)
        | Denial::GrantRefusal(_)
        | Denial::PluginAgentGrantAbsent(_)
        | Denial::PluginAccessNotCheckedYet { .. }
        | Denial::AgentScopeRequired => "grant",
        Denial::Policy(_)
        | Denial::ActionRequestCreated { .. }
        | Denial::AccessPending { .. }
        | Denial::ConsentRefused { .. }
        | Denial::FederatedConsentDenied
        | Denial::FederatedPairingEnded
        | Denial::FederatedLivenessUnavailable
        | Denial::ConsentUnavailable { .. } => "policy",
        Denial::Severity(_) | Denial::NeedsDecisionPlane(_) => "severity",
        Denial::ResourceFilter(_) => "resource_filter",
        Denial::Credential(_) => "credential",
        Denial::GithubWatchNotHeld { .. } => "github_watch",
        Denial::RequestDeadlineExceeded => "request_deadline",
        Denial::AgentMove(_) | Denial::AgentResidenceUnavailable => "agent_residence",
        Denial::StoreFailure => "store",
        Denial::LimitedToAssignedMail | Denial::MailLimitsUnknown => "mail_limit",
    }
}

fn is_write(risk: &str) -> bool {
    known_risk(risk) != Some(Risk::Read)
}

fn risk_within_ceiling(risk: &str, ceiling: &str) -> bool {
    let (Some(risk), Some(ceiling)) = (known_risk(risk), known_risk(ceiling)) else {
        return false;
    };
    let rank = |risk| match risk {
        Risk::Read => 1,
        Risk::Write => 2,
        Risk::Destructive => 3,
    };
    rank(risk) <= rank(ceiling)
}

fn known_risk(risk: &str) -> Option<Risk> {
    match risk {
        "read" => Some(Risk::Read),
        "write" => Some(Risk::Write),
        "destructive" => Some(Risk::Destructive),
        _ => None,
    }
}

fn parse_risk(risk: &str) -> Risk {
    known_risk(risk).unwrap_or(Risk::Destructive)
}

fn risk_str(risk: Risk) -> &'static str {
    match risk {
        Risk::Read => "read",
        Risk::Write => "write",
        Risk::Destructive => "destructive",
    }
}

fn new_request_id() -> String {
    crate::storage::new_id("req")
}

#[cfg(test)]
#[path = "governance_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "governance_federated_tests.rs"]
mod federated_invoke_tests;

#[path = "governance_federated.rs"]
mod federated_invoke;

#[path = "governance_federated_cards.rs"]
mod federated_cards;
