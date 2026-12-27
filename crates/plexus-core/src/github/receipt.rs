//! Durable, nonce-keyed progress for ordered GitHub write effects.
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effect {
    pub effect: String,
    pub dispatch_attempted_at: Option<i64>,
    pub request_id: Option<String>,
    pub outcome: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_deletion: Option<CommentDeletion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentDeletion {
    pub first_attempt_at: i64,
    pub comment: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub agent_id: String,
    pub request_nonce: String,
    pub request_fingerprint: String,
    pub state: String,
    pub claim_owner: Option<String>,
    pub claim_lease_expires_at: Option<i64>,
    pub authority_baseline: Value,
    pub effects: Vec<Effect>,
    pub action_request_id: Option<String>,
    pub outcome: Option<Value>,
    pub refusal_code: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Receipt {
    pub(crate) fn saved_comment(&self) -> Option<&Value> {
        self.effects
            .iter()
            .find_map(|effect| Some(&effect.comment_deletion.as_ref()?.comment))
    }

    pub(crate) fn plan(&self) -> Result<WritePlan, &'static str> {
        match self.authority_baseline.get("write_plan") {
            None => Ok(WritePlan::Original),
            Some(value) if value == WritePlan::ISSUE_LABEL => Ok(WritePlan::IssueLabel),
            Some(_) => Err("store_failure"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WritePlan {
    Original,
    IssueLabel,
}

impl WritePlan {
    pub(crate) const ISSUE_LABEL: &str = "issue_label";

    pub(crate) fn pin_issue_label(baseline: &mut Value) {
        baseline["write_plan"] = Value::from(Self::ISSUE_LABEL);
    }
}

pub(crate) const DELETION_LIMIT_REACHED: &str = "deletion_limit_reached";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    MoveBlocked(crate::storage::github_store::agent_move::BotMoveGate),
    Owned(Receipt),
    InFlight,
    PayloadMismatch,
    Replay(Receipt),
    Unknown(Receipt),
    PendingApproval(Receipt),
}

/// How long a claim on a nonce is held when the caller does not ask for a
/// different lease.
pub const DEFAULT_CLAIM_LEASE_SECONDS: i64 = 120;
/// The GitHub request shim may retry a nonce up to 20 seconds after the first
/// write. A lease is never shorter than this 60-second floor and never ends
/// sooner than 60 seconds after the nonce's first claim, so another owner
/// cannot take over while those retries are active.
pub const MIN_CLAIM_LEASE_SECONDS: i64 = 60;
pub const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub fn lease_expires_at(first_claim_ms: i64, now_ms: i64, seconds: i64) -> i64 {
    now_ms
        .saturating_add(seconds.max(MIN_CLAIM_LEASE_SECONDS).saturating_mul(1000))
        .max(first_claim_ms.saturating_add(MIN_CLAIM_LEASE_SECONDS * 1000))
}

/// Uncertain effects cannot be retried without a read-back reconciliation.
pub fn has_uncertain_effect(receipt: &Receipt) -> bool {
    receipt
        .effects
        .iter()
        .any(|effect| effect.dispatch_attempted_at.is_some() && effect.outcome.is_none())
}
