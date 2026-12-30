//! Principal-scoped, bounded view of governed connector decisions.

use super::{PlexusStore, CATALOG_PRINCIPAL};
use crate::manifest::ActionWords;
use crate::permissions::action_short_title;
use crate::text::{bounded_label, prefix_within_chars};
use cortexkit_store::StoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const ENTRY_BYTES: usize = 16 * 1024;
const PAGE_BYTES: usize = 60 * 1024;
const LABEL_CHARS: usize = 200;
const TARGET_CHARS: usize = 254;
const TARGET_LIMIT: usize = 20;

// Match decision gates, not the action name or arguments. Authorization is
// also used by background and diagnostic tools, which journal a separate gate.
/// How far after its decision row a call's dispatch row may be written: the
/// 60-second reservation plus the longest transport timeout, with room to spare.
const DISPATCH_WINDOW_MS: i64 = 10 * 60 * 1000;
/// Allows for a clock that was set back a little between the two writes.
const DISPATCH_SKEW_MS: i64 = 60 * 1000;

const INVOKE_GATES: &[&str] = &[
    "resolver",
    "connection",
    "catalog",
    "recipients",
    "grant",
    "policy",
    "severity",
    "resource_filter",
    "credential",
    "github_watch",
    "request_deadline",
    // Rows written by older builds name this gate for both of the above.
    "connector_home",
    "store",
];

#[derive(Default)]
pub struct InvokeAuditFilter<'a> {
    pub connection_id: Option<&'a str>,
    pub agent_id: Option<&'a str>,
    pub cursor: Option<i64>,
    pub limit: Option<usize>,
}

/// A pairing is identified by both its peer fingerprint and pairing ID.
pub type AuditPairingKey = (String, String);

#[derive(Default)]
pub struct InvokeAuditNames {
    pub agents: BTreeMap<String, String>,
    pub pairings: BTreeMap<AuditPairingKey, String>,
}

#[derive(Debug, Serialize)]
pub struct InvokeAuditPage {
    pub entries: Vec<InvokeAuditEntry>,
    pub next_cursor: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct InvokeAuditEntry {
    pub journal_id: i64,
    pub ts: i64,
    pub holder: AuditHolder,
    pub holder_name: String,
    pub connection_label: String,
    pub action_label: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub words: Option<ActionWords>,
    pub verdict_code: &'static str,
    pub verdict: &'static str,
    pub reason_code: String,
    pub reason: String,
    pub targets: Vec<AuditTarget>,
    #[serde(skip_serializing_if = "is_zero")]
    pub targets_omitted: usize,
    pub rule_id: Option<String>,
    pub card_ref: Option<String>,
    pub request_id: Option<String>,
    pub outcome_code: Option<String>,
    pub outcome: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditHolder {
    Agent { agent_id: String },
    Module,
    Paired,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditTarget {
    pub kind: String,
    pub value: String,
    pub rule_id: Option<String>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

enum Holder {
    Agent(String),
    Module,
    Paired(Option<AuditPairingKey>),
}

struct AuditCandidate {
    entry: InvokeAuditEntry,
    holder: Holder,
}

/// An owned batch lets the route look up names without holding a store reader
/// open. The same candidates are used to size and render the reply.
pub struct InvokeAuditRows {
    candidates: Vec<AuditCandidate>,
    more: bool,
}

/// One page of invoke decisions, newest first. Parameters: ?1 owner, ?2
/// connection filter, ?3 Fonso filter, ?4 exclusive upper `journal_id`, ?5
/// catalog principal, ?6 row count, then one per entry of `INVOKE_GATES`.
///
/// A filter is an equality of its own rather than `?2 IS NULL OR`, so that each
/// form walks its own index backwards and stops at the page's last row
/// (`idx_audit_decisions`, `idx_audit_connection_decisions`,
/// `idx_audit_agent_decisions`). With both filters the Fonso's index is named,
/// because one Fonso has far fewer decisions than a connection that is polled.
fn invoke_audit_sql(one_connection: bool, one_agent: bool) -> String {
    let connection = if one_connection {
        "d.connection_id=?2"
    } else {
        "?2 IS NULL"
    };
    let (index, agent) = if one_agent {
        (
            "INDEXED BY idx_audit_agent_decisions",
            "d.agent_id=?3 AND d.peer_fingerprint IS NULL AND d.pairing_id IS NULL",
        )
    } else {
        ("", "?3 IS NULL")
    };
    let gates = (7..7 + INVOKE_GATES.len())
        .map(|index| format!("?{index}"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "SELECT d.journal_id, d.ts, d.agent_id, d.peer_fingerprint, d.pairing_id,
                d.connection_id, c.app_key,
                CASE WHEN json_valid(m.manifest_json) THEN json_extract(m.manifest_json,'$.name') END,
                d.action, a.title, d.decision, d.reason_code, d.args_redaction_summary,
                COALESCE(rule.rule_id,d.rule_id), COALESCE(d.card_ref,card.card_ref),
                d.held_request_id,
                -- request_id has no index, so each lookup seeks the dispatch row by
                -- owner and time. A direct call dispatches within its reservation
                -- and transport timeout. A held request's outcome is copied to
                -- settled_outcome when its dispatch row is written; only requests
                -- settled before that copy existed search forward from the decision.
                COALESCE(held.settled_outcome, CASE
                    WHEN d.held_request_id IS NOT NULL AND held.claimed_request_id IS NOT NULL THEN (
                    SELECT sent.outcome FROM audit_journal sent INDEXED BY idx_audit_principal_ts
                    WHERE sent.principal=d.principal AND sent.ts >= d.ts - {DISPATCH_SKEW_MS}
                      AND sent.gate='dispatch' AND sent.outcome IS NOT NULL
                      AND sent.request_id=held.claimed_request_id
                    ORDER BY sent.journal_id LIMIT 1)
                    WHEN d.held_request_id IS NULL AND d.decision='allow'
                     AND d.card_ref IS NULL AND d.request_id IS NOT NULL THEN (
                    SELECT sent.outcome FROM audit_journal sent INDEXED BY idx_audit_principal_ts
                    WHERE sent.principal=d.principal
                      AND sent.ts BETWEEN d.ts - {DISPATCH_SKEW_MS} AND d.ts + {DISPATCH_WINDOW_MS}
                      AND sent.gate='dispatch' AND sent.outcome IS NOT NULL
                      AND sent.request_id=d.request_id
                    ORDER BY sent.journal_id LIMIT 1) END), m.manifest_json,
                COALESCE(held.status, card.state)
         FROM audit_journal d {index}
         LEFT JOIN action_requests held ON held.principal=d.principal AND held.request_id=d.held_request_id
         LEFT JOIN federated_card_records card ON card.owner_principal=d.principal AND card.id=d.held_request_id
         LEFT JOIN target_rules rule ON rule.owner=d.principal AND rule.rule_id=d.rule_id
         LEFT JOIN connections c ON c.principal=d.principal AND c.connection_id=d.connection_id
         LEFT JOIN app_manifests m ON m.principal=?5 AND m.key=c.app_key
         LEFT JOIN catalog_actions a ON a.principal=d.principal AND a.connection_id=d.connection_id AND a.name=d.action
         WHERE d.principal=?1 AND {connection}
           AND {agent}
           AND d.journal_id < ?4 AND d.outcome IS NULL
           AND d.gate IN ({gates})
           -- An answered call has a row for the question and one for the sending.
           -- The first says it all, so the second is left out.
           AND NOT (d.decision='allow' AND d.request_id IS NOT NULL AND EXISTS (
                SELECT 1 FROM action_requests asked INDEXED BY idx_action_requests_claimed_request
                WHERE asked.principal=d.principal AND asked.claimed_request_id=d.request_id))
           -- The same for a question that ended without a yes: its end has a row of its own,
           -- which carries the ID of the question's request.
           AND NOT (d.reason_code IN ('consent_denied','consent_expired','consent_withdrawn','consent_outdated')
                AND d.held_request_id IS NULL AND EXISTS (
                SELECT 1 FROM action_requests ended
                WHERE ended.principal=d.principal AND ended.request_id=d.request_id))
           -- Without its request nobody knows how a question ended, only that it did.
           AND NOT (d.held_request_id IS NOT NULL AND held.request_id IS NULL AND card.id IS NULL
                AND d.reason_code IN ('action_request_created','access_pending'))
         ORDER BY d.journal_id DESC LIMIT ?6"
    )
}

impl PlexusStore {
    pub fn invoke_audit_rows(
        &self,
        principal: &str,
        filter: InvokeAuditFilter<'_>,
    ) -> Result<InvokeAuditRows, StoreError> {
        let limit = filter.limit.unwrap_or(50).clamp(1, 100);
        let mut candidates: Vec<_> = self.inner.with_read(|conn| {
            let mut query = conn.prepare(&invoke_audit_sql(
                filter.connection_id.is_some(),
                filter.agent_id.is_some(),
            ))?;
            let before = filter.cursor.unwrap_or(i64::MAX);
            let count = (limit + 1) as i64;
            let params: [&dyn rusqlite::ToSql; 6] = [
                &principal,
                &filter.connection_id,
                &filter.agent_id,
                &before,
                &CATALOG_PRINCIPAL,
                &count,
            ];
            let rows = query.query_map(
                rusqlite::params_from_iter(
                    params
                        .into_iter()
                        .chain(INVOKE_GATES.iter().map(|gate| gate as &dyn rusqlite::ToSql)),
                ),
                candidate_from_row,
            )?;
            rows.collect()
        })?;
        let more = candidates.len() > limit;
        if more {
            candidates.pop();
        }
        Ok(InvokeAuditRows { candidates, more })
    }
}

fn candidate_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditCandidate> {
    let agent: Option<String> = row.get(2)?;
    let peer: Option<String> = row.get(3)?;
    let pairing: Option<String> = row.get(4)?;
    let holder = if peer.is_some() || pairing.is_some() {
        Holder::Paired(peer.zip(pairing))
    } else {
        agent.map_or(Holder::Module, Holder::Agent)
    };
    let public_holder = match &holder {
        Holder::Agent(id) => AuditHolder::Agent {
            agent_id: cut(id, LABEL_CHARS),
        },
        Holder::Module => AuditHolder::Module,
        Holder::Paired(_) => AuditHolder::Paired,
    };
    let connection: Option<String> = row.get(5)?;
    let app: Option<String> = row.get(6)?;
    let manifest_name: Option<String> = row.get(7)?;
    let action: Option<String> = row.get(8)?;
    let title: Option<String> = row.get(9)?;
    let manifest: Option<String> = row.get(17)?;
    let words = action_words(manifest.as_deref(), action.as_deref());
    let action_label = label(
        crate::text::short_title(title.as_deref()),
        action.as_deref(),
        "Unknown action",
    );
    // The short per-action title shares the Permissions verb phrase: the
    // manifest wording without its destination, or the catalog title.
    let short_title = action_short_title(
        action.as_deref().unwrap_or(""),
        &action_label,
        words.as_ref().map(|words| words.to.as_str()),
    );
    let decision: String = row.get(10)?;
    let mut code: String = row.get(11)?;
    let summary: Option<String> = row.get(12)?;
    let request_id: Option<String> = row.get(15)?;
    let outcome_code = bound_id(row.get(16)?);
    let (verdict_code, verdict) = match (decision.as_str(), request_id.is_some(), code.as_str()) {
        ("allow", _, _) => ("allowed", "Allowed"),
        (_, true, "action_request_created" | "access_pending") => {
            let answer: Option<String> = row.get(18)?;
            match answer.as_deref().and_then(answered) {
                Some((verdict, answer)) => {
                    code = answer.into();
                    verdict
                }
                None => ("held", "Held for approval"),
            }
        }
        _ => ("refused", "Refused"),
    };
    let (targets, targets_omitted) = read_targets(summary.as_deref().unwrap_or_default());
    Ok(AuditCandidate {
        holder,
        entry: InvokeAuditEntry {
            journal_id: row.get(0)?,
            ts: row.get(1)?,
            holder: public_holder,
            holder_name: String::new(),
            connection_label: bounded(manifest_name.as_deref()).unwrap_or_else(|| {
                label(app.as_deref(), connection.as_deref(), "Unknown connection")
            }),
            action_label,
            title: short_title,
            words,
            verdict_code,
            verdict,
            reason_code: cut(&code, LABEL_CHARS),
            reason: reason(&code),
            targets,
            targets_omitted,
            rule_id: bound_id(row.get(13)?),
            card_ref: bound_id(row.get(14)?),
            request_id: bound_id(request_id),
            outcome: outcome_code
                .clone()
                .unwrap_or_else(|| "no outcome recorded".into()),
            outcome_code,
        },
    })
}

/// What the journal's "held" became, by the state of its request or of a paired
/// computer's card. The journal row itself never changes, so a call that was
/// answered long ago would otherwise still read as waiting.
fn answered(state: &str) -> Option<((&'static str, &'static str), &'static str)> {
    match state {
        "approved" | "consumed" => Some((("allowed", "Allowed"), "approved_by_person")),
        "denied" | "declined" => Some((("refused", "Refused"), "consent_denied")),
        "expired" => Some((("refused", "Refused"), "approval_expired")),
        "cancelled" | "withdrawn" => Some((("refused", "Refused"), "approval_withdrawn")),
        _ => None,
    }
}

fn action_words(manifest: Option<&str>, action: Option<&str>) -> Option<ActionWords> {
    #[derive(Deserialize)]
    struct Action {
        name: String,
        words: Option<ActionWords>,
    }

    #[derive(Deserialize)]
    struct Manifest {
        actions_baseline: Vec<Action>,
    }

    let action = action?;
    let words = serde_json::from_str::<Manifest>(manifest?)
        .ok()?
        .actions_baseline
        .into_iter()
        .find(|row| row.name == action)?
        .words?;
    Some(ActionWords {
        to: bounded_label(&words.to, LABEL_CHARS)?,
        does: bounded_label(&words.does, LABEL_CHARS)?,
    })
}

impl InvokeAuditRows {
    pub fn agent_ids(&self) -> BTreeSet<&str> {
        self.candidates
            .iter()
            .filter_map(|row| match &row.holder {
                Holder::Agent(id) => Some(id.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn pairing_keys(&self) -> BTreeSet<&AuditPairingKey> {
        self.candidates
            .iter()
            .filter_map(|row| match &row.holder {
                Holder::Paired(key) => key.as_ref(),
                _ => None,
            })
            .collect()
    }

    pub fn render(self, names: &InvokeAuditNames) -> InvokeAuditPage {
        // Reserve the largest possible cursor and every fixed envelope byte.
        // Count commas separately from the entries' own JSON bytes.
        let mut bytes = json_bytes(&InvokeAuditPage {
            entries: Vec::new(),
            next_cursor: Some(i64::MIN),
        });
        let mut more = self.more;
        let mut entries = Vec::new();
        for AuditCandidate { mut entry, holder } in self.candidates {
            entry.holder_name = match holder {
                Holder::Agent(id) => {
                    let holder = crate::storage::target_rules::RuleHolder::Agent(id.clone());
                    holder
                        .local_label(names.agents.get(&id).map(String::as_str))
                        .expect("local holder label")
                }
                Holder::Module => "calls made without a Fonso".into(),
                Holder::Paired(key) => bounded(
                    key.as_ref()
                        .and_then(|key| names.pairings.get(key))
                        .map(String::as_str),
                )
                .unwrap_or_else(|| "a paired computer".into()),
            };
            let size = entry.fit();
            let separator = usize::from(!entries.is_empty());
            if bytes + separator + size > PAGE_BYTES {
                more = true;
                break;
            }
            bytes += separator + size;
            entries.push(entry);
        }
        let next_cursor = entries.last().filter(|_| more).map(|row| row.journal_id);
        InvokeAuditPage {
            entries,
            next_cursor,
        }
    }
}

impl InvokeAuditEntry {
    fn fit(&mut self) -> usize {
        loop {
            let size = json_bytes(self);
            if size <= ENTRY_BYTES {
                return size;
            }
            // The bounded non-target fields together fit within ENTRY_BYTES.
            assert!(
                self.targets.pop().is_some(),
                "audit entry fields exceed their size bound"
            );
            self.targets_omitted = self.targets_omitted.saturating_add(1);
        }
    }
}

fn json_bytes(value: &impl Serialize) -> usize {
    serde_json::to_vec(value)
        .expect("audit projection serializes")
        .len()
}

fn cut(value: &str, chars: usize) -> String {
    prefix_within_chars(value, chars).0.to_owned()
}

fn bound_id(id: Option<String>) -> Option<String> {
    id.map(|id| cut(&id, LABEL_CHARS))
}

fn bounded(text: Option<&str>) -> Option<String> {
    text.and_then(|text| bounded_label(text, LABEL_CHARS))
}

fn label(preferred: Option<&str>, fallback: Option<&str>, unknown: &str) -> String {
    bounded(preferred)
        .or_else(|| bounded(fallback))
        .unwrap_or_else(|| unknown.into())
}

fn read_targets(summary: &str) -> (Vec<AuditTarget>, usize) {
    // The part after the array is not JSON. Use the decoder's offset so a
    // target containing brackets or the omission marker is still one value.
    let (mut targets, omitted) = if let Some((_, rest)) = summary.split_once(" targets:") {
        let mut array = serde_json::Deserializer::from_str(rest).into_iter::<Vec<AuditTarget>>();
        let Some(Ok(targets)) = array.next() else {
            return (Vec::new(), 0);
        };
        let omitted = rest[array.byte_offset()..]
            .strip_prefix(" targets_omitted:")
            .and_then(|count| count.parse::<usize>().ok())
            .unwrap_or_default();
        (targets, omitted)
    } else if let Some((_, rest)) = summary.split_once(" recipients:") {
        let values = serde_json::Deserializer::from_str(rest)
            .into_iter::<Vec<String>>()
            .next();
        let targets = values
            .and_then(Result::ok)
            .unwrap_or_default()
            .into_iter()
            .map(|value| AuditTarget {
                kind: "email".into(),
                value,
                rule_id: None,
            })
            .collect();
        (targets, 0)
    } else {
        (Vec::new(), 0)
    };
    targets.sort_by(|a, b| (&a.kind, &a.value).cmp(&(&b.kind, &b.value)));
    let omitted = omitted.saturating_add(targets.len().saturating_sub(TARGET_LIMIT));
    targets.truncate(TARGET_LIMIT);
    for target in &mut targets {
        target.kind = cut(&target.kind, LABEL_CHARS);
        target.value = cut(&target.value, TARGET_CHARS);
        target.rule_id = bound_id(target.rule_id.take());
    }
    (targets, omitted)
}

fn reason(code: &str) -> String {
    match code {
        "credential_resolved" => "The call passed the safety checks",
        "credential_resolved_ask_skipped_by_approvals.ask_first_writes" => {
            "Your settings allowed this call without asking"
        }
        "credential_resolved_by_approvals.remote_reads" => "Your settings allowed this paired read",
        "action_request_created" | "access_pending" => "Approval is required for this call",
        "approved_by_person" => "You allowed this call",
        "policy_blocked" => "Your policy blocks this call",
        "target_denied" => "A standing rule blocks this call",
        "policy_ask_first" => "Your policy requires approval for this call",
        "consent_denied" => "Permission was denied",
        "consent_unavailable" => "Approval could not be collected",
        "approval_expired" | "consent_expired" => "The approval expired",
        "approval_withdrawn" | "consent_withdrawn" | "consent_outdated" => {
            "The approval was withdrawn"
        }
        "connection_not_found" => "The connection could not be found",
        "connection_disabled" | "connection_revoked" => "The connection is turned off",
        "sign_in_needed" => "It needs a sign-in",
        "federated_pairing_ended" => "The pairing has ended",
        "needs_more_access" => "The sign-in at the service doesn't allow this tool yet",
        _ => return format!("Stopped by a safety check ({})", cut(code, LABEL_CHARS)),
    }
    .into()
}

#[cfg(test)]
#[path = "invoke_audit/tests.rs"]
mod tests;
