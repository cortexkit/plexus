//! Action-request consent settlement and reservation fencing.

use super::held_calls::HeldCallKey;
use super::open_questions::{ends_too_late, not_over_sql, QUESTION_MS, YES_MS};
use super::target_rules::{
    add_target_rule_on_conn, match_target_rules_on_conn, AddRuleOutcome, Declaration,
    NewTargetRule, RuleEffect, RuleOffer, RuleOrigin, TargetRuleCheck, TargetRuleMatches,
};
use super::*;
use crate::consent_card::OPTION_DENY;
use crate::governance::{
    scoped_grant_refusal, CatalogDenial, Denial, GrantDenial, PolicyDenial, Reservation,
};

/// Find a reusable logical-write row for the same principal/connection/action/args/schema.
/// Pending rows are preferred; approved rows are accepted for re-attempts after a transient
/// failure, so a write retried after a transient failure keeps one `intent_id`.
///
/// Only a row raised under the same daemon scope (owner, ref and epoch, or
/// no scope at all) is reused: an approval is bound to the session it was
/// asked in, so one session's pending request must never collect another
/// session's call.
///
/// Only a row raised by a call without a `call_key` is reused. A keyed row
/// belongs to the one call that carried the key, and its carrier or scope
/// owner may withdraw it; an unkeyed call joining it would be withdrawn
/// along with it without having asked to be.
#[allow(clippy::too_many_arguments)]
fn find_action_request_by_shape_on_conn(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    action: &str,
    args: &Value,
    schema_hash: &str,
    now: i64,
    scope: Option<&CallScope>,
    requester: &str,
    offer: &RuleOffer,
) -> rusqlite::Result<Option<ActionRequestRecord>> {
    let mut statement = conn.prepare(&format!(
        "SELECT {ACTION_REQUEST_COLUMNS}
             FROM action_requests
             WHERE principal = ?1 AND connection_id = ?2 AND action = ?3
               AND args_hash = ?4 AND schema_hash = ?5
               AND status IN ('pending', 'approved')
               AND {}
               AND scope_owner IS ?7 AND scope_ref IS ?8 AND scope_epoch IS ?9
                AND call_key IS NULL
                AND requester = ?10
              ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, created_at_ms",
        not_over_sql("?6")
    ))?;
    let rows = statement.query_map(
        rusqlite::params![
            principal,
            connection_id,
            action,
            jcs_sqlite_hash(args)?,
            schema_hash,
            now,
            scope.map(|scope| scope.owner.as_str()),
            scope.map(|scope| scope.scope_ref.as_str()),
            scope.map(|scope| epoch_to_sql(scope.scope_epoch)),
            requester,
        ],
        map_action_request_row,
    )?;
    for row in rows {
        let row = row?;
        if row.args_snapshot == *args
            && row
                .rule_offer
                .as_ref()
                .is_some_and(|saved| saved.same_context(offer))
        {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

pub(super) fn map_action_request_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ActionRequestRecord> {
    let args: String = row.get(4)?;
    Ok(ActionRequestRecord {
        request_id: row.get(0)?,
        principal: row.get(1)?,
        connection_id: row.get(2)?,
        action: row.get(3)?,
        args_snapshot: parse_json_column(&args)?,
        args_hash: row.get(5)?,
        schema_hash: row.get(6)?,
        requester: row.get(7)?,
        status: row.get(8)?,
        decision: row.get(9)?,
        decider: row.get(10)?,
        expires_at: row.get(11)?,
        decision_id: row.get(12)?,
        reconciliation_status: row.get(13)?,
        scope: match (
            row.get::<_, Option<String>>(15)?,
            row.get::<_, Option<String>>(16)?,
            row.get::<_, Option<i64>>(17)?,
        ) {
            (Some(owner), Some(scope_ref), Some(epoch)) => Some(RequestScope {
                owner,
                scope_ref,
                scope_epoch: epoch_from_sql(epoch),
                agent_id: row.get(14)?,
                flow_id: row.get(25)?,
                delegates: row.get::<_, Option<bool>>(18)?.unwrap_or(false),
                owner_authorized: row.get::<_, Option<bool>>(19)?.unwrap_or(false),
            }),
            _ => None,
        },
        scope_outcome: row.get(20)?,
        call_key: row.get(21)?,
        withdrawn: row.get::<_, String>(8)? == REQUEST_CANCELLED,
        relay_origin: match (
            row.get::<_, Option<String>>(22)?,
            row.get::<_, Option<String>>(23)?,
        ) {
            (Some(carrier), Some(call_key)) => Some(RelayOrigin { carrier, call_key }),
            _ => None,
        },
        elicitation_id: row.get(24)?,
        rule_offer: row
            .get::<_, Option<String>>(26)?
            .as_deref()
            .map(parse_json_column)
            .transpose()?,
        usage_owner: row
            .get::<_, Option<String>>(27)?
            .as_deref()
            .map(parse_json_column)
            .transpose()?,
        transient_preview_refiles: row.get(28)?,
    })
}

/// What [`PlexusStore::ensure_keyed_action_request`] found or made.
#[derive(Debug)]
pub(crate) enum EnsuredRequest {
    /// The open request that holds the call, new or reused.
    Held(String),
    /// The carrier already holds a request under this key that cannot take
    /// this call.
    KeyTaken(Box<ActionRequestRecord>),
    /// The open request was shown to the person with other routing than this
    /// call has.
    OtherRouting,
    MailRefused(crate::mail_limit::Refusal),
}

#[cfg(test)]
impl EnsuredRequest {
    pub(crate) fn held_id(self) -> String {
        match self {
            Self::Held(request_id) => request_id,
            other => panic!("the call is not held: {other:?}"),
        }
    }
}

/// A new approval request row, with its id minted and its arguments hashed.
struct NewActionRequest<'a> {
    request_id: String,
    principal: &'a str,
    connection_id: &'a str,
    action: &'a str,
    snapshot: String,
    args_hash: String,
    schema_hash: &'a str,
    requester: &'a str,
    call_key: Option<&'a str>,
    expires_at: i64,
    scope: Option<&'a CallScope>,
    relay_origin: Option<&'a RelayOrigin>,
    offer_json: String,
    usage_owner_json: Option<String>,
    routing_json: Option<String>,
    temporary: bool,
}

impl<'a> NewActionRequest<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        principal: &'a str,
        connection_id: &'a str,
        action: &'a str,
        args: &Value,
        schema_hash: &'a str,
        requester: &'a str,
        call_key: Option<&'a str>,
        expires_at: i64,
        scope: Option<&'a CallScope>,
        relay_origin: Option<&'a RelayOrigin>,
        offer: &RuleOffer,
        usage_owner: Option<&crate::usage::Attribution>,
        routing: Option<&Value>,
        temporary: bool,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            request_id: new_id("req"),
            principal,
            connection_id,
            action,
            snapshot: serde_json::to_string(args)
                .map_err(|error| StoreError::Backend(error.to_string()))?,
            args_hash: jcs_store_hash(args)?,
            schema_hash,
            requester,
            call_key,
            expires_at,
            scope,
            relay_origin,
            offer_json: serde_json::to_string(offer)
                .map_err(|error| StoreError::Backend(error.to_string()))?,
            // NULL is not an invoke; an empty object is an invoke whose route
            // had no attribution. Do not lose that distinction across restart.
            usage_owner_json: usage_owner
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| StoreError::Backend(error.to_string()))?,
            routing_json: routing
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| StoreError::Backend(error.to_string()))?,
            temporary,
        })
    }
}

fn insert_action_request_on_conn(
    conn: &rusqlite::Connection,
    row: &NewActionRequest<'_>,
) -> rusqlite::Result<()> {
    let scope = row.scope;
    conn.execute(
        "INSERT INTO action_requests
            (request_id, principal, connection_id, action, args_snapshot, args_hash,
             schema_hash, requester, status, expires_at, created_at_ms, agent_id,
              scope_owner, scope_ref, scope_epoch, scope_delegates, scope_owner_authorized,
              call_key, origin_carrier, origin_call_key, scope_flow_id, offered_rules_json, usage_owner_json,
              routing_context, transient_preview_refiles, mail_scope_recorded)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?11, ?12, ?13, ?14,
                   ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, 1)",
        rusqlite::params![
            row.request_id,
            row.principal,
            row.connection_id,
            row.action,
            row.snapshot,
            row.args_hash,
            row.schema_hash,
            row.requester,
            row.expires_at,
            now_ms(),
            scope.and_then(|scope| scope.agent_id.as_deref()),
            scope.map(|scope| scope.owner.as_str()),
            scope.map(|scope| scope.scope_ref.as_str()),
            scope.map(|scope| epoch_to_sql(scope.scope_epoch)),
            scope.map(|scope| scope.delegates),
            scope.map(|scope| scope.owner_authorized),
            row.call_key,
            row.relay_origin.map(|origin| origin.carrier.as_str()),
            row.relay_origin.map(|origin| origin.call_key.as_str()),
            scope.and_then(|scope| scope.flow_id.as_deref()),
            row.offer_json,
            row.usage_owner_json,
            row.routing_json,
            row.temporary.then_some(0_i64),
        ],
    )?;
    Ok(())
}

/// Let a call join the open request `request_id`. The routing stored with the
/// request was shown to the person, so a call with other routing can't.
///
/// A request from an older version can lack its routing or its mark for
/// temporary arguments; both are added. A mark that is there stays, because it
/// also counts the one refiling.
fn join_action_request_on_conn(
    conn: &Connection,
    request_id: String,
    row: &NewActionRequest<'_>,
) -> rusqlite::Result<EnsuredRequest> {
    conn.execute(
        "UPDATE action_requests SET routing_context = ?3
         WHERE principal = ?1 AND request_id = ?2 AND routing_context IS NULL",
        (row.principal, &request_id, &row.routing_json),
    )?;
    if row.temporary {
        conn.execute(
            "UPDATE action_requests SET transient_preview_refiles = 0
             WHERE principal = ?1 AND request_id = ?2 AND status = 'pending'
               AND transient_preview_refiles IS NULL",
            (row.principal, &request_id),
        )?;
    }
    let same_routing: bool = conn.query_row(
        "SELECT routing_context IS ?3 FROM action_requests
         WHERE principal = ?1 AND request_id = ?2",
        (row.principal, &request_id, &row.routing_json),
        |found| found.get(0),
    )?;
    Ok(if same_routing {
        EnsuredRequest::Held(request_id)
    } else {
        EnsuredRequest::OtherRouting
    })
}

/// The `refused` reason a withdrawal reports for a request the scope
/// re-check retired, from its `scope_outcome` (`not_run:<code>`).
///
/// - `scope_ended` and `delegation_withdrawn`: the session, or the authority
///   the call was raised under, is gone: `scope_ended`.
/// - `scope_unverifiable`: almost always an approval whose own expiry passed
///   while it waited for its scope to be confirmed: `expired`. (The same code
///   also covers a scope owner the daemon never runs, which is not a case a
///   real carrier's scope can be in.)
/// - Anything else is a held approval that full re-authorization refused
///   later, a grant revoked for example. Plexus's own authority refused it:
///   `denied`.
fn scope_refusal_reason(scope_outcome: &str) -> &'static str {
    match scope_outcome.strip_prefix("not_run:") {
        Some(crate::scope::SCOPE_ENDED | crate::scope::DELEGATION_WITHDRAWN) => {
            WITHDRAW_REFUSED_SCOPE_ENDED
        }
        Some(crate::scope::SCOPE_UNVERIFIABLE) => WITHDRAW_REFUSED_EXPIRED,
        _ => WITHDRAW_REFUSED_DENIED,
    }
}

/// The columns [`map_action_request_row`] reads, in its order. Every query that
/// maps through it selects exactly this list, so a new column is added once.
pub(super) const ACTION_REQUEST_COLUMNS: &str =
    "request_id, principal, connection_id, action, args_snapshot,
    args_hash, schema_hash, requester, status, decision, decider, expires_at, decision_id,
    reconciliation_status, agent_id, scope_owner, scope_ref, scope_epoch, scope_delegates,
    scope_owner_authorized, scope_outcome, call_key, origin_carrier, origin_call_key,
    elicitation_id, scope_flow_id, offered_rules_json, usage_owner_json, transient_preview_refiles";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReservationClaim {
    Claimed(Value),
    Refused(AuthorityLoss),
}

/// Why a reservation's authority no longer covers its call.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthorityLoss {
    /// A row the reservation pinned changed, expired or is gone.
    Stale,
    /// A standing rule now forbids one of the call's targets.
    TargetDenied(String),
    /// A standing denial now forbids this paired computer's call.
    FederatedDenied,
    Mail(crate::mail_limit::Refusal),
}

/// What a reservation is judged against beyond the rows it pinned.
#[derive(Clone, Copy, Default)]
pub(crate) struct ClaimTerms<'a> {
    /// Set only for a search whose card answer was consumed before its cache
    /// lookup. Such a dispatch pins the reservation, not the now-terminal
    /// card; fallback attempts share that call's use.
    pub consumed_search_use: bool,
    /// The paired computer's call, with the safety settings when its authority
    /// is the remote-reads setting.
    pub federated: Option<(
        &'a crate::federated::matcher::Call<'a>,
        Option<&'a crate::safety_settings::SafetySettings>,
    )>,
    pub target_rules: Option<&'a TargetRuleCheck>,
    /// The call of a code program that this send is for. The claim fails when
    /// that call was taken back or its program has ended.
    pub held_call: Option<&'a HeldCallKey>,
    pub mail_agents: &'a [String],
}

/// Which side of its claim a reservation is judged on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClaimPhase {
    /// Not claimed yet: it must still be reserved and inside its own window.
    Reserved,
    /// Already claimed, with nothing sent yet. Its own window ended at the
    /// claim, so a long wait alone does not end its authority.
    Claimed,
}

/// A reservation as it stands now, and what its authority lost, if anything.
struct JudgedReservation {
    expires_at: i64,
    approval_request_id: Option<String>,
    loss: Option<AuthorityLoss>,
}

pub(crate) struct LocalCardRefusal {
    pub denial: Denial,
    pub evaluated: Option<(Vec<crate::targets::Target>, TargetRuleMatches)>,
}

impl From<Denial> for LocalCardRefusal {
    fn from(denial: Denial) -> Self {
        Self {
            denial,
            evaluated: None,
        }
    }
}

/// Retire the approval in the transaction that found a winning deny, before
/// another claim can race with removal of the rule.
pub(super) fn retire_target_denied_on_conn(
    conn: &Connection,
    owner: &str,
    id: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE action_requests SET status='consumed', scope_outcome='not_run:target_denied',
             settled_outcome='not_sent' WHERE principal=?1 AND request_id=?2 AND status='approved'",
        (owner, id),
    )?;
    Ok(())
}

/// Why a request held for a tool that has since changed was never sent.
const TOOL_CHANGED_OUTCOME: &str = "not_run:tool_changed";

/// Withdraw every open request for a tool the service has changed. A request
/// pins only the tool's input schema, so an approval given before a change to
/// the tool's annotations or its server address would still match it. The
/// person was asked about the tool as it was: the call has to ask again.
///
/// Their cards are queued in the same transaction, and the engine closes them
/// once it has committed ([`PlexusStore::next_card_to_close`]).
pub(super) fn withdraw_requests_for_changed_tool(
    conn: &Connection,
    principal: &str,
    connection: &str,
    action: &str,
) -> rusqlite::Result<()> {
    let open = conn
        .prepare(
            "SELECT request_id FROM action_requests
             WHERE principal=?1 AND connection_id=?2 AND action=?3
               AND status IN ('pending','approved')",
        )?
        .query_map((principal, connection, action), |row| {
            row.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for request_id in open {
        super::open_questions::end_question_on_conn(
            conn,
            principal,
            &request_id,
            TOOL_CHANGED_OUTCOME,
        )?;
    }
    Ok(())
}

fn live_request_declaration_on_conn(
    conn: &Connection,
    request: &ActionRequestRecord,
) -> rusqlite::Result<(String, Declaration)> {
    super::recipients_store::live_declaration_on_conn(
        conn,
        &request.principal,
        &request.connection_id,
        &request.action,
    )
}

/// Whether the call would be sent the same way as the request, apart from the
/// run that it is made in.
fn has_routing_of_on_conn(
    conn: &Connection,
    held: &ActionRequestRecord,
    call: &crate::governance::AuthorizationRequest,
) -> rusqlite::Result<bool> {
    let stored: Option<String> = conn.query_row(
        "SELECT routing_context FROM action_requests WHERE principal=?1 AND request_id=?2",
        (&held.principal, &held.request_id),
        |row| row.get(0),
    )?;
    let Some(stored) = stored else {
        return Ok(true);
    };
    let without_run = |mut routing: Value| {
        if let Some(members) = routing.as_object_mut() {
            members.remove("plugin_run_id");
        }
        routing
    };
    Ok(without_run(parse_json_column(&stored)?) == without_run(call.routing_context()))
}

fn consent_request_context_matches_on_conn(
    conn: &Connection,
    held: &ActionRequestRecord,
    call: &crate::governance::AuthorizationRequest,
) -> rusqlite::Result<bool> {
    let Some(offer) = held.rule_offer.as_ref() else {
        return Ok(false);
    };
    if offer.holder != call.local_rule_holder()
        || held.was_ended_here()
        || held.scope_outcome.as_deref() == Some("not_run:target_declaration_changed")
    {
        return Ok(false);
    }
    let (schema, declaration) = live_request_declaration_on_conn(conn, held)?;
    Ok(schema == held.schema_hash && declaration.hash() == offer.declaration_hash)
}

/// Settle a pending request at `now`, the moment of the decision.
///
/// `expires_at` is the end of the question until then, and the end of the yes
/// from then on: the caller has [`YES_MS`] to do what was approved. That can
/// be later than the end of the question, because a person may answer in its
/// last minute.
pub(super) fn decide_action_request_on_conn(
    conn: &Connection,
    principal: &str,
    request_id: &str,
    approved: bool,
    decider: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let (status, decision) = if approved {
        ("approved", "allow")
    } else {
        ("denied", "block")
    };
    Ok(conn.execute(
        &format!(
            "UPDATE action_requests SET status = ?1, decision = ?2, decider = ?3,
                    expires_at = CASE WHEN ?1 = 'approved' THEN ?6 + ?7 ELSE expires_at END
             WHERE principal = ?4 AND request_id = ?5 AND status = 'pending' AND {}",
            not_over_sql("?6")
        ),
        rusqlite::params![status, decision, decider, principal, request_id, now, YES_MS],
    )? != 0)
}

/// How long after its request's expiry a claimed call's dispatch row may be
/// written: the 60-second reservation plus the longest transport timeout, with
/// room to spare.
const ATTEMPT_WINDOW_MS: i64 = 10 * 60 * 1000;
/// Allows for a clock that was set back a little between the two.
const ATTEMPT_CLOCK_SKEW_MS: i64 = 60 * 1000;

/// The outcome of one attempt. This runs inside a write, and `request_id` has
/// no index, so the owner's rows are read only for the time in which the
/// request could be claimed and sent.
const ATTEMPT_OUTCOME_SQL: &str =
    "SELECT outcome FROM audit_journal INDEXED BY idx_audit_principal_ts
     WHERE principal = ?1 AND ts BETWEEN ?3 AND ?4 AND request_id = ?2
       AND gate = 'dispatch' AND outcome IS NOT NULL
     ORDER BY journal_id LIMIT 1";

impl PlexusStore {
    /// Recheck the exact authority a marked send already claimed, not a
    /// replacement grant that happens to match the same action.
    pub(crate) fn marked_write_staleness(
        &self,
        reservation: &Reservation,
        now: i64,
    ) -> Result<Option<&'static str>, StoreError> {
        self.inner.with_read(|conn| {
            let current: Option<(i64, String)> = conn.query_row(
                "SELECT c.generation,a.risk FROM connections c JOIN catalog_actions a
                   ON a.principal=c.principal AND a.connection_id=c.connection_id
                 WHERE c.principal=?1 AND c.connection_id=?2 AND a.name=?3",
                (&reservation.principal, &reservation.connection_id, &reservation.action),
                |row| Ok((row.get(0)?,row.get(1)?)),
            ).optional()?;
            let Some((generation, risk)) = current else {
                return Ok(Some("authorization_snapshot_stale"));
            };
            if generation != reservation.snapshot.connection {
                return Ok(Some("authorization_snapshot_stale"));
            }
            let counts = super::fleet_guard::GRANT_COUNTS_FOR_CALL;
            let mut query = conn.prepare_cached(&format!("SELECT grant_id,principal,connection_id,grantee_principal,risk_ceiling,
                    action_selectors,authority_kind,expires_at,generation FROM call_grants g
                WHERE principal=?1 AND connection_id=?2 AND grant_id=?3 AND authority_kind='invoke'
                   AND (label_priority<>0 OR {counts})
                  AND ((?4 IS NULL AND agent_id IS NULL AND grantee_principal=?5 AND grantee_principal<>'*')
                        OR agent_id=?4) ORDER BY label_priority LIMIT 1"))?;
            let mut matches = |id: &str, generation: i64, agent: Option<&str>| -> rusqlite::Result<bool> {
                let grant = query.query_row(rusqlite::params![reservation.principal,reservation.connection_id,id,agent,reservation.acting_principal],
                    |row| super::grants_store::map_grant_row(row, now)).optional()?;
                Ok(grant.as_ref().is_some_and(|grant| grant.generation == generation)
                    && scoped_grant_refusal(grant.as_ref(), &reservation.action, &risk, now).is_none())
            };
            if !matches(&reservation.grant_id, reservation.snapshot.grant, None)? {
                return Ok(Some("module_grant_revoked"));
            }
            if let Some(pin) = &reservation.agent_grant {
                let Some(agent) = reservation.attributed_agent_id.as_deref() else {
                    return Ok(Some("agent_grant_revoked"));
                };
                if !matches(&pin.grant_id, pin.generation, Some(agent))? {
                    return Ok(Some("agent_grant_revoked"));
                }
            }
            Ok(None)
        })
    }

    /// `scope` is the daemon scope the raising call's route was bound under.
    /// It is stored with the request, with the scope's agent in `agent_id`, so
    /// the approval can be re-checked against that scope when it executes.
    /// `relay_origin`, the call from which the raising call was relayed, is
    /// stored for attribution only. Tests use it to plant a request directly;
    /// the serving path goes through [`Self::ensure_action_request`].
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_action_request(
        &self,
        principal: &str,
        connection_id: &str,
        action: &str,
        args: &Value,
        schema_hash: &str,
        requester: &str,
        expires_at: i64,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
    ) -> Result<String, StoreError> {
        let row = NewActionRequest::new(
            principal,
            connection_id,
            action,
            args,
            schema_hash,
            requester,
            None,
            expires_at,
            scope,
            relay_origin,
            &RuleOffer::once(
                target_rules::LocalRuleHolder::new(
                    scope.and_then(|scope| scope.agent_id.as_deref()),
                ),
                &Declaration::default(),
            ),
            None,
            None,
            false,
        )?;
        self.inner
            .with_conn_fenced(|conn| insert_action_request_on_conn(conn, &row))?;
        Ok(row.request_id)
    }

    /// Preserve crate-internal routing without forwarding it as vendor arguments.
    /// A reused request may not change the routing shown when consent was filed.
    pub(crate) fn bind_action_request_routing(
        &self,
        principal: &str,
        id: &str,
        routing: &Value,
    ) -> Result<bool, StoreError> {
        let routing =
            serde_json::to_string(routing).map_err(|e| StoreError::Backend(e.to_string()))?;
        self.inner.with_conn_fenced(|conn| {
            Ok(conn.execute("UPDATE action_requests SET routing_context=?3 WHERE principal=?1 AND request_id=?2 AND (routing_context IS NULL OR routing_context=?3)", (principal, id, &routing))? == 1)
        })
    }

    pub(crate) fn action_request_routing(
        &self,
        principal: &str,
        id: &str,
    ) -> Result<Option<Value>, StoreError> {
        self.inner.with_read(|conn| {
            let routing: Option<String> = conn.query_row("SELECT routing_context FROM action_requests WHERE principal=?1 AND request_id=?2", (principal, id), |row| row.get(0)).optional()?.flatten();
            routing.as_deref().map(parse_json_column).transpose()
        })
    }

    /// Create-or-reuse the stable intent row for a logical write. A reused row
    /// keeps the `relay_origin` it was created with: the origin is attribution
    /// and never part of the shape the row is matched on.
    ///
    /// The lookup and the insert share one transaction, as in
    /// [`Self::ensure_keyed_action_request`], so two concurrent arrivals of the
    /// same write make one request rather than two approval prompts.
    ///
    /// `routing` is what an approved request is dispatched with. `temporary`
    /// says that the arguments are kept only until the request settles. Both
    /// are written with the row: without them a stop right after this write
    /// would leave arguments that nothing clears.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ensure_action_request(
        &self,
        principal: &str,
        connection_id: &str,
        action: &str,
        args: &Value,
        schema_hash: &str,
        requester: &str,
        expires_at: i64,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
        offer: &RuleOffer,
        usage_owner: Option<&crate::usage::Attribution>,
        routing: &Value,
        temporary: bool,
    ) -> Result<EnsuredRequest, StoreError> {
        let row = NewActionRequest::new(
            principal,
            connection_id,
            action,
            args,
            schema_hash,
            requester,
            None,
            expires_at,
            scope,
            relay_origin,
            offer,
            usage_owner,
            Some(routing),
            temporary,
        )?;
        race_point("action_request_insert");
        self.inner.with_conn_fenced(|conn| {
            let agents =
                crate::mail_limit::agents(scope, routing["on_behalf_of_agent"].as_str(), None);
            if let Some(refusal) =
                self.mail_refusal_on_conn(conn, principal, connection_id, &agents, None)?
            {
                return Ok(EnsuredRequest::MailRefused(refusal));
            }
            if let Some(existing) = find_action_request_by_shape_on_conn(
                conn,
                principal,
                connection_id,
                action,
                args,
                schema_hash,
                now_ms(),
                scope,
                requester,
                offer,
            )? {
                return join_action_request_on_conn(conn, existing.request_id, &row);
            }
            insert_action_request_on_conn(conn, &row)?;
            Ok(EnsuredRequest::Held(row.request_id.clone()))
        })
    }

    /// Create-or-reuse the request for a call its carrier (`requester`) gave
    /// `call_key`. The key names one call, so the request is looked up by
    /// `(requester, call_key)` rather than by shape, and the lookup and insert
    /// share one transaction so two arrivals of the same call make one row.
    ///
    /// The call arriving again (same connection, action, arguments, schema and
    /// scope) while its request is still open reuses that request. Anything
    /// else already held under the key is returned as `KeyTaken`: the key
    /// belongs to another call, or to this call's request after it was
    /// decided, withdrawn, sent or expired, and a new request under the same
    /// key would let a withdrawn call run after all.
    ///
    /// `relay_origin` is written on a new row for attribution and plays no part
    /// in the lookup or the reuse test. `routing` and `temporary` are as in
    /// [`Self::ensure_action_request`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ensure_keyed_action_request(
        &self,
        principal: &str,
        connection_id: &str,
        action: &str,
        args: &Value,
        schema_hash: &str,
        requester: &str,
        call_key: &str,
        expires_at: i64,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
        offer: &RuleOffer,
        usage_owner: Option<&crate::usage::Attribution>,
        routing: &Value,
        temporary: bool,
    ) -> Result<EnsuredRequest, StoreError> {
        let row = NewActionRequest::new(
            principal,
            connection_id,
            action,
            args,
            schema_hash,
            requester,
            Some(call_key),
            expires_at,
            scope,
            relay_origin,
            offer,
            usage_owner,
            Some(routing),
            temporary,
        )?;
        self.inner.with_conn_fenced(|conn| {
            let agents = crate::mail_limit::agents(scope, routing["on_behalf_of_agent"].as_str(), None);
            if let Some(refusal) = self.mail_refusal_on_conn(conn, principal, connection_id, &agents, None)? {
                return Ok(EnsuredRequest::MailRefused(refusal));
            }
            let existing = conn
                .query_row(
                    &format!(
                        "SELECT {ACTION_REQUEST_COLUMNS}
                         FROM action_requests WHERE requester = ?1 AND (call_key = ?2 OR
                                 request_id IN (SELECT request_id FROM consent_call_keys WHERE requester = ?1 AND call_key = ?2))"
                    ),
                    (requester, call_key),
                    map_action_request_row,
                )
                .optional()?;
            let Some(existing) = existing else {
                insert_action_request_on_conn(conn, &row)?;
                return Ok(EnsuredRequest::Held(row.request_id.clone()));
            };
            let same_scope = match (existing.scope.as_ref(), scope) {
                (None, None) => true,
                (Some(held), Some(call)) => {
                    held.owner == call.owner
                        && held.scope_ref == call.scope_ref
                        && held.scope_epoch == call.scope_epoch
                }
                _ => false,
            };
            let reusable = matches!(existing.status.as_str(), "pending" | "approved")
                && !existing.is_over(now_ms())
                && existing.principal == principal
                && existing.connection_id == connection_id
                && existing.action == action
                && existing.args_snapshot == *args
                && existing.schema_hash == schema_hash
                && existing.rule_offer.as_ref().is_some_and(|saved| saved.same_context(offer))
                && same_scope;
            if reusable {
                return join_action_request_on_conn(conn, existing.request_id, &row);
            }
            Ok(EnsuredRequest::KeyTaken(Box::new(existing)))
        })
    }

    /// The request the carrier `requester` raised for the call it keyed
    /// `call_key`, whatever its status.
    pub(crate) fn keyed_action_request(
        &self,
        requester: &str,
        call_key: &str,
    ) -> Result<Option<ActionRequestRecord>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {ACTION_REQUEST_COLUMNS}
                     FROM action_requests WHERE requester = ?1 AND (call_key = ?2 OR
                                 request_id IN (SELECT request_id FROM consent_call_keys WHERE requester = ?1 AND call_key = ?2))"
                ),
                (requester, call_key),
                map_action_request_row,
            )
            .optional()
        })
    }

    /// Whether any carrier holds a request keyed `call_key` raised under the
    /// scope `(owner, scope_ref)`, at `scope_epoch` or an earlier one.
    pub(crate) fn call_key_held_in_scope(
        &self,
        call_key: &str,
        owner: &str,
        scope_ref: &str,
        scope_epoch: u64,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM action_requests
                 WHERE (call_key = ?1 OR request_id IN (SELECT request_id FROM consent_call_keys WHERE call_key = ?1)) AND scope_owner = ?2 AND scope_ref = ?3
                   AND scope_epoch <= ?4)",
                rusqlite::params![call_key, owner, scope_ref, epoch_to_sql(scope_epoch)],
                |row| row.get(0),
            )
        })
    }

    /// Withdraw the call the carrier `requester` keyed `call_key`, and say
    /// where it stands. The caller has already been checked as allowed to
    /// withdraw it.
    ///
    /// The answer is read from the request row in the same fenced transaction
    /// that cancels it, so it is the same for every caller and every repeat,
    /// and survives a restart:
    ///
    /// - An open request (pending, or approved and not yet claimed) moves to
    ///   `cancelled`: `withdrawn`. The update is conditional on the status the
    ///   claim also requires, so a withdrawal and the claim that consumes the
    ///   approval cannot both succeed: whichever commits first wins, and the
    ///   other finds nothing to act on.
    /// - A request already `cancelled`: `withdrawn` again.
    /// - A request consumed by a claim: `already_started`, with the outcome its
    ///   send settled with (`settled_outcome`). A request that settled before
    ///   that column existed answers from its attempt's `dispatch` audit row
    ///   instead. `unknown` while neither is recorded (still in flight, or the
    ///   process stopped before recording it). Never a guessed success.
    /// - Denied, past its expiry, or retired by the scope re-check: `refused`.
    /// - No row under the key: `unknown_call`.
    pub(crate) fn withdraw_keyed_request(
        &self,
        requester: &str,
        call_key: &str,
    ) -> Result<WithdrawAnswer, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let now = now_ms();
            let cancelled = conn.execute(
                &format!("UPDATE action_requests SET status = 'cancelled', scope_outcome = NULL
                 WHERE requester = ?1 AND (call_key = ?2 OR request_id IN (SELECT request_id FROM consent_call_keys WHERE requester = ?1 AND call_key = ?2))
                    AND status IN ('pending', 'approved') AND {}", not_over_sql("?3")),
                rusqlite::params![requester, call_key, now],
            )?;
            if cancelled == 1 {
                return Ok(WithdrawAnswer::Withdrawn);
            }
            #[allow(clippy::type_complexity)]
            let current: Option<(
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                (i64, i64),
            )> = conn
                .query_row(
                    "SELECT principal, status, scope_outcome, claimed_request_id, settled_outcome,
                            created_at_ms, expires_at
                     FROM action_requests WHERE requester = ?1 AND (call_key = ?2 OR
                                 request_id IN (SELECT request_id FROM consent_call_keys WHERE requester = ?1 AND call_key = ?2))",
                    (requester, call_key),
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            (row.get(5)?, row.get(6)?),
                        ))
                    },
                )
                .optional()?;
            let Some((
                principal,
                status,
                scope_outcome,
                claimed_request_id,
                settled_outcome,
                (created_at_ms, expires_at),
            )) = current
            else {
                return Ok(WithdrawAnswer::UnknownCall);
            };
            Ok(match status.as_str() {
                REQUEST_CANCELLED => WithdrawAnswer::Withdrawn,
                "denied" => WithdrawAnswer::Refused {
                    reason: WITHDRAW_REFUSED_DENIED,
                },
                "consumed" => match scope_outcome.as_deref() {
                    Some(outcome) => WithdrawAnswer::Refused {
                        reason: scope_refusal_reason(outcome),
                    },
                    None => WithdrawAnswer::AlreadyStarted {
                        outcome: match (settled_outcome, claimed_request_id) {
                            (Some(settled), _) => settled,
                            (None, Some(attempt)) => conn
                                .query_row(
                                    ATTEMPT_OUTCOME_SQL,
                                    (
                                        principal.as_str(),
                                        attempt.as_str(),
                                        created_at_ms.saturating_sub(ATTEMPT_CLOCK_SKEW_MS),
                                        expires_at.saturating_add(ATTEMPT_WINDOW_MS),
                                    ),
                                    |row| row.get::<_, String>(0),
                                )
                                .optional()?
                                .unwrap_or_else(|| WITHDRAW_OUTCOME_UNKNOWN.to_string()),
                            (None, None) => WITHDRAW_OUTCOME_UNKNOWN.to_string(),
                        },
                    },
                },
                // `expired`, or `pending`/`approved` past the expiry the
                // update above tested.
                _ => WithdrawAnswer::Refused {
                    reason: WITHDRAW_REFUSED_EXPIRED,
                },
            })
        })
    }

    pub fn list_action_requests(
        &self,
        principal: &str,
    ) -> Result<Vec<ActionRequestRecord>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(&format!(
                "SELECT {ACTION_REQUEST_COLUMNS}
                 FROM action_requests WHERE principal = ?1 ORDER BY created_at_ms"
            ))?;
            let rows = statement.query_map([principal], map_action_request_row)?;
            rows.collect()
        })
    }

    pub fn action_request(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<Option<ActionRequestRecord>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {ACTION_REQUEST_COLUMNS}
                     FROM action_requests WHERE principal = ?1 AND request_id = ?2"
                ),
                (principal, request_id),
                map_action_request_row,
            )
            .optional()
        })
    }

    /// Approved requests held unsent because their scope could not yet be
    /// confirmed live. Checked rows rotate behind unchecked rows, so an unreachable
    /// scope cannot monopolize the bounded scheduler batch. A check in the
    /// future was written while the clock was wrong and holds nothing up.
    pub(crate) fn waiting_scoped_approvals(
        &self,
        limit: usize,
    ) -> Result<Vec<ActionRequestRecord>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let mut statement = conn.prepare(&format!(
                "SELECT {ACTION_REQUEST_COLUMNS}
                 FROM action_requests
                  WHERE status = 'approved' AND scope_outcome = ?1
                    AND (NOT {} OR scope_checked_at_ms NOT BETWEEN ?4+1 AND ?3)
                 ORDER BY scope_checked_at_ms,created_at_ms,principal,request_id LIMIT ?2",
                not_over_sql("?3")
            ))?;
            let rows = statement.query_map(
                rusqlite::params![crate::scope::APPROVED_WAITING, limit as i64, now_ms(), now_ms().saturating_sub(5_000)],
                map_action_request_row,
            )?;
            let rows=rows.collect::<rusqlite::Result<Vec<_>>>()?;
                let updated_at = now_ms().max(1);
                let mut update = conn.prepare_cached("UPDATE action_requests SET scope_checked_at_ms=?3 WHERE principal=?1 AND request_id=?2")?;
                for row in &rows {
                    update.execute(rusqlite::params![row.principal,row.request_id,updated_at])?;
                }
            Ok(rows)
        })
    }

    /// Put approvals that a retry batch selected but did not reach back at the
    /// front of the rotation. Selection stamps every row it returns as checked;
    /// a row the pass ran out of time for was not checked, and keeping its
    /// stamp would let the rows tried first be chosen ahead of it again.
    pub(crate) fn release_untried_scoped_approvals(
        &self,
        rows: &[(String, String)],
    ) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        self.inner.with_conn_fenced(|conn| {
            let mut update = conn.prepare_cached(
                "UPDATE action_requests SET scope_checked_at_ms=0
                 WHERE principal=?1 AND request_id=?2 AND status='approved' AND scope_outcome=?3",
            )?;
            for (principal, request_id) in rows {
                update.execute(rusqlite::params![
                    principal,
                    request_id,
                    crate::scope::APPROVED_WAITING
                ])?;
            }
            Ok(())
        })
    }

    /// Record that a scoped approval is held unsent, waiting for its scope to
    /// be confirmed. Only an approval still `approved` is marked.
    ///
    /// Answers whether the approval's call is still to end somewhere else than
    /// in the attempt `attempt_request_id`: in a retry, or in another attempt
    /// that has claimed the approval meanwhile.
    pub(crate) fn hold_scoped_approval(
        &self,
        principal: &str,
        request_id: &str,
        attempt_request_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let held = conn.execute(
                "UPDATE action_requests SET scope_outcome = ?1
                 WHERE principal = ?2 AND request_id = ?3 AND status = 'approved'",
                rusqlite::params![crate::scope::APPROVED_WAITING, principal, request_id],
            )?;
            if held != 0 {
                return Ok(true);
            }
            conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM action_requests
                 WHERE principal = ?1 AND request_id = ?2 AND status = 'consumed'
                   AND claimed_request_id IS NOT NULL AND claimed_request_id <> ?3)",
                (principal, request_id, attempt_request_id),
                |row| row.get(0),
            )
        })
    }

    /// Retire a scoped approval whose scope re-check refused it, so it can
    /// never be sent: the status moves to `consumed` and `scope_outcome` says
    /// it was not run and why. `consumed` rather than a new status keeps the
    /// table's status check intact, and a binary from before scopes, which
    /// does not know this column, still reads the row as spent after a
    /// rollback. Answers whether this call retired it.
    pub(crate) fn refuse_scoped_approval(
        &self,
        principal: &str,
        request_id: &str,
        reason: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            Ok(conn.execute(
                "UPDATE action_requests SET status = 'consumed', scope_outcome = ?1
                 WHERE principal = ?2 AND request_id = ?3 AND status = 'approved'",
                rusqlite::params![format!("not_run:{reason}"), principal, request_id],
            )? != 0)
        })
    }

    /// Close a restored request whose own card already records its execution.
    pub(crate) fn recover_consumed_approval(
        &self,
        request: &ActionRequestRecord,
        card_id: &str,
        completed: bool,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE action_requests SET status='consumed',scope_outcome=NULL,settled_outcome=?5
                 WHERE principal=?1 AND request_id=?2 AND elicitation_id=?3 AND args_hash=?4
                 AND status IN ('pending','approved')",
                rusqlite::params![
                    request.principal,
                    request.request_id,
                    card_id,
                    request.args_hash,
                    if completed {
                        "completed"
                    } else {
                        WITHDRAW_OUTCOME_UNKNOWN
                    }
                ],
            )?;
            Ok(())
        })
    }

    pub fn decide_action_request(
        &self,
        principal: &str,
        request_id: &str,
        approved: bool,
        decider: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            decide_action_request_on_conn(conn, principal, request_id, approved, decider, now_ms())
        })
    }

    pub(crate) fn decide_action_request_as_admin(
        &self,
        principal: &str,
        request_id: &str,
        approved: bool,
        decider: &str,
        clock: &dyn Fn() -> i64,
    ) -> Result<bool, Denial> {
        race_point("action_request_admin_decide");
        self.inner.with_conn_fenced(|conn| {
            let Some((connection, action, risk, agent)) = conn.query_row(
                "SELECT r.connection_id,r.action,a.risk,
                        (SELECT h.agent_id FROM github_app_handle h WHERE h.connection_principal=r.principal AND h.connection_id=r.connection_id)
                 FROM action_requests r LEFT JOIN catalog_actions a
                    ON a.principal=r.principal AND a.connection_id=r.connection_id AND a.name=r.action
                 WHERE r.principal=?1 AND r.request_id=?2", (principal,request_id),
                |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, Option<String>>(2)?,row.get::<_, Option<String>>(3)?)),
            ).optional()? else {
                return Ok(Err(Denial::Policy(PolicyDenial::ApprovalMissing)));
            };
            if let Some(agent) = agent {
                if let Some(gate) = super::github_store::agent_move::bot_move_gate(conn, &agent)? {
                    return Ok(Err(Denial::AgentMove(gate)));
                }
            }
            let Some(risk) = risk else {
                return Ok(Err(Denial::Catalog(CatalogDenial::NotFound)));
            };
            let now = clock();
            let grant = super::grants_store::matching_grant_on_conn(conn, principal, &connection, decider, &action,
                "connection_admin", now, Some(&risk))?;
            if scoped_grant_refusal(grant.as_ref(), &action, &risk, now).is_some() {
                return Ok(Err(Denial::Grant(GrantDenial::ConnectionAdminRequired)));
            }
            let question_ends: i64 = conn.query_row(
                "SELECT expires_at FROM action_requests WHERE principal=?1 AND request_id=?2",
                (principal, request_id), |row| row.get(0))?;
            let decided = decide_action_request_on_conn(conn, principal, request_id, approved, decider, now_ms())?;
            if decided {
                // An operator's yes is used at once, or for a bot's request in
                // the short time that the request had, so it never lasts longer.
                conn.execute(
                    "UPDATE action_requests SET expires_at=MIN(expires_at, ?3) WHERE principal=?1 AND request_id=?2",
                    (principal, request_id, question_ends))?;
            }
            Ok(Ok(decided))
        }).map_err(|_| Denial::StoreFailure)?
    }

    /// Validate and replay the pending card's immutable offer under the same
    /// writer fence as settlement. No answer can race a new deny or catalog write.
    ///
    /// `email_rule_sign_ins` are the sign-ins read after an answer that asks for
    /// a lasting email rule and carries the person's verified presence. Without
    /// them such an answer is refused; every other answer ignores them.
    ///
    /// `signed` is what the person signed with the answer, for all of their
    /// computers. No rule of this computer is saved then, not even when it
    /// turns out to be something else than the card offered.
    ///
    /// `answered_at` is when the person answered. An answer that is read late,
    /// because this program or the computer was off, has used up part of its
    /// time already.
    pub(crate) fn decide_local_card(
        &self,
        filed: &ActionRequestRecord,
        choice: &str,
        decider: &str,
        email_rule_sign_ins: Option<&[crate::email::SignIn]>,
        signed: Option<super::fleet_guard::SignedChoice<'_>>,
        answered_at: i64,
    ) -> Result<Option<LocalCardRefusal>, StoreError> {
        let settle = |tx: &Connection| {
            let current = tx.query_row(
                &format!("SELECT {ACTION_REQUEST_COLUMNS} FROM action_requests WHERE principal=?1 AND request_id=?2"),
                (&filed.principal, &filed.request_id), map_action_request_row,
            )?;
            if current.status != "pending" {
                return Ok(None);
            }
            let now = now_ms();
            let answered_at = answered_at.min(now);
            // A no never runs out: it stands however late it is read.
            if current.expires_at <= answered_at
                || ends_too_late(current.expires_at, QUESTION_MS, now)
                || (choice != OPTION_DENY && answered_at.saturating_add(YES_MS) <= now)
            {
                tx.execute("UPDATE action_requests SET status='expired' WHERE principal=?1 AND request_id=?2",
                    (&current.principal, &current.request_id))?;
                return Ok(Some(Denial::Policy(PolicyDenial::ApprovalExpired).into()));
            }
            if current.elicitation_id != filed.elicitation_id
                || current.args_snapshot != filed.args_snapshot
                || current.args_hash != filed.args_hash
                || current.schema_hash != filed.schema_hash
                || current.rule_offer != filed.rule_offer
                || jcs_sqlite_hash(&current.args_snapshot)? != current.args_hash
            {
                return Ok(Some(
                    Denial::Policy(PolicyDenial::ApprovalShapeMismatch).into(),
                ));
            }
            let offer = current
                .rule_offer
                .as_ref()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let email_rule = offer
                .email_rule()
                .filter(|_| choice == super::target_rules::ALWAYS_EXACT);
            // An email rule covers a send tool with any label. The one that a
            // card saves lets email out to a single address only.
            if email_rule.is_none()
                && matches!(
                    choice,
                    super::target_rules::ALWAYS_ACTION
                        | super::target_rules::ALWAYS_EXACT
                        | super::target_rules::ALWAYS_SCOPE
                )
                && super::target_rules::destructive_tool_allow_forbidden_on(
                    tx,
                    &current.principal,
                    &current.connection_id,
                    &current.action,
                )?
            {
                return Ok(Some(
                    Denial::Policy(PolicyDenial::DestructiveToolAllowForbidden).into(),
                ));
            }
            let Some(rules) = offer.choices.get(choice) else {
                return Ok(Some(
                    Denial::ConsentUnavailable {
                        action: current.action,
                    }
                    .into(),
                ));
            };
            if choice == OPTION_DENY {
                decide_action_request_on_conn(
                    tx,
                    &current.principal,
                    &current.request_id,
                    false,
                    decider,
                    answered_at,
                )?;
                return Ok(None);
            }

            let for_another_call = |rule: &super::target_rules::OfferedRule| {
                rule.owner != current.principal
                    || rule.connection != current.connection_id
                    || rule.action != current.action
                    || rule.holder != offer.holder
                    || rule.holder.agent_id().is_none()
            };
            let (schema, declaration) = live_request_declaration_on_conn(tx, &current)?;
            let mut refusal: Option<LocalCardRefusal> = if schema != current.schema_hash {
                Some(Denial::Policy(PolicyDenial::ApprovalShapeMismatch).into())
            } else if declaration.hash() != offer.declaration_hash
                || !offer.valid_under_live_scopes()
            {
                Some(Denial::Policy(PolicyDenial::TargetDeclarationChanged).into())
            } else {
                let targets = if let Some(sender) = &offer.email_sender {
                    crate::consent_card::email::build(
                        &current.args_snapshot,
                        sender,
                        &current.action,
                    )
                    .map_err(|_| rusqlite::Error::InvalidQuery)?
                    .1
                } else {
                    declaration
                        .targets
                        .as_ref()
                        .map(|targets| {
                            crate::targets::collect_targets(targets, &current.args_snapshot)
                        })
                        .transpose()
                        .map_err(|_| rusqlite::Error::InvalidQuery)?
                        .unwrap_or_default()
                };
                let live = if let Some(sender) = &offer.email_sender {
                    super::email_rules::match_rules_and_denies_on(
                        tx,
                        &current.principal,
                        &current.connection_id,
                        &current.action,
                        &offer.holder.as_rule_holder(),
                        sender,
                        &targets,
                    )?
                } else {
                    match_target_rules_on_conn(
                        tx,
                        &current.principal,
                        &current.connection_id,
                        &current.action,
                        &offer.holder.as_rule_holder(),
                        &targets,
                    )?
                };
                live.first_deny().is_some().then_some(LocalCardRefusal {
                    denial: Denial::Policy(PolicyDenial::TargetDenied),
                    evaluated: Some((targets, live)),
                })
            };
            if let Some(rule) = email_rule.filter(|_| refusal.is_none()) {
                if for_another_call(rule.1) {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                refusal = match email_rule_sign_ins {
                    // The permission that the person signed takes the place of a rule.
                    Some(_) if signed.is_some() => None,
                    Some(sign_ins) => {
                        super::email_rules::save_offered_rule_on(tx, rule, sign_ins)?.err()
                    }
                    None => Some(Denial::ConsentUnavailable {
                        action: current.action.clone(),
                    }),
                }
                .map(Into::into);
            }
            if let Some(refusal) = refusal {
                tx.execute(
                    "UPDATE action_requests SET status='consumed', decider=?3, scope_outcome=?4,
                         settled_outcome='not_sent' WHERE principal=?1 AND request_id=?2",
                    rusqlite::params![
                        current.principal,
                        current.request_id,
                        decider,
                        format!("not_run:{}", refusal.denial.reason_code())
                    ],
                )?;
                return Ok(Some(refusal));
            }
            if !decide_action_request_on_conn(
                tx,
                &current.principal,
                &current.request_id,
                true,
                decider,
                answered_at,
            )? {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if let Some(signed) = signed {
                if rules.iter().any(for_another_call) {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                self.take_signed_choice_on_conn(
                    tx,
                    &current.request_id,
                    signed,
                    offer.signable(choice),
                )?;
                return Ok(None);
            }
            if email_rule.is_some() {
                return Ok(None);
            }
            for rule in rules {
                // A generic rule never lets mail out, so an email card's answer
                // must not store one.
                if for_another_call(rule) || offer.email_sender.is_some() {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                let outcome = add_target_rule_on_conn(
                    tx,
                    &rule.owner,
                    &rule.connection,
                    &NewTargetRule {
                        holder: rule.holder.as_rule_holder(),
                        action: rule.action.clone(),
                        target: rule.target.clone(),
                        effect: RuleEffect::Allow,
                        made_by: RuleOrigin::Card(
                            current
                                .elicitation_id
                                .clone()
                                .ok_or(rusqlite::Error::InvalidQuery)?,
                        ),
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
            Ok(None)
        };
        let is_always = matches!(
            choice,
            super::target_rules::ALWAYS_ACTION
                | super::target_rules::ALWAYS_EXACT
                | super::target_rules::ALWAYS_SCOPE
        );
        let decide = |tx: &Connection| {
            let refusal = settle(tx)?;
            if is_always && refusal.is_none() {
                super::open_questions::approve_covered_on_conn(tx, filed, decider, now_ms())?;
            }
            Ok(refusal)
        };
        if signed.is_some() {
            // It changes the records, so the file that goes with them is written after it.
            self.fleet_write(decide)
        } else {
            self.inner.with_conn_fenced(|tx| decide(tx))
        }
    }

    /// Persist the decision plane's verdict without reviving a completed intent.
    /// A retry may replace an open approved verdict, but a consumed or withdrawn
    /// request must never become another dispatchable approval.
    pub(crate) fn record_decision_plane_verdict(
        &self,
        principal: &str,
        request_id: &str,
        verdict: PlaneVerdict,
        decider: &str,
        decision_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        let (status, decision) = match verdict {
            PlaneVerdict::Approved => ("approved", Some("allow")),
            PlaneVerdict::Denied => ("denied", Some("block")),
            PlaneVerdict::Pending => ("pending", None),
        };
        self.inner.with_conn_fenced(|conn| {
            let changed = conn.execute(
                &format!(
                    "UPDATE action_requests SET status = ?1, decision = ?2, decider = ?3,
                            decision_id = ?4,
                            expires_at = CASE WHEN ?1 = 'approved'
                                THEN MIN(expires_at, ?7 + {YES_MS}) ELSE expires_at END
                     WHERE principal = ?5 AND request_id = ?6
                       AND status IN ('pending', 'approved') AND {}",
                    not_over_sql("?7")
                ),
                rusqlite::params![
                    status,
                    decision,
                    decider,
                    decision_id,
                    principal,
                    request_id,
                    now_ms()
                ],
            )?;
            Ok(changed != 0)
        })
    }

    /// A new tool call can resume an existing approval request. Keep its call
    /// key as an alias so withdrawal using either key targets the same request.
    /// Aliases create no additional approval: the request is still claimed once.
    pub(crate) fn remember_consent_call_key(
        &self,
        request: &ActionRequestRecord,
        call_key: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let existing: Option<String> = conn.query_row(
                "SELECT request_id FROM action_requests WHERE requester = ?1 AND call_key = ?2
                 UNION SELECT request_id FROM consent_call_keys WHERE requester = ?1 AND call_key = ?2",
                (&request.requester, call_key), |row| row.get(0)).optional()?;
            if let Some(existing) = existing { return Ok(existing == request.request_id); }
            conn.execute("INSERT INTO consent_call_keys (requester, call_key, principal, request_id) VALUES (?1, ?2, ?3, ?4)",
                (&request.requester, call_key, &request.principal, &request.request_id))?;
            Ok(true)
        })
    }

    /// The request that this call belongs to: an open one first, else the
    /// newest that ended in the same session, whose answer still stands there.
    /// The newest is the row added last, because its time can be wrong.
    ///
    /// An open request with an agent belongs to that agent, not to the session
    /// or the run that raised it. So the same agent's same call finds it from
    /// anywhere on this computer. A call without an agent finds only what its
    /// own session raised.
    pub(crate) fn matching_consent_request(
        &self,
        call: &crate::governance::AuthorizationRequest,
        now: i64,
    ) -> Result<Option<ActionRequestRecord>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(&format!("SELECT {ACTION_REQUEST_COLUMNS} FROM action_requests
                WHERE requester = ?1 AND connection_id = ?2 AND action = ?3 AND elicitation_id IS NOT NULL ORDER BY rowid DESC"))?;
            let rows = query.query_map((&call.principal, &call.connection_id, &call.action), map_action_request_row)?;
            let mut ended = None;
            for row in rows {
                let row = row?;
                let is_open = matches!(row.status.as_str(), "pending" | "approved") && !row.is_over(now);
                let same_scope = match (row.scope.as_ref(), call.scope()) {
                    (Some(held), Some(scope)) => held.owner == scope.owner && held.scope_ref == scope.scope_ref && held.scope_epoch == scope.scope_epoch,
                    _ => false,
                };
                let of_the_agent = is_open
                    && row.rule_offer.as_ref().is_some_and(|offer| offer.holder.agent_id().is_some())
                    && has_routing_of_on_conn(conn, &row, call)?;
                if !(same_scope || of_the_agent)
                    || !row.holds_args(&call.args)
                    || !consent_request_context_matches_on_conn(conn, &row, call)?
                {
                    continue;
                }
                if is_open {
                    return Ok(Some(row));
                }
                ended.get_or_insert(row);
            }
            Ok(ended)
        })
    }

    pub(crate) fn consent_request_context_matches(
        &self,
        held: &ActionRequestRecord,
        call: &crate::governance::AuthorizationRequest,
    ) -> Result<bool, StoreError> {
        self.inner
            .with_read(|conn| consent_request_context_matches_on_conn(conn, held, call))
    }

    /// Record the current card id, including a fresh card replacing one that
    /// Cingulate no longer retains.
    pub fn set_action_request_elicitation_id(
        &self,
        principal: &str,
        request_id: &str,
        elicitation_id: &str,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE action_requests SET elicitation_id = ?1
                 WHERE principal = ?2 AND request_id = ?3",
                rusqlite::params![elicitation_id, principal, request_id],
            )?;
            Ok(())
        })
    }

    /// The request with id `request_id`, whichever principal it belongs to.
    /// A consent card echoes this id as its opaque `requester_ref`.
    pub fn action_request_by_id(
        &self,
        request_id: &str,
    ) -> Result<Option<ActionRequestRecord>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {ACTION_REQUEST_COLUMNS}
                     FROM action_requests WHERE request_id = ?1
                     ORDER BY created_at_ms LIMIT 1"
                ),
                [request_id],
                map_action_request_row,
            )
            .optional()
        })
    }

    /// Take the next request that was ended here and whose card is still to be
    /// closed. The table is named after its first use, a store upgrade.
    ///
    /// The entry is gone before the card is closed. The request can't run any
    /// more, so a stop in between leaves only a card that ends by itself, or
    /// one that doesn't say that its approved call wasn't sent.
    pub(crate) fn take_card_withdrawal(&self) -> Result<Option<ActionRequestRecord>, StoreError> {
        const NEXT: &str = "SELECT min(request_id) FROM upgrade_card_withdrawals";
        let next =
            |conn: &Connection| conn.query_row(NEXT, [], |row| row.get::<_, Option<String>>(0));
        if self.inner.with_read(next)?.is_none() {
            return Ok(None);
        }
        self.inner.with_conn_fenced(|conn| {
            while let Some(request_id) = next(conn)? {
                conn.execute(
                    "DELETE FROM upgrade_card_withdrawals WHERE request_id = ?1",
                    [&request_id],
                )?;
                let request = conn
                    .query_row(
                        &format!(
                            "SELECT {ACTION_REQUEST_COLUMNS} FROM action_requests
                             WHERE request_id = ?1 AND status IN ('expired','cancelled')
                               AND elicitation_id IS NOT NULL
                             ORDER BY created_at_ms LIMIT 1"
                        ),
                        [&request_id],
                        map_action_request_row,
                    )
                    .optional()?;
                if request.is_some() {
                    return Ok(request);
                }
            }
            Ok(None)
        })
    }

    /// Mark a pending request as one whose card shows a temporary preview, so
    /// its arguments are cleared when it settles (see migration 85's trigger).
    /// A new request has the mark from its first write on.
    pub(crate) fn mark_transient_preview_request(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE action_requests SET transient_preview_refiles = 0
                 WHERE principal = ?1 AND request_id = ?2 AND transient_preview_refiles IS NULL",
                (principal, request_id),
            )?;
            Ok(())
        })
    }

    /// Replace what a pending request offers by what the card that is about to be
    /// filed offers and shows.
    pub(crate) fn save_filed_offer(
        &self,
        principal: &str,
        request_id: &str,
        offer: &RuleOffer,
    ) -> Result<(), StoreError> {
        let offer =
            serde_json::to_string(offer).map_err(|error| StoreError::Backend(error.to_string()))?;
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE action_requests SET offered_rules_json = ?3
                 WHERE principal = ?1 AND request_id = ?2 AND status = 'pending'",
                (principal, request_id, &offer),
            )?;
            Ok(())
        })
    }

    /// Claim one of the `allowed` refilings that a request gets after Approvals
    /// restarted and withdrew its card. Answers false when they are used up, the
    /// request is no longer pending, or its approval window has closed at `now`.
    pub(crate) fn claim_transient_preview_refile(
        &self,
        principal: &str,
        request_id: &str,
        allowed: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            Ok(conn.execute(
                &format!(
                    "UPDATE action_requests
                     SET transient_preview_refiles = transient_preview_refiles + 1
                     WHERE principal = ?1 AND request_id = ?2 AND transient_preview_refiles < ?4
                       AND status = 'pending' AND {}",
                    not_over_sql("?3")
                ),
                (principal, request_id, now, allowed),
            )? == 1)
        })
    }

    /// Run the passive checkpoint SQLite runs on its own, outside any
    /// transaction, so a test can read what reaches the main database file.
    #[cfg(test)]
    pub(crate) fn checkpoint_for_test(&self) {
        self.inner
            .with_conn(|conn| {
                conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .expect("checkpoint");
    }

    pub(crate) fn settle_consent_request(
        &self,
        principal: &str,
        request_id: &str,
        state: &str,
        decider: &str,
    ) -> Result<(), StoreError> {
        if state == "withdrawn" {
            return self.inner.with_conn_fenced(|conn| {
                conn.execute("UPDATE action_requests SET status = 'cancelled' WHERE principal = ?1 AND request_id = ?2 AND status = 'pending'", (principal, request_id))?;
                Ok(())
            });
        }
        let settlement = if state == "expired" {
            ConsentSettlement::Expired {
                principal: principal.into(),
                request_id: request_id.into(),
            }
        } else {
            ConsentSettlement::Denied {
                principal: principal.into(),
                request_id: request_id.into(),
                decider: decider.into(),
            }
        };
        self.settle_consent_requests(&[settlement])
    }

    /// Settle only still-pending requests. A decline after the approval's own
    /// deadline records expiry, never a usable decision.
    pub(super) fn settle_consent_requests(
        &self,
        settlements: &[ConsentSettlement],
    ) -> Result<(), StoreError> {
        let now = now_ms();
        self.inner.with_conn_fenced(|conn| {
            for settlement in settlements {
                match settlement {
                    ConsentSettlement::Denied {
                        principal,
                        request_id,
                        decider,
                    } => {
                        conn.execute(
                            "UPDATE action_requests
                             SET status = CASE WHEN expires_at <= ?4 THEN 'expired' ELSE 'denied' END,
                                 decision = CASE WHEN expires_at <= ?4 THEN decision ELSE 'block' END,
                                 decider = CASE WHEN expires_at <= ?4 THEN decider ELSE ?1 END
                             WHERE principal = ?2 AND request_id = ?3 AND status = 'pending'",
                            rusqlite::params![decider, principal, request_id, now],
                        )?;
                    }
                    ConsentSettlement::Expired {
                        principal,
                        request_id,
                    } => {
                        conn.execute(
                            "UPDATE action_requests SET status = 'expired'
                             WHERE principal = ?1 AND request_id = ?2 AND status = 'pending'",
                            rusqlite::params![principal, request_id],
                        )?;
                    }
                }
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_reservation(
        &self,
        principal: &str,
        connection_id: &str,
        action: &str,
        grant_id: &str,
        snapshot: &SnapshotGenerations,
        approved_args_hash: &str,
        schema_hash: &str,
        expires_at: i64,
        approval_request_id: Option<&str>,
        agent_grant: Option<&PinnedGrant>,
    ) -> Result<ReservationRecord, StoreError> {
        let reservation_id = new_id("res");
        let generations = serde_json::to_string(snapshot)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO reservations
                    (reservation_id, principal, connection_id, action, snapshot_generations,
                     approved_args_hash, schema_hash, expires_at, status, created_at_ms, grant_id,
                     approval_request_id, agent_grant_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'reserved', ?9, ?10, ?11, ?12)",
                rusqlite::params![
                    reservation_id,
                    principal,
                    connection_id,
                    action,
                    generations,
                    approved_args_hash,
                    schema_hash,
                    expires_at,
                    now_ms(),
                    grant_id,
                    approval_request_id,
                    agent_grant.map(|grant| grant.grant_id.as_str()),
                ],
            )?;
            Ok(())
        })?;
        Ok(ReservationRecord {
            reservation_id,
            principal: principal.to_string(),
            connection_id: connection_id.to_string(),
            action: action.to_string(),
            grant_id: grant_id.to_string(),
            snapshot: snapshot.clone(),
            approved_args_hash: approved_args_hash.to_string(),
            schema_hash: schema_hash.to_string(),
            expires_at,
            status: "reserved".to_string(),
            agent_grant: agent_grant.cloned(),
        })
    }

    /// Judge a reservation against the rows it pinned and the rules standing at
    /// `now`. The claim and the recheck just before sending both decide here.
    /// `None` means the reservation row is gone. Changes nothing.
    fn judge_reservation_on_conn(
        &self,
        conn: &Connection,
        reservation: &ReservationRecord,
        phase: ClaimPhase,
        now: i64,
        terms: ClaimTerms<'_>,
    ) -> rusqlite::Result<Option<JudgedReservation>> {
        let read_setting = terms
            .federated
            .and_then(|(call, settings)| settings.map(|settings| (call, settings)));
        let read_setting_valid = match read_setting {
            Some((call, settings)) => {
                settings.choices().allow_remote_reads
                    && self.federated_read_setting_on_conn(conn, call, now)?
            }
            None => false,
        };
        let counts = super::fleet_guard::GRANT_COUNTS_FOR_CALL;
        #[allow(clippy::type_complexity)]
        let current: Option<(String, i64, i64, i64, i64, Option<String>, Option<i64>)> = conn
            .query_row(
                &format!(
                    "SELECT status, expires_at,
                        COALESCE((SELECT generation FROM connections
                         WHERE principal = ?1 AND connection_id = ?2), -1),
                        COALESCE((SELECT generation FROM catalog_actions
                         WHERE principal = ?1 AND connection_id = ?2 AND name = ?3), -1),
                        -- Pin the grant that authorized this reservation.
                        -- A maximum across matching grants cannot detect
                        -- the revocation of the authorizing grant whenever
                        -- another grant holds the maximum, and conversely
                        -- lets an unrelated grant invalidate work it never
                        -- authorized. A revoked grant yields NULL, which
                        -- coalesces to -1 and can never equal a stored
                        -- generation, so revocation always aborts.
                         CASE WHEN ?7 THEN
                             CASE WHEN federated_row_id IS NULL AND card_ref IS NULL
                                 AND grant_id IS NULL AND agent_grant_id IS NULL
                                 THEN 0 ELSE -1 END
                         WHEN federated_row_id IS NOT NULL THEN
                            CASE WHEN EXISTS (SELECT 1 FROM federated_rows
                                WHERE id = reservations.federated_row_id AND effect = 'allow')
                                AND grant_id IS NULL AND agent_grant_id IS NULL
                                THEN 0 ELSE -1 END
                        WHEN card_ref IS NOT NULL THEN
                            CASE WHEN grant_id IS NULL AND agent_grant_id IS NULL
                              THEN CASE WHEN ?6 THEN 0
                              WHEN EXISTS (SELECT 1 FROM federated_card_records c
                                WHERE c.card_ref=reservations.card_ref AND c.state='consumed'
                                  AND c.owner_principal=?1 AND c.subject=?2 AND c.action=?3
                                  AND c.args_digest=reservations.approved_args_hash
                                  AND c.schema_hash=reservations.schema_hash)
                              THEN 0 ELSE -1 END ELSE -1 END
                         WHEN ?8 AND grant_id IS NULL AND agent_grant_id IS NULL THEN 0
                          ELSE COALESCE((SELECT generation FROM call_grants g
                          WHERE principal = ?1 AND connection_id = ?2
                            AND (expires_at IS NULL OR expires_at > ?5)
                            AND grant_id = reservations.grant_id
                             AND (label_priority<>0 OR {counts})
                          ORDER BY label_priority LIMIT 1), -1) END,
                        approval_request_id,
                        -- The agent grant of a call made as an agent, pinned
                        -- the same way. NULL when the call named no agent
                        -- grant or the grant is gone.
                         (SELECT generation FROM grants g
                          WHERE principal = ?1 AND (expires_at IS NULL OR expires_at > ?5)
                            AND grant_id = reservations.agent_grant_id AND {counts})
                 FROM reservations
                  WHERE principal = ?1 AND reservation_id = ?4"
                ),
                (
                    reservation.principal.as_str(),
                    reservation.connection_id.as_str(),
                    reservation.action.as_str(),
                    reservation.reservation_id.as_str(),
                    now,
                    terms.consumed_search_use,
                    read_setting_valid,
                    terms.federated.is_some()
                        && terms
                            .target_rules
                            .is_some_and(TargetRuleCheck::has_destinations),
                ),
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            status,
            expires_at,
            connection,
            catalog,
            grant,
            approval_request_id,
            agent_grant,
        )) = current
        else {
            return Ok(None);
        };
        let policy = governing_policy(
            conn,
            &reservation.principal,
            &reservation.connection_id,
            &reservation.action,
            now,
        )?;
        let judged = |loss| {
            Ok(Some(JudgedReservation {
                expires_at,
                approval_request_id: approval_request_id.clone(),
                loss,
            }))
        };
        // A rule mutation invalidates reservations, but an invalidated live
        // reservation must still recognize a deny and retire its approval.
        let judge_rules = match phase {
            ClaimPhase::Reserved => {
                matches!(status.as_str(), "reserved" | "invalidated") && expires_at > now
            }
            ClaimPhase::Claimed => status == "dispatched",
        };
        if judge_rules {
            if let Some(refusal) = self.mail_refusal_on_conn(
                conn,
                &reservation.principal,
                &reservation.connection_id,
                terms.mail_agents,
                approval_request_id.as_deref(),
            )? {
                return judged(Some(AuthorityLoss::Mail(refusal)));
            }
        }
        let mut covered = true;
        if let Some(check) = terms
            .target_rules
            .filter(|_| judge_rules && !policy.as_ref().is_some_and(|row| row.effect == "block"))
        {
            if let Some((call, None)) = terms.federated.filter(|_| check.has_destinations()) {
                if super::federated_store::matching_row_on_conn(conn, call, now)?
                    .is_some_and(|row| row.effect == crate::federated::matcher::Effect::Deny)
                {
                    return judged(Some(AuthorityLoss::FederatedDenied));
                }
            }
            let matches = check.evaluate(conn, reservation)?;
            if let Some(deny) = matches.first_deny() {
                return judged(Some(AuthorityLoss::TargetDenied(deny.rule_id.clone())));
            }
            covered = !check.requires_rule_allow || matches.covers_call();
        }
        let agent_grant_unchanged = match reservation.agent_grant.as_ref() {
            Some(pinned) => agent_grant == Some(pinned.generation),
            None => true,
        };
        let in_phase = match phase {
            ClaimPhase::Reserved => status == "reserved" && expires_at > now,
            ClaimPhase::Claimed => status == "dispatched",
        };
        let current = in_phase
            && connection == reservation.snapshot.connection
            && catalog == reservation.snapshot.catalog_action
            && grant == reservation.snapshot.grant
            && policy.as_ref().map_or(0, |value| value.generation) == reservation.snapshot.policy
            && policy.as_ref().map(|value| &value.policy_id)
                == reservation.snapshot.policy_id.as_ref()
            && (read_setting.is_none() || read_setting_valid)
            && agent_grant_unchanged
            && covered;
        judged((!current).then_some(AuthorityLoss::Stale))
    }

    /// Atomically verifies a reservation's snapshot and claims it for dispatch.
    /// A successful claim returns the schema from the generation it verified.
    /// Stale/expired reserved rows are consumed so they cannot be replayed.
    ///
    /// A reservation authorized under an ordinary approval also consumes that
    /// approval here, in the same transaction: the approval must still be
    /// `approved` and unexpired, and moves to `consumed`. If another claim
    /// consumed it first, this claim fails and nothing is sent. Consuming at the
    /// claim rather than after the vendor answers means a crash, a lost reply or
    /// an unknown outcome can never leave the approval usable for a second send,
    /// while a reservation that expires or is abandoned before its claim leaves
    /// the approval untouched for a genuine retry.
    ///
    /// `attempt_request_id` is the request id of the dispatch attempt making
    /// this claim. It is recorded on the approval it consumes, because that
    /// attempt's `dispatch` audit row is where a later `tool.withdraw` reads
    /// how the call settled.
    ///
    /// A withdrawn approval is `cancelled`, not `approved`, so the approval
    /// update below matches nothing and the claim fails: the withdrawal and
    /// the claim race on the same row, and only one of them can win.
    ///
    /// `now_ms` is the governance engine's clock. It is read inside the
    /// transaction, the moment the claim is judged, so the claim and the
    /// engine's own expiry checks use one clock.
    pub(crate) fn claim_reservation(
        &self,
        reservation: &ReservationRecord,
        attempt_request_id: &str,
        now_ms: &dyn Fn() -> i64,
        terms: ClaimTerms<'_>,
    ) -> Result<ReservationClaim, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let claim_now = now_ms();
            let Some(JudgedReservation {
                expires_at,
                approval_request_id,
                mut loss,
            }) = self.judge_reservation_on_conn(
                conn,
                reservation,
                ClaimPhase::Reserved,
                claim_now,
                terms,
            )?
            else {
                return Ok(ReservationClaim::Refused(AuthorityLoss::Stale));
            };
            if let Some(approval_request_id) = approval_request_id.as_deref() {
                let waits = match terms.held_call.filter(|_| loss.is_none()) {
                    Some(call) => super::held_calls::claim_held_call_on_conn(
                        conn,
                        call,
                        approval_request_id,
                        attempt_request_id,
                    )?,
                    None => true,
                };
                if !waits {
                    // The call was taken back, or its program has ended. The
                    // approval stays: it's its Fonso's to use now.
                    loss = Some(AuthorityLoss::Stale);
                }
                match &loss {
                    Some(AuthorityLoss::Mail(crate::mail_limit::Refusal::Limited)) => {
                        super::open_questions::end_question_on_conn(
                            conn,
                            &reservation.principal,
                            approval_request_id,
                            crate::mail_limit::LIMITED_NOT_RUN,
                        )?;
                    }
                    Some(AuthorityLoss::TargetDenied(_)) => {
                        retire_target_denied_on_conn(
                            conn,
                            &reservation.principal,
                            approval_request_id,
                        )?;
                    }
                    None => {
                        // Zero rows means the approval was already consumed by
                        // another claim, lapsed, or was never approved: this
                        // reservation no longer has the consent it was issued
                        // under. A note that the approval was waiting for its
                        // session to be confirmed live is cleared, since the
                        // approval is now being sent.
                        let consumed = conn.execute(
                            &format!(
                                "UPDATE action_requests SET status = 'consumed',
                                        scope_outcome = NULL, claimed_request_id = ?4
                                 WHERE principal = ?1 AND request_id = ?2
                                   AND status = 'approved' AND {}",
                                not_over_sql("?3")
                            ),
                            (
                                reservation.principal.as_str(),
                                approval_request_id,
                                claim_now,
                                attempt_request_id,
                            ),
                        )?;
                        if consumed != 1 {
                            super::held_calls::unclaim_held_call_on_conn(
                                conn,
                                approval_request_id,
                                attempt_request_id,
                            )?;
                            loss = Some(AuthorityLoss::Stale);
                        }
                    }
                    Some(
                        AuthorityLoss::Stale
                        | AuthorityLoss::FederatedDenied
                        | AuthorityLoss::Mail(crate::mail_limit::Refusal::Unknown),
                    ) => {}
                }
            }
            let next_status = if loss.is_none() {
                "dispatched"
            } else if expires_at <= claim_now {
                "expired"
            } else {
                "invalidated"
            };
            conn.execute(
                "UPDATE reservations SET status = ?1
                 WHERE principal = ?2 AND reservation_id = ?3 AND status = 'reserved'",
                (
                    next_status,
                    reservation.principal.as_str(),
                    reservation.reservation_id.as_str(),
                ),
            )?;
            if let Some(loss) = loss {
                return Ok(ReservationClaim::Refused(loss));
            }
            // Read the schema before releasing the writer fence so a concurrent
            // catalog refresh cannot substitute a schema we did not authorize.
            let schema = conn.query_row(
                "SELECT schema_json FROM catalog_actions
                 WHERE principal = ?1 AND connection_id = ?2 AND name = ?3",
                (
                    &reservation.principal,
                    &reservation.connection_id,
                    &reservation.action,
                ),
                |row| parse_json_column(&row.get::<_, String>(0)?),
            )?;
            Ok(ReservationClaim::Claimed(schema))
        })
    }

    /// Judge a claimed reservation again just before it is sent, by the rules
    /// the claim used. The claim happened before the call waited for its
    /// connection, and anything it pinned can change during that wait. `None`
    /// means the call may go out.
    pub(crate) fn recheck_claimed_reservation(
        &self,
        reservation: &ReservationRecord,
        now: i64,
        terms: ClaimTerms<'_>,
    ) -> Result<Option<AuthorityLoss>, StoreError> {
        self.inner.with_read(|conn| {
            Ok(self
                .judge_reservation_on_conn(conn, reservation, ClaimPhase::Claimed, now, terms)?
                .map_or(Some(AuthorityLoss::Stale), |judged| judged.loss))
        })
    }

    /// Undo a claim whose call was refused before any of it left for the
    /// vendor: the reservation is invalidated and the approval it consumed is
    /// `approved` again, as if the claim itself had refused. This authorizes
    /// nothing. A retry is authorized and claimed in full, and the approval
    /// keeps its own expiry.
    ///
    /// `args` are the approved arguments. Consuming an approval whose card
    /// showed a temporary preview clears the stored ones, and a retry must
    /// find them, so they are put back until the approval settles again.
    ///
    /// With `target_denied`, a standing rule forbids the call. The approval is
    /// then retired, as the claim does, rather than made usable.
    pub(crate) fn undo_unsent_claim(
        &self,
        principal: &str,
        reservation_id: &str,
        attempt_request_id: &str,
        args: &Value,
        target_denied: bool,
        mail_limited: bool,
    ) -> Result<(), StoreError> {
        let args = (!target_denied)
            .then(|| serde_json::to_string(args))
            .transpose()
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        self.inner.with_conn_fenced(|conn| {
            let approval: Option<String> = conn
                .query_row(
                    "UPDATE reservations SET status = 'invalidated'
                     WHERE principal = ?1 AND reservation_id = ?2 AND status = 'dispatched'
                     RETURNING approval_request_id",
                    (principal, reservation_id),
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            let Some(approval) = approval else {
                return Ok(());
            };
            // Matching the attempt leaves alone an approval that some other
            // claim or refusal consumed.
            let restored = conn.execute(
                "UPDATE action_requests SET status = 'approved', claimed_request_id = NULL,
                        settled_outcome = NULL, settled_at_ms = NULL,
                        args_snapshot = CASE WHEN transient_preview_refiles IS NULL
                            THEN args_snapshot ELSE COALESCE(?4, args_snapshot) END
                 WHERE principal = ?1 AND request_id = ?2
                   AND status = 'consumed' AND claimed_request_id = ?3",
                rusqlite::params![principal, approval, attempt_request_id, args],
            )?;
            if restored == 1 {
                super::held_calls::unclaim_held_call_on_conn(conn, &approval, attempt_request_id)?;
            }
            if restored == 1 && target_denied {
                retire_target_denied_on_conn(conn, principal, &approval)?;
            }
            if restored == 1 && mail_limited {
                super::open_questions::end_question_on_conn(
                    conn,
                    principal,
                    &approval,
                    crate::mail_limit::LIMITED_NOT_RUN,
                )?;
            }
            Ok(())
        })
    }

    pub fn reservation(
        &self,
        principal: &str,
        reservation_id: &str,
    ) -> Result<Option<ReservationRecord>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT reservation_id, principal, connection_id, action,
                        snapshot_generations, approved_args_hash, schema_hash, expires_at, status,
                        grant_id
                 FROM reservations WHERE principal = ?1 AND reservation_id = ?2",
                (principal, reservation_id),
                |row| {
                    let generations: String = row.get(4)?;
                    Ok(ReservationRecord {
                        reservation_id: row.get(0)?,
                        principal: row.get(1)?,
                        connection_id: row.get(2)?,
                        action: row.get(3)?,
                        grant_id: row.get::<_, Option<String>>(9)?.unwrap_or_default(),
                        snapshot: parse_json_column(&generations)?,
                        approved_args_hash: row.get(5)?,
                        schema_hash: row.get(6)?,
                        expires_at: row.get(7)?,
                        status: row.get(8)?,
                        // The reservation read-back serves inspection, not the
                        // claim, which always uses the in-memory pin.
                        agent_grant: None,
                    })
                },
            )
            .optional()
        })
    }

    /// Mark a reservation that will not be claimed as invalidated, so it can
    /// never be claimed later. Used when a stored approval's scope re-check
    /// stops a send before the claim.
    pub(crate) fn abandon_reservation(
        &self,
        principal: &str,
        reservation_id: &str,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE reservations SET status = 'invalidated'
                 WHERE principal = ?1 AND reservation_id = ?2 AND status = 'reserved'",
                (principal, reservation_id),
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod attempt_outcome_tests {
    use super::*;

    /// Catches a withdrawn call that hears "unknown", because the clock was set
    /// back between asking and sending.
    #[test]
    fn the_outcome_of_an_attempt_from_before_its_request_is_found() {
        for (back_ms, expected) in [(30_000, "completed"), (90_000, WITHDRAW_OUTCOME_UNKNOWN)] {
            let store = crate::test_scratch::open_store(&plexus_store_descriptor(
                crate::test_scratch::store_path(),
            ))
            .unwrap();
            let asked = 1_000_000;
            store.sql_for_test(|conn| {
                conn.execute(
                    "INSERT INTO action_requests (principal,request_id,connection_id,action,
                        args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,
                        claimed_request_id,call_key)
                     VALUES ('p','held','c','send','{}','hash','carrier','consumed',?1,?1,
                        'attempt','key')",
                    [asked],
                )?;
                conn.execute(
                    "INSERT INTO audit_journal (ts,principal,actor,acting_principal,connection_id,
                        action,decision,reason_code,gate,request_id,outcome)
                     VALUES (?1,'p','p','p','c','send','allow','sent','dispatch','attempt',
                        'completed')",
                    [asked - back_ms],
                )
            });
            assert_eq!(
                store.withdraw_keyed_request("carrier", "key").unwrap(),
                WithdrawAnswer::AlreadyStarted {
                    outcome: expected.into()
                },
                "{back_ms} ms"
            );
        }
    }

    /// Withdrawing a call looks its outcome up while it holds the only write
    /// lock, so the lookup reads the request's own time span and nothing else.
    #[test]
    fn the_outcome_of_an_attempt_is_sought_by_time() {
        let store = crate::test_scratch::open_store(&plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        let plan: Vec<String> = store.sql_for_test(|conn| {
            conn.prepare(&format!("EXPLAIN QUERY PLAN {ATTEMPT_OUTCOME_SQL}"))?
                .query_map(("p", "r", 1, 2), |row| row.get(3))?
                .collect()
        });
        assert_eq!(
            plan[0],
            "SEARCH audit_journal USING INDEX idx_audit_principal_ts (principal=? AND ts>? AND ts<?)"
        );
    }
}
