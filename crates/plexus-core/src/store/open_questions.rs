//! Requests that wait for the person longer than the call that raised them: whose card it is,
//! who holds the request now, and how it ends when its reason is gone.

use super::requests_store::{
    decide_action_request_on_conn, map_action_request_row, ACTION_REQUEST_COLUMNS,
};
use super::target_rules::{match_target_rules_on_conn, TargetRuleMatches};
use super::*;
use crate::consent_card::CONSENT_CARD_DECIDER_PREFIX;
use crate::targets::Target;

/// How long the Fonso can use a yes, counted from the person's answer.
pub(crate) const YES_MS: i64 = 10 * 60 * 1000;
/// How long a card waits for the person. It's also the longest time that Approvals takes.
pub(crate) const QUESTION_MS: i64 = AUDIT_MILLIS_PER_DAY;
/// What an end may lie beyond its time, for a clock that was put back a little.
const CLOCK_STEP_MS: i64 = 60_000;
/// How long to wait before a card that couldn't be closed is tried again.
const CLOSE_AGAIN_MS: i64 = 60_000;

/// Whether something that may live for `lives_ms` is over at `now`. An end that is further away
/// than that was written while the clock was wrong, so nobody knows how old it really is.
pub(crate) fn is_over(ends_at: i64, lives_ms: i64, now: i64) -> bool {
    ends_at <= now || ends_too_late(ends_at, lives_ms, now)
}

pub(super) fn ends_too_late(ends_at: i64, lives_ms: i64, now: i64) -> bool {
    ends_at.saturating_sub(now) > lives_ms.saturating_add(CLOCK_STEP_MS)
}

/// The SQL condition for an `action_requests` row that isn't over at `now`, as [`is_over`]
/// judges it: a question and a yes have different times.
pub(super) fn not_over_sql(now: &str) -> String {
    format!(
        "(expires_at > {now} AND expires_at <= {now} + {CLOCK_STEP_MS}
          + CASE status WHEN 'approved' THEN {YES_MS} ELSE {QUESTION_MS} END)"
    )
}

impl ActionRequestRecord {
    /// Whether a change here ended this question. The person's answer isn't in it, so it says
    /// nothing about the next same call.
    pub(super) fn was_ended_here(&self) -> bool {
        self.status == REQUEST_CANCELLED && self.scope_outcome.is_some()
    }

    /// Whether it ended because its card offered a permission that can't count any more.
    pub(crate) fn is_outdated(&self) -> bool {
        self.scope_outcome.as_deref() == Some(OFFER_OUTDATED)
    }

    /// Whether the time of this question, or of its yes, is over at `now`.
    pub(crate) fn is_over(&self, now: i64) -> bool {
        let lives = if self.status == "approved" {
            YES_MS
        } else {
            QUESTION_MS
        };
        is_over(self.expires_at, lives, now)
    }
}

/// Why a question ended whose card offers a permission that a removal has overtaken. The person
/// hasn't decided anything, so the same call may ask again.
const OFFER_OUTDATED: &str = "not_run:offer_outdated";
/// What the caller of such a question hears.
pub(crate) const OUTDATED: &str = "outdated";

/// A card at Approvals, and the session on whose route it was filed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CardPlace {
    pub id: String,
    pub scope: CallScope,
}

/// Whether a call still waits for the answer on a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardCaller {
    Waits,
    /// No call waits, and Approvals has yet to hear it.
    Gone,
    /// No call waits. Approvals tells the Fonso when the person answers.
    Detached,
}

/// A card that is to be closed because its request has ended here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CardToClose {
    pub place: CardPlace,
    /// The person said yes to it, so it can only say that nothing was done.
    pub approved: bool,
    /// The person stopped what had asked.
    pub person_stopped: bool,
}

/// A request that the person's answer can still do something for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenQuestion {
    pub principal: String,
    pub request_id: String,
    pub card_id: String,
    /// The Fonso whose question it is.
    pub agent_id: Option<String>,
    /// A held call waits although the request is decided, so it's this module's turn.
    pub is_answered: bool,
    /// Approvals hasn't heard yet that no call waits any more.
    pub is_left: bool,
}

/// The session of a card, with what a call to Approvals needs of it.
fn card_scope(owner: String, scope_ref: String, epoch: i64) -> CallScope {
    CallScope {
        owner,
        scope_ref,
        scope_epoch: epoch_from_sql(epoch),
        kind: None,
        parent: None,
        parent_state: None,
        agent_id: None,
        flow_id: None,
        delegates: false,
        owner_authorized: false,
    }
}

/// Remember to close the card of a request that ends in this transaction. A request without a
/// card, or whose card belongs to no session, leaves nothing to close.
pub(super) fn close_card_later_on_conn(
    conn: &Connection,
    principal: &str,
    request_id: &str,
    approved: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO cards_to_close(elicitation_id, scope_owner, scope_ref, scope_epoch, approved,
                                    ends_at_ms)
         SELECT elicitation_id, COALESCE(card_scope_owner, scope_owner),
                COALESCE(card_scope_ref, scope_ref), COALESCE(card_scope_epoch, scope_epoch),
                ?3, MIN(expires_at, ?4)
         FROM action_requests
         WHERE principal=?1 AND request_id=?2 AND elicitation_id IS NOT NULL
           AND COALESCE(card_scope_owner, scope_owner) IS NOT NULL
         ON CONFLICT(elicitation_id) DO NOTHING",
        // No card is open for longer than this, whatever a wrong clock wrote.
        (
            principal,
            request_id,
            approved,
            now_ms().saturating_add(QUESTION_MS),
        ),
    )?;
    Ok(())
}

/// End one open request without a send: `why` is written down as the reason, the calls that wait
/// for it hear that they never ran, and its card is closed. This is the only way in which a
/// change here ends a question.
pub(super) fn end_question_on_conn(
    conn: &Connection,
    principal: &str,
    request_id: &str,
    why: &str,
) -> rusqlite::Result<()> {
    let mail_held = if why == crate::mail_limit::LIMITED_NOT_RUN {
        conn.prepare_cached(
            "SELECT carrier, call_key FROM held_program_calls
                             WHERE principal=?1 AND request_id=?2 AND state='waiting'",
        )?
        .query_map((principal, request_id), |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let ended: Option<bool> = conn
        .query_row(
            "UPDATE action_requests SET status='cancelled', scope_outcome=?3
             WHERE principal=?1 AND request_id=?2 AND status IN ('pending','approved')
             RETURNING COALESCE(decider = ?4 || elicitation_id, 0)",
            (principal, request_id, why, CONSENT_CARD_DECIDER_PREFIX),
            |row| row.get(0),
        )
        .optional()?;
    let Some(approved) = ended else {
        return Ok(());
    };
    if why == OFFER_OUTDATED {
        // The trigger has just written that these calls were withdrawn.
        conn.execute(
            "UPDATE late_results SET outcome=?3 WHERE kind='not_started' AND event_id IN (
                 SELECT 'held:' || carrier || ':' || call_key FROM held_program_calls
                 WHERE principal=?1 AND request_id=?2 AND state='ended' AND reason='withdrawn')",
            (principal, request_id, OUTDATED),
        )?;
    }
    for (carrier, key) in mail_held {
        let code = crate::mail_limit::LIMITED_CODE;
        // The end trigger normally calls a cancellation a withdrawal. These
        // calls were stopped by the restriction, not withdrawn by the caller.
        conn.execute("UPDATE held_program_calls SET reason=?3 WHERE carrier=?1 AND call_key=?2 AND state='ended'",
            (&carrier, &key, code))?;
        conn.execute(
            "UPDATE late_results SET reason=?3, outcome=?3
                      WHERE event_id='held:' || ?1 || ':' || ?2 AND kind='not_started'",
            (&carrier, &key, code),
        )?;
    }
    close_card_later_on_conn(conn, principal, request_id, approved)
}

/// End the requests whose time is over, and close the card of a yes that nobody used. The card
/// of a question runs out by itself, unless a wrong clock wrote its end and it lies ahead.
///
/// An approval that waits for a retry is ended by that retry, which also tells the person's card
/// that nothing was sent.
pub(super) fn expire_requests_on_conn(
    conn: &Connection,
    now: i64,
    limit: i64,
) -> rusqlite::Result<()> {
    let ended: Vec<(String, String, bool, bool)> = conn
        .prepare_cached(&format!(
            "UPDATE action_requests SET status='expired'
             WHERE (principal,request_id) IN (SELECT principal,request_id FROM action_requests
                 WHERE status IN ('pending','approved') AND NOT {}
                   AND scope_outcome IS NOT 'approved_waiting' ORDER BY expires_at LIMIT ?2)
             RETURNING principal, request_id, COALESCE(decider = ?3 || elicitation_id, 0),
                       expires_at>?1",
            not_over_sql("?1")
        ))?
        .query_map((now, limit, CONSENT_CARD_DECIDER_PREFIX), |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (principal, request_id, approved, is_still_open) in ended {
        if approved || is_still_open {
            close_card_later_on_conn(conn, &principal, &request_id, approved)?;
        }
    }
    Ok(())
}

/// The open requests with a card. One that can't be read is left out: nobody can approve it, and
/// it must not keep the person from removing a permission.
fn open_requests_on_conn(conn: &Connection) -> rusqlite::Result<Vec<ActionRequestRecord>> {
    let mut statement = conn.prepare_cached(&format!(
        "SELECT {ACTION_REQUEST_COLUMNS} FROM action_requests
         WHERE status IN ('pending','approved') AND elicitation_id IS NOT NULL
         ORDER BY created_at_ms"
    ))?;
    let mut rows = statement.query([])?;
    let mut open = Vec::new();
    while let Some(row) = rows.next()? {
        open.extend(map_action_request_row(row).ok());
    }
    Ok(open)
}

/// What this computer's rules say about a held call now. `None` when the tool isn't the one any
/// more that the person was asked about, or its arguments can't be judged.
pub(super) fn live_rules_for_request_on_conn(
    conn: &Connection,
    request: &ActionRequestRecord,
) -> rusqlite::Result<Option<(Vec<Target>, TargetRuleMatches)>> {
    let Some(offer) = &request.rule_offer else {
        return Ok(None);
    };
    let live = super::recipients_store::live_declaration_on_conn(
        conn,
        &request.principal,
        &request.connection_id,
        &request.action,
    )
    .optional()?;
    let Some((schema, declaration)) = live else {
        return Ok(None);
    };
    if schema != request.schema_hash || declaration.hash() != offer.declaration_hash {
        return Ok(None);
    }
    let holder = offer.holder.as_rule_holder();
    if let Some(sender) = &offer.email_sender {
        let Ok((_, targets)) =
            crate::consent_card::email::build(&request.args_snapshot, sender, &request.action)
        else {
            return Ok(None);
        };
        let matches = super::email_rules::match_rules_and_denies_on(
            conn,
            &request.principal,
            &request.connection_id,
            &request.action,
            &holder,
            sender,
            &targets,
        )?;
        return Ok(Some((targets, matches)));
    }
    let targets = declaration
        .targets
        .as_ref()
        .map(|targets| crate::targets::collect_targets(targets, &request.args_snapshot))
        .transpose();
    let Ok(targets) = targets.map(Option::unwrap_or_default) else {
        return Ok(None);
    };
    let matches = match_target_rules_on_conn(
        conn,
        &request.principal,
        &request.connection_id,
        &request.action,
        &holder,
        &targets,
    )?;
    Ok(Some((targets, matches)))
}

/// Why a yes to this request couldn't lead to anything any more, or `None` while it could.
///
/// A sign-in that has ended is no reason: the person can sign in and then say yes. What isn't
/// seen here is found when the call is authorized again after the yes.
fn lost_reason_on_conn(
    conn: &Connection,
    request: &ActionRequestRecord,
    now: i64,
) -> rusqlite::Result<Option<&'static str>> {
    let connection = (&request.principal, &request.connection_id);
    let status: Option<String> = conn
        .query_row(
            "SELECT status FROM connections WHERE principal=?1 AND connection_id=?2",
            connection,
            |row| row.get(0),
        )
        .optional()?;
    if matches!(status.as_deref(), None | Some("revoked" | "disabled")) {
        return Ok(Some("not_run:connection_removed"));
    }
    let active = conn
        .query_row(
            &format!(
                "SELECT {CATALOG_ACTION_COLUMNS} FROM catalog_actions
                 WHERE principal=?1 AND connection_id=?2 AND name=?3"
            ),
            (&request.principal, &request.connection_id, &request.action),
            map_catalog_action_row,
        )
        .optional()?
        .is_some_and(|action| action.status == "active");
    if !active {
        return Ok(Some("not_run:tool_unavailable"));
    }
    let agent = request
        .rule_offer
        .as_ref()
        .and_then(|offer| offer.holder.agent_id());
    if let Some(agent) = agent {
        if catalog_plugins::agent_may_use_on_conn(conn, &request.connection_id, agent)?
            == Some(false)
        {
            return Ok(Some("not_run:access_removed"));
        }
    }
    let blocked = governing_policy(
        conn,
        &request.principal,
        &request.connection_id,
        &request.action,
        now,
    )?
    .is_some_and(|policy| policy.effect == "block");
    if blocked {
        return Ok(Some("not_run:blocked"));
    }
    match live_rules_for_request_on_conn(conn, request)? {
        None => return Ok(Some("not_run:tool_changed")),
        Some((_, matches)) if matches.first_deny().is_some() => {
            return Ok(Some("not_run:target_denied"))
        }
        Some(_) => {}
    }
    // After a yes only the one call is left to do, and no removal is about that.
    let signable = request
        .rule_offer
        .as_ref()
        .filter(|_| request.status == "pending")
        .and_then(|offer| offer.reach.as_ref()?.signed.as_ref());
    if let Some(signable) = signable {
        if fleet_guard::is_overtaken_on_conn(conn, signable)? {
            return Ok(Some(OFFER_OUTDATED));
        }
    }
    Ok(None)
}

/// End every open question whose reason this transaction took away. Call it after the change.
/// Without an open question it's one read of an index.
pub(super) fn end_unfounded_questions_on_conn(conn: &Connection) -> rusqlite::Result<()> {
    let now = now_ms();
    for request in open_requests_on_conn(conn)? {
        if let Some(why) = lost_reason_on_conn(conn, &request, now)? {
            end_question_on_conn(conn, &request.principal, &request.request_id, why)?;
        }
    }
    Ok(())
}

pub(super) fn end_questions_of_agent_on_conn(
    conn: &Connection,
    agent: &str,
) -> rusqlite::Result<()> {
    for request in open_requests_on_conn(conn)? {
        if request.agent_id() == Some(agent) {
            end_question_on_conn(
                conn,
                &request.principal,
                &request.request_id,
                "not_run:fonso_gone",
            )?;
        }
    }
    Ok(())
}

/// The person has just said "always", with the card of `answered`. Every other open question of
/// the same Fonso that this covers is approved with it, and its card is closed: nobody should
/// have to answer the rest of the row.
pub(super) fn approve_covered_on_conn(
    conn: &Connection,
    answered: &ActionRequestRecord,
    decider: &str,
    now: i64,
) -> rusqlite::Result<()> {
    let Some(holder) = answered.rule_offer.as_ref().map(|offer| &offer.holder) else {
        return Ok(());
    };
    for other in open_requests_on_conn(conn)? {
        let same_fonso = other.rule_offer.as_ref().map(|offer| &offer.holder) == Some(holder)
            && holder.agent_id().is_some();
        if other.request_id == answered.request_id
            || other.status != "pending"
            || other.principal != answered.principal
            || other.connection_id != answered.connection_id
            || !same_fonso
        {
            continue;
        }
        let covered = live_rules_for_request_on_conn(conn, &other)?
            .is_some_and(|(_, matches)| matches.covers_call());
        if !covered {
            continue;
        }
        // An email is sent only with the yes on its own card, so it names that one.
        let own = other
            .elicitation_id
            .as_ref()
            .filter(|_| {
                other
                    .rule_offer
                    .as_ref()
                    .is_some_and(|offer| offer.email_sender.is_some())
            })
            .map(|id| format!("{CONSENT_CARD_DECIDER_PREFIX}{id}"));
        let decided = decide_action_request_on_conn(
            conn,
            &other.principal,
            &other.request_id,
            true,
            own.as_deref().unwrap_or(decider),
            now,
        )?;
        if decided {
            close_card_later_on_conn(conn, &other.principal, &other.request_id, false)?;
        }
    }
    Ok(())
}

impl PlexusStore {
    /// The card of a request, with the session that filed it and whether a call waits for it.
    pub(crate) fn card_place(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<Option<(CardPlace, CardCaller)>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT elicitation_id, COALESCE(card_scope_owner, scope_owner),
                        COALESCE(card_scope_ref, scope_ref),
                        COALESCE(card_scope_epoch, scope_epoch), card_caller
                 FROM action_requests
                 WHERE principal=?1 AND request_id=?2 AND elicitation_id IS NOT NULL
                   AND COALESCE(card_scope_owner, scope_owner) IS NOT NULL",
                (principal, request_id),
                |row| {
                    let place = CardPlace {
                        id: row.get(0)?,
                        scope: card_scope(row.get(1)?, row.get(2)?, row.get(3)?),
                    };
                    let caller = match row.get::<_, String>(4)?.as_str() {
                        "gone" => CardCaller::Gone,
                        "detached" => CardCaller::Detached,
                        _ => CardCaller::Waits,
                    };
                    Ok((place, caller))
                },
            )
            .optional()
        })
    }

    /// Whether the card of a request was filed for a call of a code program.
    pub(crate) fn is_card_of_program(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM action_requests r
                 WHERE r.principal=?1 AND r.request_id=?2 AND (
                     (json_extract(r.routing_context,'$.plugin_run_id') IS NOT NULL
                      AND r.card_scope_owner=r.scope_owner AND r.card_scope_ref=r.scope_ref
                      AND r.card_scope_epoch=r.scope_epoch)
                     OR EXISTS(SELECT 1 FROM held_program_calls h
                         WHERE h.principal=r.principal AND h.request_id=r.request_id
                           AND h.scope_owner=r.card_scope_owner AND h.scope_ref=r.card_scope_ref
                           AND h.scope_epoch=r.card_scope_epoch)))",
                (principal, request_id),
                |row| row.get(0),
            )
        })
    }

    /// Approvals has a card for this request, filed on the route of `scope` for a call that
    /// waits.
    pub(crate) fn card_filed(
        &self,
        principal: &str,
        request_id: &str,
        elicitation_id: &str,
        scope: &CallScope,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let ended_by_mail = conn
                .query_row(
                    "UPDATE action_requests SET elicitation_id=?3, card_scope_owner=?4,
                        card_scope_ref=?5, card_scope_epoch=?6, card_caller='waits'
                 WHERE principal=?1 AND request_id=?2
                 RETURNING status='cancelled' AND scope_outcome IS ?7",
                    (
                        principal,
                        request_id,
                        elicitation_id,
                        &scope.owner,
                        &scope.scope_ref,
                        epoch_to_sql(scope.scope_epoch),
                        crate::mail_limit::LIMITED_NOT_RUN,
                    ),
                    |row| row.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false);
            // The owner can restrict mail while Approvals is returning a new
            // card ID. The restriction transaction had no card to close then.
            if ended_by_mail {
                close_card_later_on_conn(conn, principal, request_id, false)?;
            }
            Ok(())
        })
    }

    /// Approvals knows that no call waits for this card. A held call that came meanwhile keeps
    /// it.
    pub(crate) fn card_detached(
        &self,
        principal: &str,
        request_id: &str,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            if !super::held_calls::is_waited_for_on_conn(conn, principal, request_id)? {
                conn.execute(
                    "UPDATE action_requests SET card_caller='detached'
                     WHERE principal=?1 AND request_id=?2",
                    (principal, request_id),
                )?;
            }
            Ok(())
        })
    }

    /// Give an open request to another call of the same Fonso: from now on it is sent under that
    /// call's session and run. Answers false when the request has ended.
    pub(crate) fn give_request_to(
        &self,
        principal: &str,
        request_id: &str,
        scope: &RequestScope,
        run_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            Ok(conn.execute(
                "UPDATE action_requests SET agent_id=?3, scope_owner=?4, scope_ref=?5,
                        scope_epoch=?6, scope_delegates=?7, scope_owner_authorized=?8,
                        scope_flow_id=?9,
                        card_scope_owner=COALESCE(card_scope_owner, scope_owner),
                        card_scope_ref=COALESCE(card_scope_ref, scope_ref),
                        card_scope_epoch=COALESCE(card_scope_epoch, scope_epoch),
                        routing_context=CASE
                            WHEN routing_context IS NULL THEN NULL
                            WHEN ?10 IS NULL THEN json_remove(routing_context,'$.plugin_run_id')
                            ELSE json_set(routing_context,'$.plugin_run_id',?10) END
                 WHERE principal=?1 AND request_id=?2 AND status IN ('pending','approved')",
                rusqlite::params![
                    principal,
                    request_id,
                    scope.agent_id,
                    scope.owner,
                    scope.scope_ref,
                    epoch_to_sql(scope.scope_epoch),
                    scope.delegates,
                    scope.owner_authorized,
                    scope.flow_id,
                    run_id,
                ],
            )? == 1)
        })
    }

    /// Every request with a card that hasn't ended, and every held call that still has to hear
    /// how its request ended, oldest first.
    pub fn open_questions(&self) -> Result<Vec<OpenQuestion>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(
                "SELECT principal, request_id, elicitation_id, agent_id,
                        status<>'pending' AND EXISTS(SELECT 1 FROM held_program_calls h
                            WHERE h.principal=r.principal AND h.request_id=r.request_id
                              AND h.state='waiting'),
                        status='pending' AND card_caller='gone', created_at_ms
                 FROM action_requests r
                 WHERE status IN ('pending','approved') AND elicitation_id IS NOT NULL
                 UNION
                 SELECT r.principal, r.request_id, r.elicitation_id, r.agent_id, 1, 0,
                        r.created_at_ms
                 FROM held_program_calls h JOIN action_requests r
                   ON r.principal=h.principal AND r.request_id=h.request_id
                 WHERE h.state='waiting' AND r.status='consumed' AND r.elicitation_id IS NOT NULL
                 ORDER BY 7",
            )?
            .query_map([], |row| {
                Ok(OpenQuestion {
                    principal: row.get(0)?,
                    request_id: row.get(1)?,
                    card_id: row.get(2)?,
                    agent_id: row.get(3)?,
                    is_answered: row.get(4)?,
                    is_left: row.get(5)?,
                })
            })?
            .collect()
        })
    }

    pub fn is_question_card(&self, elicitation_id: &str) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM action_requests WHERE elicitation_id=?1
                     AND status IN ('pending','approved'))",
                [elicitation_id],
                |row| row.get(0),
            )
        })
    }

    /// End the questions whose time is over, and those whose reason went with a change that
    /// didn't say so itself.
    pub fn end_overdue_questions(&self, now: i64) -> Result<(), StoreError> {
        if self.open_questions()?.is_empty() {
            return Ok(());
        }
        self.inner.with_conn_fenced(|conn| {
            expire_requests_on_conn(conn, now, CEREMONY_RETENTION_BATCH_ROWS)?;
            end_unfounded_questions_on_conn(conn)
        })
    }

    /// The Fonso is archived or lives on another computer now.
    pub fn end_questions_of_agent(&self, agent: &str) -> Result<(), StoreError> {
        self.inner
            .with_conn_fenced(|conn| end_questions_of_agent_on_conn(conn, agent))
    }

    /// The card of an ended request couldn't be closed now.
    pub(crate) fn close_card_later(&self, request: &ActionRequestRecord) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            close_card_later_on_conn(conn, &request.principal, &request.request_id, false)
        })
    }

    /// The next card to close. It stays on the list until [`Self::card_closed`], so a stop in
    /// between, or Approvals being away, leaves no open card behind.
    pub(crate) fn next_card_to_close(&self, now: i64) -> Result<Option<CardToClose>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT elicitation_id, scope_owner, scope_ref, scope_epoch, approved,
                        EXISTS(SELECT 1 FROM action_requests ended
                               WHERE ended.elicitation_id=cards_to_close.elicitation_id
                                 AND ended.scope_outcome='not_run:person_stopped')
                 FROM cards_to_close WHERE try_at_ms<=?1 OR try_at_ms>?1+?2
                 ORDER BY try_at_ms, rowid LIMIT 1",
                (now, CLOSE_AGAIN_MS),
                |row| {
                    Ok(CardToClose {
                        place: CardPlace {
                            id: row.get(0)?,
                            scope: card_scope(row.get(1)?, row.get(2)?, row.get(3)?),
                        },
                        approved: row.get(4)?,
                        person_stopped: row.get(5)?,
                    })
                },
            )
            .optional()
        })
    }

    pub(crate) fn card_closed(&self, elicitation_id: &str) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM cards_to_close WHERE elicitation_id=?1",
                [elicitation_id],
            )?;
            Ok(())
        })
    }

    /// Try this card again later, unless it has run out by itself until then.
    pub(crate) fn card_not_closed(&self, elicitation_id: &str, now: i64) -> Result<(), StoreError> {
        let again = now.saturating_add(CLOSE_AGAIN_MS);
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM cards_to_close WHERE elicitation_id=?1 AND ends_at_ms<=?2",
                (elicitation_id, again),
            )?;
            conn.execute(
                "UPDATE cards_to_close SET try_at_ms=?2 WHERE elicitation_id=?1",
                (elicitation_id, again),
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
#[path = "open_questions_tests.rs"]
mod tests;
