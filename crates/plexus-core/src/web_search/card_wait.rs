//! Settle one spending approval without retaining vendor-dispatch authority.

use super::{
    budget, CallAudit, WebSearchQuery, WebSearchRefusal, WebSearchResponse, WebSearchService,
};
use crate::credentials::CredentialSource;
use crate::federated::{card::CallerIdentity, FederatedCaller};
use crate::governance::GovernanceEngine;
use crate::scope::CallScope;
use crate::storage::web_search_card_wait::WaitingSearchRow;
use crate::storage::{new_id, PlexusStore, RelayOrigin};
use crate::transport::{TransmissionState, Transport};
use cortexkit_role_budget as contract;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const WEB_SEARCH_REPLY_MAX_MS: u64 = 300_000;
const CARD_WAIT: Duration = Duration::from_secs(180);
const DISPATCH_MARGIN: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_secs(2);
const POLL_MS: i64 = 2_000;
const CARD_LIFETIME_MS: i64 = 24 * 60 * 60 * 1_000;

#[cfg(test)]
mod tests;

/// Route-local cancellation of the synchronous card wait, by CANCEL or by the
/// route closing. Checking the flag under the same lock as the timed sleep
/// prevents a missed wakeup.
#[derive(Default)]
pub struct CardWaitCancellation {
    cancelled: Mutex<bool>,
    wake: Condvar,
    /// Run once by [`Self::cancel`]; see [`Self::on_cancel`].
    hooks: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl CardWaitCancellation {
    pub fn cancel(&self) {
        let mut cancelled = self.cancelled.lock().unwrap_or_else(|e| e.into_inner());
        *cancelled = true;
        let hooks = std::mem::take(&mut *self.hooks.lock().unwrap_or_else(|e| e.into_inner()));
        self.wake.notify_all();
        drop(cancelled);
        for hook in hooks {
            hook();
        }
    }

    /// Run `hook` when the request is cancelled, or now if it already was.
    /// Other waits that are not card waits use this to stop at once.
    pub fn on_cancel(&self, hook: impl FnOnce() + Send + 'static) {
        let cancelled = self.cancelled.lock().unwrap_or_else(|e| e.into_inner());
        if *cancelled {
            drop(cancelled);
            hook();
        } else {
            self.hooks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Box::new(hook));
        }
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancelled.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sleep(&self, duration: Duration) {
        drop(
            self.wake
                .wait_timeout_while(
                    self.cancelled.lock().unwrap_or_else(|e| e.into_inner()),
                    duration,
                    |cancelled| !*cancelled,
                )
                .unwrap_or_else(|e| e.into_inner()),
        );
    }
}

/// Facts from the admitted route, never from tool arguments.
pub struct SearchCall<'a> {
    pub principal: &'a str,
    pub scope: Option<&'a CallScope>,
    pub relay_origin: Option<&'a RelayOrigin>,
    pub federated: Option<&'a FederatedCaller>,
    pub federated_wait: Option<(bool, Instant)>,
    pub budget_attribution: Option<&'a budget::Attribution>,
    /// Arrival at the route, including any time queued before search began.
    pub started_at: Option<Instant>,
    pub deadline: Instant,
    /// The caller's own deadline covers the wait for the person's answer.
    pub wait_for_spending_card: bool,
    pub cancellation: Option<Arc<CardWaitCancellation>>,
    /// Wire callers commit the handoff only once they can queue the reply.
    pub defer_handoff: bool,
}

impl SearchCall<'_> {
    pub(super) fn consent_deadline(&self) -> Option<(bool, Instant)> {
        // The reply includes consent, the spending wait and vendor dispatch.
        // Bound federated consent rather than letting it use time meant for
        // dispatch after a person approves the price.
        self.federated_wait.map(|(declared, deadline)| {
            let cap = wait_cutoff(self.deadline)
                .checked_sub(CARD_WAIT)
                .unwrap_or(self.deadline);
            (declared, deadline.min(cap))
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct StoredSearch {
    pub query: WebSearchQuery,
    pub vendor_args: Value,
    pub provider: String,
    pub connection_id: String,
    pub connection_owner: String,
    pub schema_hash: String,
    pub route: super::routing::RouteRef,
    pub prices_results: bool,
    pub decision_id: String,
    pub routing_facts: super::routing::DescribeFacts,
    pub card: budget::SpendingCard,
}

pub(super) fn caller_key(audit: &CallAudit) -> String {
    // The stamped agent is identity even when it conveys no connector grant.
    // The canonical federated identity excludes changeable display metadata.
    serde_json::json!([
        audit.search.caller,
        audit
            .search
            .scope
            .as_ref()
            .and_then(|scope| scope.agent_id.as_deref()),
        audit
            .federated
            .as_ref()
            .map(|authority| CallerIdentity::from(&authority.caller)),
    ])
    .to_string()
}

/// The time source for waits inside a call that a CANCEL must end at once.
#[derive(Default)]
pub(crate) struct WaitClock {
    #[cfg(any(test, feature = "test-support"))]
    simulated: Option<SimulatedClock>,
}

#[cfg(any(test, feature = "test-support"))]
struct SimulatedClock {
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
    sleep: Arc<dyn Fn(Duration) + Send + Sync>,
}

impl WaitClock {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn simulated(
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
        sleep: Arc<dyn Fn(Duration) + Send + Sync>,
    ) -> Self {
        Self {
            simulated: Some(SimulatedClock { now, sleep }),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(simulated) = &self.simulated {
            return (simulated.now)();
        }
        Instant::now()
    }

    /// Wait for `duration`, or until `token` is cancelled.
    pub(crate) fn sleep(&self, token: &CardWaitCancellation, duration: Duration) {
        if duration.is_zero() || token.is_cancelled() {
            return;
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(simulated) = &self.simulated {
            (simulated.sleep)(duration);
            return;
        }
        token.sleep(duration);
    }
}

pub(super) fn wait_cutoff(deadline: Instant) -> Instant {
    deadline
        .checked_sub(super::WEB_SEARCH_ATTEMPT_BOUND + DISPATCH_MARGIN)
        .unwrap_or(deadline)
}

/// Whether a whole vendor attempt still fits before `deadline`.
pub(crate) fn dispatch_fits(deadline: Instant, now: Instant) -> bool {
    deadline.saturating_duration_since(now) >= super::WEB_SEARCH_ATTEMPT_BOUND
}

fn spend_limit_reached(card: &budget::SpendingCard) -> WebSearchRefusal {
    let mut detail = contract::SpendLimitReached::new(card.limit.clone());
    detail.card_id = Some(card.card_id.clone());
    WebSearchRefusal::SpendLimitReached {
        detail: Some(Box::new(detail)),
    }
}

struct ClaimedSearch {
    resume_id: String,
    search: StoredSearch,
    expires_at_ms: i64,
    next_check_at_ms: i64,
}

impl ClaimedSearch {
    fn ready(
        &self,
        store: &PlexusStore,
        refusal: WebSearchRefusal,
        handed_out: bool,
    ) -> WebSearchRefusal {
        let payload = serde_json::to_string(&self.search).expect("stored search is JSON");
        match store.keep_search_card(&self.resume_id, &payload, self.next_check_at_ms, handed_out) {
            Ok(true) => refusal,
            Ok(false) => WebSearchRefusal::ResumeUnavailable,
            Err(error) => {
                tracing::warn!(
                    target: "search",
                    %error,
                    "cannot return a waiting web search to ready"
                );
                WebSearchRefusal::SpendCheckUnavailable
            }
        }
    }

    fn pending(&self, store: &PlexusStore, defer_handoff: bool) -> WebSearchRefusal {
        self.ready(
            store,
            WebSearchRefusal::SpendApprovalPending(Box::new(contract::SpendApprovalPending::new(
                self.search.card.limit.clone(),
                &self.search.card.card_id,
                &self.resume_id,
            ))),
            !defer_handoff,
        )
    }

    fn forget(&self, store: &PlexusStore) {
        if let Err(error) = store.remove_search_card(&self.resume_id) {
            tracing::warn!(target: "search", %error, "cannot forget a settled search card");
        }
    }

    fn queue_withdrawal(&self, store: &PlexusStore, retry_at_ms: i64) {
        if let Err(error) = store.abandon_search_card(&self.resume_id, retry_at_ms) {
            tracing::warn!(
                target: "search",
                %error,
                "cannot queue withdrawal of a search card"
            );
        }
    }

    fn withdraw(&self, store: &PlexusStore, peer: Option<&budget::CatalogBudgetPeer>, now_ms: i64) {
        self.queue_withdrawal(store, now_ms.saturating_add(30_000));
        let card = &self.search.card;
        if peer.is_some_and(|peer| peer.withdraw(&card.owner, card.request.request_id())) {
            self.forget(store);
        }
    }
}

enum Settlement<'a> {
    Allow(Option<budget::Hold<'a>>),
    Pending,
    Expired,
    Refuse(WebSearchRefusal),
    TrackerUnavailable,
    Unsupported,
    Cancelled,
}

pub(super) enum ReviewedDispatch {
    Served(WebSearchResponse),
    NotEnoughTime,
    Expired,
    /// Nothing was sent because of something temporary, such as a rate limit,
    /// so the person's approval is still worth keeping.
    TryLater {
        refusal: WebSearchRefusal,
        retry_after_ms: Option<u64>,
    },
}

impl WebSearchService {
    /// Make a pending reply's id collectable. Call only once the transport has
    /// reserved space for the reply, so a failed enqueue cannot strand a card.
    pub fn hand_out_spending_card(
        &self,
        store: &PlexusStore,
        resume_id: &str,
    ) -> Result<bool, cortexkit_store::StoreError> {
        store.hand_out_search_card(resume_id)
    }

    pub(super) fn reviewed_dispatch_fits(&self, deadline: Instant) -> bool {
        dispatch_fits(deadline, self.card_wait_clock.now())
    }

    /// Recover before accepting calls, so live searches are never mistaken for
    /// work abandoned by another process. Later sweeps only retry withdrawals.
    pub fn recover_spending_cards(
        &self,
        store: &PlexusStore,
    ) -> Result<(), cortexkit_store::StoreError> {
        store.recover_search_cards()
    }

    pub fn retry_spending_withdrawals(
        &self,
        store: &PlexusStore,
    ) -> Result<(), cortexkit_store::StoreError> {
        if let Some(peer) = &self.budget_peer {
            for row in store.pending_search_card_withdrawals(8, self.now_ms())? {
                if peer.withdraw(&row.owner, &row.request_id) {
                    store.remove_search_card(&row.resume_id)?;
                    if self.withdrawal_outage.swap(false, Ordering::Relaxed) {
                        tracing::info!(
                            target: "search",
                            "Spending Tracker is accepting search card withdrawals again"
                        );
                    }
                } else {
                    store.defer_search_card_withdrawal(&row.resume_id, self.now_ms())?;
                    if !self.withdrawal_outage.load(Ordering::Relaxed) {
                        let waiting = store.count_search_card_withdrawals()?;
                        if !self.withdrawal_outage.swap(true, Ordering::Relaxed) {
                            tracing::warn!(
                                target: "search",
                                waiting_count = waiting,
                                "Spending Tracker did not accept a search card withdrawal"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_card_wait_clock_for_test(
        mut self,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
        sleep: Arc<dyn Fn(Duration) + Send + Sync>,
    ) -> Self {
        self.card_wait_clock = WaitClock::simulated(now, sleep);
        self
    }

    pub(super) fn park_new_search<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        audit: &mut CallAudit,
        search: StoredSearch,
        (started, now_ms): (Instant, i64),
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        let resume_id = new_id("wsr");
        debug_assert!(contract::is_wire_id(&resume_id));
        let row = WaitingSearchRow {
            resume_id,
            caller: caller_key(audit),
            payload: serde_json::to_string(&search).expect("stored search is JSON"),
            budget_owner: search.card.owner.clone(),
            request_id: search.card.request.request_id().to_owned(),
            first_pending_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(CARD_LIFETIME_MS),
            next_check_at_ms: now_ms.saturating_add(POLL_MS),
        };
        if let Err(error) = engine.store().insert_search_card(&row) {
            tracing::warn!(target: "search", %error, "cannot store a waiting web search");
            if let Some(peer) = &self.budget_peer {
                let _ = peer.withdraw(&row.budget_owner, &row.request_id);
            }
            return Err(WebSearchRefusal::SpendCheckUnavailable);
        }
        let claim = ClaimedSearch {
            resume_id: row.resume_id,
            search,
            expires_at_ms: row.expires_at_ms,
            next_check_at_ms: row.next_check_at_ms,
        };
        self.settle_search_card(engine, audit, claim, Some(started))
    }

    pub(super) fn resume_search<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        audit: &mut CallAudit,
        resume_id: &str,
        on_resume: impl FnOnce(&WebSearchQuery),
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        let (payload, expires_at_ms, next_check_at_ms) = engine
            .store()
            .claim_search_card(resume_id, &caller_key(audit), self.now_ms())
            .map_err(|error| {
                tracing::warn!(target: "search", %error, "cannot claim a waiting web search");
                WebSearchRefusal::SpendCheckUnavailable
            })?
            .ok_or(WebSearchRefusal::ResumeUnavailable)?;
        let search: StoredSearch = serde_json::from_str(&payload).map_err(|error| {
            tracing::warn!(target: "search", %error, "cannot read a claimed web search");
            let _ = engine.store().abandon_search_card(resume_id, self.now_ms());
            WebSearchRefusal::SpendCheckUnavailable
        })?;
        on_resume(&search.query);
        audit.search.record_query(&search.query.query);
        audit.search.record_filters(search.query.audited_filters());
        self.settle_search_card(
            engine,
            audit,
            ClaimedSearch {
                resume_id: resume_id.to_owned(),
                search,
                expires_at_ms,
                next_check_at_ms,
            },
            None,
        )
    }

    fn settle_search_card<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        audit: &mut CallAudit,
        mut claim: ClaimedSearch,
        first_pending: Option<Instant>,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        let token = audit.cancellation.clone().unwrap_or_default();
        let peer = self.budget_peer.as_ref();
        let store = engine.store();
        let wait_cap = audit
            .wait_for_spending_card
            .then(|| wait_cutoff(audit.deadline));
        let mut settled = engine.park_for_consent(|| {
            let result = self.poll_search_card(&mut claim, peer, &token, wait_cap, first_pending);
            // Stopping the card does not need a vendor work slot. Withdraw
            // before the wait hook tries to reacquire that slot for the reply.
            if matches!(result, Settlement::Cancelled) {
                claim.withdraw(store, peer, self.now_ms());
            }
            result
        });
        if token.is_cancelled() && !matches!(settled, Settlement::Cancelled) {
            if let Settlement::Allow(Some(hold)) = settled {
                hold.finish(TransmissionState::NotSent);
            }
            claim.withdraw(store, peer, self.now_ms());
            settled = Settlement::Cancelled;
        }
        match settled {
            Settlement::Allow(hold) if self.now_ms() >= claim.expires_at_ms => {
                if let Some(hold) = hold {
                    hold.finish(TransmissionState::NotSent);
                }
                claim.queue_withdrawal(store, self.now_ms());
                Err(spend_limit_reached(&claim.search.card))
            }
            Settlement::Allow(hold)
                if !dispatch_fits(audit.deadline, self.card_wait_clock.now()) =>
            {
                // Keep the approved id collectable, not the live dispatch. A
                // later call can collect its allow with a full attempt budget.
                if let Some(hold) = hold {
                    hold.finish(TransmissionState::NotSent);
                }
                Err(claim.pending(store, audit.defer_handoff))
            }
            Settlement::Allow(hold) => {
                let result = self.dispatch_reviewed_search(
                    engine,
                    audit,
                    &claim.search,
                    hold,
                    first_pending.is_none(),
                    claim.expires_at_ms,
                );
                match result {
                    Ok(ReviewedDispatch::NotEnoughTime) => {
                        Err(claim.pending(store, audit.defer_handoff))
                    }
                    Ok(ReviewedDispatch::TryLater {
                        refusal,
                        retry_after_ms,
                    }) => {
                        let kept = WebSearchRefusal::ApprovalKept {
                            refusal: Box::new(refusal),
                            resume_id: claim.resume_id.clone(),
                            retry_after_ms,
                        };
                        Err(claim.ready(store, kept, !audit.defer_handoff))
                    }
                    Ok(ReviewedDispatch::Expired) => {
                        claim.queue_withdrawal(store, self.now_ms());
                        Err(spend_limit_reached(&claim.search.card))
                    }
                    Ok(ReviewedDispatch::Served(response)) => {
                        claim.forget(store);
                        Ok(response)
                    }
                    Err(refusal) => {
                        claim.forget(store);
                        Err(refusal)
                    }
                }
            }
            Settlement::Pending => Err(claim.pending(store, audit.defer_handoff)),
            Settlement::Expired => {
                claim.queue_withdrawal(store, self.now_ms());
                Err(spend_limit_reached(&claim.search.card))
            }
            Settlement::TrackerUnavailable => {
                Err(claim.ready(store, WebSearchRefusal::SpendCheckUnavailable, true))
            }
            Settlement::Refuse(refusal) => {
                claim.forget(store);
                Err(refusal)
            }
            Settlement::Unsupported => {
                claim.withdraw(store, peer, self.now_ms());
                Err(spend_limit_reached(&claim.search.card))
            }
            Settlement::Cancelled => Err(WebSearchRefusal::Cancelled),
        }
    }

    fn poll_search_card<'a>(
        &self,
        claim: &mut ClaimedSearch,
        peer: Option<&'a budget::CatalogBudgetPeer>,
        token: &CardWaitCancellation,
        wait_cap: Option<Instant>,
        mut first_pending: Option<Instant>,
    ) -> Settlement<'a> {
        let Some(peer) = peer else {
            return Settlement::TrackerUnavailable;
        };
        let clock = &self.card_wait_clock;
        let mut next_poll = clock.now()
            + Duration::from_millis(
                u64::try_from(claim.next_check_at_ms.saturating_sub(self.now_ms()))
                    .unwrap_or(0)
                    .min(POLL_MS as u64),
            );
        loop {
            // End the wait early if needed to leave time for a normal vendor
            // attempt; a shorter wait is still collectable by resume_id.
            let until = wait_cap.map(|cap| first_pending.map_or(cap, |at| cap.min(at + CARD_WAIT)));
            if let Some(until) = until {
                clock.sleep(
                    token,
                    next_poll.min(until).saturating_duration_since(clock.now()),
                );
            }
            if token.is_cancelled() {
                return Settlement::Cancelled;
            }
            if self.now_ms() >= claim.expires_at_ms {
                return Settlement::Expired;
            }
            if until.is_some_and(|until| clock.now() >= until) {
                return Settlement::Pending;
            }
            let answer = peer.recheck(&claim.search.card);
            let now = clock.now();
            next_poll = now + POLL;
            claim.next_check_at_ms = self.now_ms().saturating_add(POLL_MS);
            match answer {
                Ok(budget::Check::Allow(hold)) => return Settlement::Allow(hold),
                Ok(budget::Check::Pending(card)) => {
                    claim.search.card = *card;
                    // A resume that cannot wait gets one verdict; the
                    // caller can collect the same card again on a later call.
                    if wait_cap.is_none() {
                        return Settlement::Pending;
                    }
                    first_pending.get_or_insert(now);
                }
                Err(budget::RecheckFailure::Refused(detail)) => {
                    return Settlement::Refuse(WebSearchRefusal::SpendLimitReached { detail });
                }
                Err(budget::RecheckFailure::Unsupported) => {
                    return Settlement::Unsupported;
                }
                // Initial resume checks are retryable, but a call that already
                // saw pending stays parked through an outage. Neither may send.
                Ok(budget::Check::Wait(_)) | Err(budget::RecheckFailure::Unavailable)
                    if first_pending.is_none() =>
                {
                    return Settlement::TrackerUnavailable;
                }
                Ok(budget::Check::Wait(_)) | Err(budget::RecheckFailure::Unavailable) => {}
            }
        }
    }
}
