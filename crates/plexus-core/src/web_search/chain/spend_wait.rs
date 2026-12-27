use std::time::{Duration, Instant};

use cortexkit_role_budget as contract;

use super::super::budget::{
    CatalogBudgetPeer, Check, CheckPhase, SearchVerdictRequest, WaitReason,
};
use super::super::card_wait::WaitClock;
use super::super::{CardWaitCancellation, WebSearchRefusal};
use crate::transport::TransmissionState;

pub(super) struct SpendWait {
    pub(super) question: SearchVerdictRequest,
    pub(super) first_try: Instant,
    pub(super) observed_at: Instant,
    pub(super) reason: WaitReason,
    pub(super) ready_generation: Option<u64>,
}

pub(super) struct WaitedSpend<'a> {
    pub(super) question: SearchVerdictRequest,
    pub(super) answer: Option<Result<Check<'a>, WebSearchRefusal>>,
    pub(super) unavailable: WebSearchRefusal,
}

impl Drop for WaitedSpend<'_> {
    fn drop(&mut self) {
        if let Some(Ok(Check::Allow(Some(hold)))) = self.answer.take() {
            hold.finish(TransmissionState::NotSent);
        }
    }
}

impl SpendWait {
    pub(super) fn answer<'a>(
        self,
        peer: &'a CatalogBudgetPeer,
        clock: &WaitClock,
        token: &CardWaitCancellation,
        wait_for_card: bool,
        caller_end: Instant,
    ) -> Result<WaitedSpend<'a>, WebSearchRefusal> {
        const READY_POLL: Duration = Duration::from_secs(1);
        let Self {
            question,
            first_try,
            mut observed_at,
            mut reason,
            mut ready_generation,
        } = self;
        let outage_end = first_try + contract::NEW_SPEND_CHECK_WAIT;
        let mut end = caller_end.min(outage_end);
        let mut unsettled = false;
        let mut retries = 0;
        loop {
            if matches!(reason, WaitReason::Unsettled(_)) && !unsettled {
                let millis =
                    |at: Instant| at.saturating_duration_since(first_try).as_millis() as u64;
                let deadline_ms = contract::spending_unsettled_deadline_ms(
                    millis(observed_at),
                    Some(millis(caller_end)),
                    Some(millis(outage_end)),
                );
                end = end.min(first_try + Duration::from_millis(deadline_ms));
                unsettled = true;
            }
            let unavailable = if unsettled {
                WebSearchRefusal::SpendingUnsettled
            } else {
                WebSearchRefusal::SpendCheckTimedOut
            };
            let pause = match reason {
                WaitReason::Unsettled(advice) => contract::spending_unsettled_retry_pause(advice),
                WaitReason::NoVerdict if unsettled => {
                    contract::spending_unsettled_retry_pause(None)
                }
                WaitReason::NoVerdict => contract::verdict_retry_pause(retries),
            };
            let retry_at = observed_at + pause;
            loop {
                let now = clock.now();
                if token.is_cancelled() {
                    return Err(WebSearchRefusal::Cancelled);
                }
                if now >= end {
                    return Err(unavailable);
                }
                let ready = peer.ready_generation(&question);
                // Reopening a timed-out handle from the same snapshot is not
                // news that the owner came back; keep the scheduled backoff.
                if now >= retry_at
                    || matches!(reason, WaitReason::NoVerdict)
                        && ready.is_some()
                        && ready != ready_generation
                {
                    ready_generation = ready;
                    break;
                }
                clock.sleep(token, (now + READY_POLL).min(retry_at).min(end) - now);
            }
            retries += 1;
            let phase = if unsettled {
                CheckPhase::AfterWait
            } else {
                CheckPhase::AfterSilence
            };
            let answer = peer.check(&question, wait_for_card, phase);
            observed_at = clock.now();
            match answer {
                Ok(Check::Wait(next)) => reason = next,
                answer => {
                    let waited = WaitedSpend {
                        question,
                        answer: Some(answer),
                        unavailable,
                    };
                    return if token.is_cancelled() {
                        Err(WebSearchRefusal::Cancelled)
                    } else {
                        Ok(waited)
                    };
                }
            }
        }
    }
}
