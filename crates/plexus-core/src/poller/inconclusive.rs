//! Polls that settle nothing: when they happen, and how soon the next one is.

use super::*;

/// The poll ended before anything was stored, because GitHub hasn't told us the
/// repository's number yet. Every announced event carries it.
pub(super) const REPOSITORY_NUMBER_UNKNOWN: &str = "repository_number_unknown";

impl<C, T> Poller<C, T>
where
    C: CredentialSource + ?Sized + 'static,
    T: Transport + ?Sized + 'static,
{
    /// A watch that the webhook relay covers is polled rarely. After a poll that
    /// settled nothing it is polled again sooner.
    pub(super) fn retry_relay_poll_soon(
        &self,
        principal: &str,
        subscription: &TriggerSubscription,
        observed_at_ms: i64,
    ) -> Result<(), cortexkit_store::StoreError> {
        if matches!(
            subscription.action.as_str(),
            "list_issues" | "list_pull_requests"
        ) {
            if let Some(retry_s) = self.engine.store().record_relay_poll_inconclusive(
                principal,
                &subscription.subscription_id,
                observed_at_ms,
            )? {
                self.log_first_relay_retry(subscription, retry_s);
            }
        }
        Ok(())
    }

    /// End a poll without a result: its position stays, and it counts neither
    /// as a success nor as a failure of the vendor.
    pub(super) fn inconclusive_poll(
        &self,
        principal: &str,
        subscription: &TriggerSubscription,
        observed_at_ms: i64,
        code: &str,
    ) -> PollCycle {
        match self.retry_relay_poll_soon(principal, subscription, observed_at_ms) {
            Ok(()) => PollCycle::Inconclusive { code: code.into() },
            Err(error) => PollCycle::StoreFailed {
                reason: error.to_string(),
            },
        }
    }

    /// Whether the number of a repository watched with the person's key isn't
    /// known yet, although GitHub hasn't refused the repository.
    pub(super) fn waits_for_number(
        &self,
        subscription: &TriggerSubscription,
        repository: Option<&PollRepository>,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let Some(repository) = repository.filter(|repository| repository.repo_id.is_none()) else {
            return Ok(false);
        };
        let store = self.engine.store();
        Ok(store.github_key_serves(&subscription.connection_id)?
            && !store
                .repo_id_cache(&repository.name)?
                .is_some_and(|entry| entry.refused_at_ms.is_some()))
    }

    /// Whether GitHub names this repository to us.
    pub(super) fn shows_repository(&self, repository: Option<&PollRepository>) -> bool {
        repository
            .filter(|repository| repository.repo_id.is_some())
            .is_some_and(|repository| {
                self.engine
                    .store()
                    .repo_id_cache(&repository.name)
                    .is_ok_and(|entry| entry.is_none_or(|entry| entry.refused_at_ms.is_none()))
            })
    }

    fn log_first_relay_retry(&self, subscription: &TriggerSubscription, retry_s: i64) {
        let relay_slow = self
            .relay_health
            .as_ref()
            .is_some_and(|relay| relay.slow_polling());
        let cadence_s = crate::scheduler::PollingCadences::new(self.engine.store(), relay_slow)
            .effective_cadence_s(subscription);
        let id = &subscription.subscription_id;
        let interval_ms = crate::scheduler::relay_retry_interval_ms(id, retry_s, cadence_s);
        if interval_ms < cadence_s.saturating_mul(1000) {
            tracing::info!(
                target: "poller",
                subscription_id = %id,
                retry_after_ms = interval_ms,
                "poll inconclusive after a relay marker; retrying soon"
            );
        }
    }
}
