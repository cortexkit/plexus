//! When a task that follows cards tries again what failed. It's kept in memory only: after a
//! restart everything is tried at once.

use plexus_core::clock::is_due;
use std::collections::BTreeMap;
use std::time::Duration;

const FIRST_RETRY_MS: i64 = 30_000;
const LONGEST_RETRY_MS: i64 = 600_000;

struct Retry {
    delay_ms: i64,
    next_at: i64,
}

/// By what is tried, for example a connection or a card.
#[derive(Default)]
pub(crate) struct Retries(BTreeMap<String, Retry>);

impl Retries {
    pub(crate) fn due(&self, key: &str, now: i64) -> bool {
        self.0
            .get(key)
            .is_none_or(|retry| is_due(retry.next_at, LONGEST_RETRY_MS, now))
    }

    /// Wait longer each time. It says whether this is the first time.
    pub(crate) fn wait(&mut self, key: &str, now: i64) -> bool {
        let first = !self.0.contains_key(key);
        let retry = self.0.entry(key.to_owned()).or_insert(Retry {
            delay_ms: FIRST_RETRY_MS / 2,
            next_at: now,
        });
        retry.delay_ms = (retry.delay_ms * 2).min(LONGEST_RETRY_MS);
        retry.next_at = now.saturating_add(retry.delay_ms);
        first
    }

    pub(crate) fn remove(&mut self, key: &str) {
        self.0.remove(key);
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    /// How long until the next one is due.
    pub(crate) fn next(&self, now: i64) -> Option<Duration> {
        self.0
            .values()
            .filter(|retry| !is_due(retry.next_at, LONGEST_RETRY_MS, now))
            .map(|retry| Duration::from_millis((retry.next_at - now) as u64))
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches a card that nobody follows for a day after the clock was a day ahead.
    #[test]
    fn a_retry_that_was_planned_in_the_future_is_due() {
        const DAY: i64 = 86_400_000;
        let mut retries = Retries::default();
        retries.wait("card", DAY);
        assert!(!retries.due("card", DAY));
        assert!(retries.next(DAY).is_some());
        assert!(retries.due("card", 0));
        assert_eq!(retries.next(0), None);
    }
}
