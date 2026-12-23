//! The short time after this module's start in which the vault may not know it
//! yet.
//!
//! The permissions the manifest declares reach the vault with the service's
//! attestation of this module, one or two seconds after the first route is
//! open. Until then the vault answers that a record doesn't exist, or lists
//! nothing. The service then closes that route, and the next one has the
//! permissions. So in this time a refusal says nothing about the person's keys:
//! ask again soon and conclude nothing lasting from it.

use std::time::Duration;

/// When to ask again, counted from the start. The last one ends the time in
/// which a refusal isn't believed.
const CHECKS_S: [u64; 5] = [1, 3, 7, 15, 31];

/// The next time to ask, counted from the start like `since_start`, or `None`
/// once a refusal can be believed.
pub fn next_check(since_start: Duration) -> Option<Duration> {
    CHECKS_S
        .into_iter()
        .map(Duration::from_secs)
        .find(|check| *check > since_start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_believed_after_the_last_check() {
        let mut at = Duration::ZERO;
        let mut checks = Vec::new();
        while let Some(next) = next_check(at) {
            checks.push(next.as_secs());
            at = next;
        }
        assert_eq!(checks, [1, 3, 7, 15, 31]);
        assert_eq!(next_check(Duration::from_millis(30_999)), Some(at));
    }
}
