//! Waits that are measured with the computer's own clock.
//!
//! That clock can be a day ahead for a while and then be set right. What was
//! written meanwhile lies in the future, and whoever waits for it waits a day.
//! So a time that can't be true ends the wait. `Instant` would do without this,
//! but it stands still while the computer sleeps, which is too long for a wait of
//! an hour, and it doesn't outlive a restart.
//!
//! SQL has the same conditions written out.

/// Whether `wait_ms` have passed since `since_ms`. A time that lies in the future
/// was written while the clock was wrong, and counts as long ago.
pub fn wait_is_over(since_ms: i64, wait_ms: i64, now_ms: i64) -> bool {
    !(0..wait_ms).contains(&now_ms.saturating_sub(since_ms))
}

/// Whether something planned for `due_ms` is to be done now. `longest_wait_ms`
/// is the longest that it's ever put off. A later time than that was planned
/// while the clock was wrong.
pub fn is_due(due_ms: i64, longest_wait_ms: i64, now_ms: i64) -> bool {
    due_or_now(due_ms, longest_wait_ms, now_ms) <= now_ms
}

/// The time something is planned for, or now if [`is_due`] calls that time wrong.
pub fn due_or_now(due_ms: i64, longest_wait_ms: i64, now_ms: i64) -> i64 {
    if due_ms > now_ms.saturating_add(longest_wait_ms) {
        now_ms
    } else {
        due_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_790_000_000_000;
    const DAY: i64 = 86_400_000;

    #[test]
    fn a_wait_ends_with_its_time_or_with_a_time_in_the_future() {
        for (since, over) in [
            (NOW - 60_000, true),
            (NOW - 59_999, false),
            (NOW, false),
            (NOW + 1, true),
            (NOW + DAY, true),
            (i64::MIN, true),
            (i64::MAX, true),
        ] {
            assert_eq!(wait_is_over(since, 60_000, NOW), over, "{since}");
        }
    }

    #[test]
    fn nothing_is_put_off_for_longer_than_it_can_be() {
        for (due, planned) in [
            (NOW - DAY, NOW - DAY),
            (NOW + 1, NOW + 1),
            (NOW + 60_000, NOW + 60_000),
            (NOW + 60_001, NOW),
            (NOW + DAY, NOW),
            (i64::MAX, NOW),
        ] {
            assert_eq!(due_or_now(due, 60_000, NOW), planned, "{due}");
            assert_eq!(is_due(due, 60_000, NOW), planned <= NOW, "{due}");
        }
    }
}
