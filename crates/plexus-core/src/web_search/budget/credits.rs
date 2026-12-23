//! Which keys still have free searches this month, as the Spending Tracker
//! last said.
//!
//! Every search asks this before it chooses a provider, and the Tracker takes
//! about 50 ms to answer, longer on a busy computer. So a search uses the last
//! answer, and a newer one is fetched while searches go on. Only a search with
//! no usable answer waits, and not for long. An answer that is some minutes old
//! costs little: a few searches may still go to a key whose free ones just ran
//! out.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::route::wait_for_reply;

/// When an answer is old enough to ask for a new one, and how long to leave a
/// Tracker alone that didn't answer.
pub(super) const FRESH_FOR: Duration = Duration::from_secs(30);
/// How long an answer counts while newer ones don't arrive.
const USABLE_FOR: Duration = Duration::from_secs(10 * 60);
/// How long a search without a usable answer waits for one.
const FIRST_WAIT: Duration = Duration::from_millis(500);
/// How long the Tracker has for an answer.
pub(super) const ASK_TIMEOUT: Duration = Duration::from_secs(5);

/// Takes the Tracker's raw reply, or nothing when it gave none.
pub(super) type Answered = Box<dyn FnOnce(Option<Vec<u8>>) + Send>;

pub(super) struct Credits {
    fresh_for: Duration,
    state: Mutex<State>,
    answered: Condvar,
}

#[derive(Default)]
struct State {
    known: HashMap<String, Known>,
    asking_since: Option<Instant>,
    failed_at: Option<Instant>,
    outage: bool,
}

struct Known {
    has_credit: bool,
    at: Instant,
}

impl State {
    /// The age of the oldest answer needed for `credentials`, if there is one
    /// for each and all of them still count.
    fn age(&self, credentials: &[String], now: Instant) -> Option<Duration> {
        credentials
            .iter()
            .map(|id| {
                let known = self.known.get(id)?;
                Some(now.saturating_duration_since(known.at)).filter(|age| *age < USABLE_FOR)
            })
            .try_fold(Duration::ZERO, |oldest, age| Some(oldest.max(age?)))
    }

    /// Whether a question is on its way. One that got lost doesn't count
    /// for ever.
    fn asking(&self, now: Instant) -> bool {
        self.asking_since
            .is_some_and(|since| now.saturating_duration_since(since) < 2 * ASK_TIMEOUT)
    }
}

impl Credits {
    pub(super) fn new(fresh_for: Duration) -> Arc<Self> {
        Arc::new(Self {
            fresh_for,
            state: Mutex::default(),
            answered: Condvar::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Which of `credentials` have free searches left. `ask` sends the question
    /// to the Tracker without waiting and hands the reply to its argument.
    pub(super) fn left(
        self: &Arc<Self>,
        credentials: Vec<String>,
        ask: impl FnOnce(Answered),
    ) -> HashSet<String> {
        let now = Instant::now();
        let mut state = self.state();
        let age = state.age(&credentials, now);
        let failed_lately = state
            .failed_at
            .is_some_and(|at| now.saturating_duration_since(at) < self.fresh_for);
        if !state.asking(now) && !failed_lately && age.is_none_or(|age| age >= self.fresh_for) {
            state.asking_since = Some(now);
            // A test's Tracker answers inside `ask`, which takes this lock.
            drop(state);
            let credits = Arc::clone(self);
            let asked = credentials.clone();
            ask(Box::new(move |reply| credits.store(asked, reply)));
            state = self.state();
        }
        if age.is_none() && state.asking(now) {
            state = wait_for_reply(|| {
                self.answered
                    .wait_timeout_while(state, FIRST_WAIT, |state| state.asking_since.is_some())
                    .unwrap_or_else(|error| error.into_inner())
                    .0
            });
        }
        let now = Instant::now();
        credentials
            .into_iter()
            .filter(|id| {
                state.known.get(id).is_some_and(|known| {
                    known.has_credit && now.saturating_duration_since(known.at) < USABLE_FOR
                })
            })
            .collect()
    }

    fn store(&self, asked: Vec<String>, reply: Option<Vec<u8>>) {
        let with_credit = reply.and_then(|reply| super::decode_allowance_left_reply(&reply));
        let now = Instant::now();
        let mut state = self.state();
        state.asking_since = None;
        let was_outage = std::mem::replace(&mut state.outage, with_credit.is_none());
        match with_credit {
            Some(with_credit) => {
                state.failed_at = None;
                for id in asked {
                    let has_credit = with_credit.contains(&id);
                    state.known.insert(
                        id,
                        Known {
                            has_credit,
                            at: now,
                        },
                    );
                }
                if was_outage {
                    tracing::info!(target: "web_search", "Spending Tracker recovered; web searches are receiving allowance balances again");
                }
            }
            None => {
                state.failed_at = Some(now);
                if !was_outage {
                    tracing::warn!(target: "web_search", "Spending Tracker allowance balances unavailable; web searches use the last known ones or none");
                }
            }
        }
        drop(state);
        self.answered.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "apikey:free";

    fn reply(left: &str) -> Option<Vec<u8>> {
        let keys = serde_json::json!([{"credential": KEY, "status": "active", "left": left}]);
        let result = serde_json::json!({"month": "2026-12", "time_zone": "UTC", "keys": keys});
        Some(serde_json::to_vec(&serde_json::json!({"result": result})).unwrap())
    }

    fn left(credits: &Arc<Credits>, ask: impl FnOnce(Answered)) -> bool {
        credits.left(vec![KEY.into()], ask).contains(KEY)
    }

    fn not_asked(_: Answered) {
        panic!("the Tracker must not be asked");
    }

    /// Make every stored time older, as if `by` had passed.
    fn pass(credits: &Credits, by: Duration) {
        let mut state = credits.state();
        let State {
            known,
            asking_since,
            failed_at,
            ..
        } = &mut *state;
        for at in known
            .values_mut()
            .map(|known| &mut known.at)
            .chain(asking_since)
            .chain(failed_at)
        {
            *at = at.checked_sub(by).unwrap();
        }
    }

    #[test]
    fn the_first_search_waits_for_an_answer_that_takes_longer_than_a_moment() {
        let credits = Credits::new(FRESH_FOR);
        let has_credit = left(&credits, |answered| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(80));
                answered(reply("983"));
            });
        });
        assert!(has_credit);
        assert!(left(&credits, not_asked), "a fresh answer is used again");
    }

    #[test]
    fn an_older_answer_is_used_at_once_while_a_new_one_is_fetched() {
        let credits = Credits::new(FRESH_FOR);
        assert!(left(&credits, |answered| answered(reply("1"))));
        pass(&credits, FRESH_FOR);
        let mut pending = None;
        let began = Instant::now();
        assert!(left(&credits, |answered| pending = Some(answered)));
        assert!(left(&credits, not_asked), "one question at a time");
        assert!(began.elapsed() < FIRST_WAIT, "neither search waited");
        pending.unwrap()(reply("0"));
        assert!(!left(&credits, not_asked), "the new answer counts");
    }

    #[test]
    fn a_silent_tracker_keeps_the_last_answer_for_ten_minutes_and_is_left_alone() {
        let credits = Credits::new(FRESH_FOR);
        assert!(!left(&credits, |answered| answered(None)));
        assert!(!left(&credits, not_asked), "not asked again right away");
        pass(&credits, FRESH_FOR);
        assert!(left(&credits, |answered| answered(reply("5"))));
        pass(&credits, FRESH_FOR);
        assert!(left(&credits, |answered| answered(None)));
        pass(&credits, USABLE_FOR);
        assert!(!left(&credits, |answered| answered(None)));
    }

    #[test]
    fn a_question_without_any_answer_is_asked_again_later() {
        let credits = Credits::new(FRESH_FOR);
        assert!(!left(&credits, drop));
        assert!(!left(&credits, not_asked));
        pass(&credits, 2 * ASK_TIMEOUT);
        assert!(left(&credits, |answered| answered(reply("5"))));
    }
}
