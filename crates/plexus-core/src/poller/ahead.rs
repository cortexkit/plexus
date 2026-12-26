//! Watches with a time that lies ahead of this computer's clock.
//!
//! An automatic watch starts at the time it is made: a poll asks for nothing
//! older and passes over what is. Made while the clock was a day fast, it would
//! stay silent for a day. So such a time goes back to now before the poll.
//! Reading a time span twice does no harm, because each event has a key.
//!
//! What happened between the wrong time's writing and that poll isn't told any
//! more, and a gap says so. If this computer stays off until the wrong time has
//! passed, that time looks like any other: nothing here tells that it was
//! written too early, so then neither happens.

use std::borrow::Cow;

use super::*;

/// GitHub's clock and this computer's never agree exactly. A time further ahead
/// than this was written while one of them was wrong.
const CLOCK_TOLERANCE_MS: i64 = 10 * 60_000;

/// The name of the watch's position in its cursor, and the position.
fn position(watch: &TriggerSubscription) -> Option<(&'static str, i64)> {
    let name = match watch.cursor_kind.as_str() {
        "ordered_timestamp" | "sorted_head" => WATERMARK_MS_KEY,
        "ci_runs" => "scanned_through_ms",
        _ => return None,
    };
    Some((name, watch.cursor_state.get(name)?.as_i64()?))
}

/// The watch's position set to `now`, if it is later than `latest`. One that is
/// no time at all stays, so that the poll refuses it.
fn position_back_at(watch: &TriggerSubscription, latest: i64, now: i64) -> Option<Value> {
    let (name, at) = position(watch)?;
    if at <= latest || at > MAX_WATERMARK_MS {
        return None;
    }
    let mut cursor = watch.cursor_state.clone();
    let state = cursor.as_object_mut()?;
    state.insert(name.into(), json!(now));
    // Both belong to the position that is gone: the item that set it, and the
    // page at which a long reading of the time after it stopped.
    state.remove(WATERMARK_ID_KEY);
    state.remove(PAGE_RESUME_KEY);
    Some(cursor)
}

impl<C, T> Poller<C, T>
where
    C: CredentialSource + ?Sized + 'static,
    T: Transport + ?Sized + 'static,
{
    /// The watch as a poll at `now` may use it. A start or a position ahead of
    /// the clock goes back to `now`, in the store as well: with a start that
    /// moved along with every poll, whatever happens between two of them would
    /// be too old.
    ///
    /// Computers share the position of a watch, but each keeps the start that it
    /// first heard of. So the start can be wrong here after another computer
    /// has put the position right. It then goes back to the position: that is
    /// how far the watch was read, and what came after hasn't been told yet.
    pub(super) fn not_ahead<'a>(
        &self,
        watch: &'a TriggerSubscription,
        now: i64,
    ) -> Result<Cow<'a, TriggerSubscription>, PollCycle> {
        let store = self.engine.store();
        let failed = |error: cortexkit_store::StoreError| PollCycle::StoreFailed {
            reason: error.to_string(),
        };
        let latest = now.saturating_add(CLOCK_TOLERANCE_MS);
        let cursor = position_back_at(watch, latest, now);
        let items_ahead = store
            .outside_watch_starts_after(&watch.subscription_id, latest)
            .map_err(failed)?;
        if cursor.is_none() && watch.created_at_ms <= latest && !items_ahead {
            return Ok(Cow::Borrowed(watch));
        }
        let read_until = position(watch).map(|(_, at)| at).filter(|at| *at <= latest);
        // A look at builds goes through the last week again, whatever the
        // position. Only what comes before the start is passed over there.
        let skips = (watch.created_at_ms > latest && read_until.is_none())
            || (cursor.is_some() && watch.cursor_kind != "ci_runs")
            || items_ahead;
        let start = read_until.map_or(now, |at| at.min(now));
        store
            .move_watch_back(watch, cursor.as_ref(), latest, start, now, skips)
            .map_err(failed)?;
        let mut watch = watch.clone();
        if watch.created_at_ms > latest {
            watch.created_at_ms = start;
        }
        if let Some(cursor) = cursor {
            watch.cursor_state = cursor;
        }
        Ok(Cow::Owned(watch))
    }
}
