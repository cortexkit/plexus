//! One paced, all-or-nothing scan per account, and fresh checks for delivery.

mod release;

use std::{
    collections::{BTreeMap, HashSet},
    time::UNIX_EPOCH,
};

use chrono::{DateTime, TimeZone, Utc};
use chrono_tz::America::Los_Angeles;
use serde_json::{Value, json};

use crate::{
    google::{self, Message},
    store::{Admission, DAY, Finish, MINUTE, RETENTION, Route, Scan, State, Store, StoreError},
};

pub use release::{
    ListPage, ListedMessage, OpenedMessage, Sender, list, next_batch, next_batch_verified, open,
};

const SEARCH_PAGE_SIZE: u32 = 50;
const SEARCH_UNITS: u32 = 10;
const ITEM_UNITS: u32 = 1;
const OVERLAP: i64 = 2 * DAY;
const PACE_UNITS: i64 = 2_500;
// Small, stable separation between accounts that wake up at the same time.
const MAX_SPREAD_MS: u32 = 30_000;

pub trait Clock {
    fn now_ms(&self) -> i64;
}

/// A successful transport reply. No Debug implementation: this envelope has
/// not yet dropped snippets, recipients or other provider data.
pub struct Reply {
    body: Value,
    http_date: Option<String>,
}

impl Reply {
    pub fn new(body: Value, http_date: Option<String>) -> Self {
        Self { body, http_date }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    Quota,
    Temporary,
    PermissionMissing,
    SignInNeeded,
    /// The bound sign-in was removed, or the actual credential has a
    /// different account. The caller must not send the request in this case.
    AccountGone,
    /// A definitive provider answer for the requested ID, not a network error.
    NotFound,
    Unreadable,
}

/// The adapter must check the actual credential's pinned Google Workspace
/// account before sending every request. It returns the HTTP Date of the reply,
/// never a timestamp supplied in the message itself. Calls are blocking, like
/// the governed poller transport; run scans off the module's async executor.
pub trait Gmail {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError>;
    fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError>;
    fn get_message(
        &mut self,
        account: &str,
        message: &str,
        format: MessageFormat,
    ) -> Result<Reply, CallError>;
}

pub struct SearchRequest<'a> {
    query: &'a str,
    page_token: Option<&'a str>,
}

impl SearchRequest<'_> {
    pub fn arguments(&self) -> Value {
        let mut args =
            json!({"query":self.query,"view":"THREAD_VIEW_MINIMAL","pageSize":SEARCH_PAGE_SIZE});
        if let Some(token) = self.page_token {
            args["pageToken"] = json!(token);
        }
        args
    }
}

pub fn thread_arguments(thread: &str) -> Value {
    json!({"threadId":thread,"messageFormat":"MINIMAL"})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageFormat {
    Minimal,
    PlainText,
}

impl MessageFormat {
    pub fn arguments(self, message: &str) -> Value {
        let format = match self {
            Self::Minimal => "MINIMAL",
            Self::PlainText => "PLAIN_TEXT",
        };
        json!({"messageId":message,"messageFormat":format})
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Store(StoreError),
    ClockWrong,
    LimitReached { retry_at_ms: i64 },
    Temporary,
    SignInNeeded,
    PermissionMissing,
    Unreadable,
    Unavailable,
    InvalidCursor,
    AccountGone,
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<google::UnreadableReply> for Error {
    fn from(_: google::UnreadableReply) -> Self {
        Self::Unreadable
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LookResult {
    NoAssignments,
    NotDue {
        state: State,
        next_ms: i64,
    },
    Finished {
        next_ms: i64,
        changes: Vec<crate::store::MatchChange>,
    },
}

/// Run at most one look. `woke` bypasses the normal pacing deadline after a
/// sleep, but cannot bypass a project quota refusal.
pub fn run(
    store: &Store,
    gmail: &mut impl Gmail,
    clock: &impl Clock,
    account: &str,
    woke: bool,
) -> Result<LookResult, Error> {
    run_selected(store, gmail, clock, account, woke, |_, _| true, || true)
}

/// A pooled look may cover only the assignments the caller can currently
/// check. Paused assignments keep their own watermarks and can catch up later.
pub fn run_selected(
    store: &Store,
    gmail: &mut impl Gmail,
    clock: &impl Clock,
    account: &str,
    woke: bool,
    selected: impl Fn(&str, &str) -> bool,
    still_authorized: impl FnOnce() -> bool,
) -> Result<LookResult, Error> {
    let start = clock.now_ms();
    let Some(mut scan) = store.scan(account)? else {
        return Ok(LookResult::NoAssignments);
    };
    scan.retain(|route| selected(&route.id, route.history.revision()));
    if scan.routes.is_empty() {
        return Ok(LookResult::NoAssignments);
    }
    if let Some(next_ms) = scan
        .status
        .next_look_ms
        .filter(|n| *n > start && (!woke || scan.status.state == State::LimitReached))
    {
        return Ok(LookResult::NotDue {
            state: scan.status.state,
            next_ms,
        });
    }
    let cut = start - RETENTION;
    let from = scan
        .routes
        .iter()
        .map(|route| {
            scan.watermarks[&route.id]
                .unwrap_or(route.floor_ms)
                .min(start - OVERLAP)
                .max(route.floor_ms)
                .max(cut)
        })
        .min()
        .expect("nonempty scan");
    let mut session = Session {
        store,
        gmail,
        clock,
        account,
        units: 0,
    };
    let observed = scan_account(&mut session, &scan, from);
    if observed.is_ok() && !still_authorized() {
        return Err(Error::Temporary);
    }
    let done = clock.now_ms().max(start);
    let (state, next_ms) = match observed {
        Ok(_) => (
            State::Ready,
            done.saturating_add(pace(session.units, account)),
        ),
        Err(Error::AccountGone) => return Err(Error::AccountGone),
        Err(Error::Store(error)) => return Err(Error::Store(error)),
        Err(Error::LimitReached { retry_at_ms }) => (State::LimitReached, retry_at_ms),
        Err(error) => (
            failure_state(error),
            done.saturating_add(backoff(scan.failures)),
        ),
    };
    let changes = store.finish(
        account,
        &scan,
        Finish {
            started_ms: start,
            next_ms,
            state,
            unreadable: matches!(observed, Err(Error::Unreadable)),
            coverage_cut_ms: Some(cut),
            admissions: observed.as_deref().unwrap_or_default(),
        },
    )?;
    observed.map(|_| LookResult::Finished { next_ms, changes })
}

fn failure_state(error: Error) -> State {
    match error {
        Error::ClockWrong => State::ClockWrong,
        Error::SignInNeeded => State::SignInNeeded,
        Error::PermissionMissing => State::PermissionMissing,
        _ => State::TemporaryFailure,
    }
}

fn backoff(failures: u32) -> i64 {
    MINUTE * (1_i64 << failures.min(5)).min(30)
}

fn pace(units: u32, account: &str) -> i64 {
    let spread = account.bytes().fold(0_u32, |acc, byte| {
        acc.wrapping_mul(31).wrapping_add(u32::from(byte))
    }) % (MAX_SPREAD_MS + 1);
    (10 * MINUTE).max((i64::from(units) * DAY + PACE_UNITS - 1) / PACE_UNITS) + i64::from(spread)
}

fn scan_account(
    session: &mut Session<'_, impl Gmail, impl Clock>,
    scan: &Scan,
    from: i64,
) -> Result<Vec<Admission>, Error> {
    let day = DateTime::from_timestamp_millis(from)
        .and_then(|time| time.date_naive().pred_opt())
        .ok_or(Error::ClockWrong)?;
    let query = format!("in:inbox after:{}", day.format("%Y/%m/%d"));
    let mut tokens = HashSet::new();
    let mut page_token = None;
    let mut seen = BTreeMap::<String, Observed>::new();
    loop {
        let request = SearchRequest {
            query: &query,
            page_token: page_token.as_deref(),
        };
        let (body, allowance) = session
            .call(SEARCH_UNITS, |gmail, account| {
                gmail.search_threads(account, request)
            })?
            .ok_or(Error::Unreadable)?;
        let page = google::search_page(body)?;
        for thread in page.threads {
            let shows_all = thread
                .message_count
                .is_some_and(|count| count <= thread.messages.len());
            if !shows_all {
                let (body, allowance) = session
                    .call(ITEM_UNITS, |gmail, account| {
                        gmail.get_thread(account, &thread.id)
                    })?
                    .ok_or(Error::Unavailable)?;
                if let Some(full) = google::get_thread(body)? {
                    if full.id != thread.id {
                        return Err(Error::Unreadable);
                    }
                    observe(session, scan, from, allowance, full.messages, &mut seen);
                }
            } else {
                observe(session, scan, from, allowance, thread.messages, &mut seen);
            }
        }
        let Some(token) = page.next_token else {
            break;
        };
        if !tokens.insert(token.clone()) {
            return Err(Error::Unreadable);
        }
        page_token = Some(token);
    }
    Ok(seen
        .into_values()
        .filter_map(|row| match row {
            Observed::Same(admissions) => Some(admissions),
            Observed::Conflict => None,
        })
        .flatten()
        .collect())
}

enum Observed {
    Same(Vec<Admission>),
    Conflict,
}

fn observe(
    session: &Session<'_, impl Gmail, impl Clock>,
    scan: &Scan,
    from: i64,
    allowance: u32,
    messages: Vec<Message>,
    seen: &mut BTreeMap<String, Observed>,
) {
    let now = session.clock.now_ms();
    for message in messages {
        let Some(id) = message.id() else {
            continue;
        };
        let mut rows = Vec::new();
        if let Some(receipt_ms) = message.received_at_ms().filter(|receipt| {
            *receipt >= from && *receipt <= now.saturating_add(i64::from(allowance))
        }) {
            for route in &scan.routes {
                if receipt_ms.saturating_sub(i64::from(allowance)) >= route.floor_ms
                    && route.history.fits(&message, now, allowance)
                {
                    rows.push(Admission {
                        assignment: route.id.clone(),
                        message: id.into(),
                        receipt_ms,
                        allowance_ms: allowance,
                    });
                }
            }
        }
        seen.entry(id.into())
            .and_modify(|previous| {
                if let Observed::Same(previous_rows) = previous {
                    if previous_rows.len() != rows.len()
                        || previous_rows.iter().zip(&rows).any(|(before, after)| {
                            before.assignment != after.assignment
                                || before.receipt_ms != after.receipt_ms
                        })
                    {
                        *previous = Observed::Conflict;
                    } else {
                        for row in previous_rows {
                            row.allowance_ms = row.allowance_ms.max(allowance);
                        }
                    }
                }
            })
            .or_insert(Observed::Same(rows));
    }
}

struct Session<'a, G, C> {
    store: &'a Store,
    gmail: &'a mut G,
    clock: &'a C,
    account: &'a str,
    units: u32,
}

impl<G: Gmail, C: Clock> Session<'_, G, C> {
    fn call(
        &mut self,
        units: u32,
        send: impl FnOnce(&mut G, &str) -> Result<Reply, CallError>,
    ) -> Result<Option<(Value, u32)>, Error> {
        let ends = quota_end(self.clock.now_ms()).ok_or(Error::ClockWrong)?;
        if !self.store.charge(ends, units)? {
            return Err(Error::LimitReached { retry_at_ms: ends });
        }
        self.units += units;
        let reply = match send(self.gmail, self.account) {
            Ok(reply) => reply,
            Err(CallError::NotFound) => return Ok(None),
            Err(CallError::Quota) => {
                // A request sent immediately before midnight can be refused in
                // the new quota day. Use the day of the refusal as well.
                let ends = quota_end(self.clock.now_ms())
                    .ok_or(Error::ClockWrong)?
                    .max(ends);
                self.store.quota_refused(ends)?;
                return Err(Error::LimitReached { retry_at_ms: ends });
            }
            Err(CallError::AccountGone) => {
                self.store.remove_account(self.account)?;
                return Err(Error::AccountGone);
            }
            Err(CallError::Temporary) => return Err(Error::Temporary),
            Err(CallError::Unreadable) => return Err(Error::Unreadable),
            Err(CallError::PermissionMissing) => return Err(Error::PermissionMissing),
            Err(CallError::SignInNeeded) => return Err(Error::SignInNeeded),
        };
        let allowance = clock_allowance(reply.http_date.as_deref(), self.clock.now_ms())
            .ok_or(Error::ClockWrong)?;
        Ok(Some((reply.body, allowance)))
    }
}

fn clock_allowance(header: Option<&str>, now_ms: i64) -> Option<u32> {
    let server = httpdate::parse_http_date(header?)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?;
    let difference = now_ms.abs_diff(server.as_millis().try_into().ok()?);
    (difference < MINUTE as u64).then(|| difference as u32 + 1_000)
}

fn quota_end(now_ms: i64) -> Option<i64> {
    let now = DateTime::<Utc>::from_timestamp_millis(now_ms)?.with_timezone(&Los_Angeles);
    let midnight = now.date_naive().succ_opt()?.and_hms_opt(0, 0, 0)?;
    Some(
        Los_Angeles
            .from_local_datetime(&midnight)
            .single()?
            .timestamp_millis(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_day_ends_at_los_angeles_midnight_across_dst() {
        let epoch = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().timestamp_millis();
        for (now, end) in [
            ("2027-01-11T12:00:00Z", "2027-01-12T08:00:00Z"),
            ("2027-03-14T08:00:00Z", "2027-03-15T07:00:00Z"),
            ("2027-11-07T07:00:00Z", "2027-11-08T08:00:00Z"),
        ] {
            assert_eq!(quota_end(epoch(now)), Some(epoch(end)), "{now}");
        }
    }

    #[test]
    fn backoff_and_pacing_floor() {
        assert_eq!(
            (0..8)
                .map(|fails| backoff(fails) / MINUTE)
                .collect::<Vec<_>>(),
            [1, 2, 4, 8, 16, 30, 30, 30]
        );
        let spread = pace(0, "primary") - 10 * MINUTE;
        assert!((0..=30_000).contains(&spread));
        assert_eq!(pace(250, "primary") - spread, DAY / 10);
    }

    #[test]
    fn missing_date_and_a_minute_of_skew_are_unclear() {
        let now = 1_800_000_000_000;
        let date =
            httpdate::fmt_http_date(UNIX_EPOCH + std::time::Duration::from_secs(now / 1_000));
        assert_eq!(clock_allowance(Some(&date), now as i64), Some(1_000));
        assert_eq!(
            clock_allowance(Some(&date), now as i64 + 59_999),
            Some(60_999)
        );
        assert_eq!(clock_allowance(Some(&date), now as i64 + 60_000), None);
        assert_eq!(clock_allowance(None, now as i64), None);
    }
}
