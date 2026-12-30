use std::fmt;

use super::*;
use crate::store::{
    BatchCheck, BatchRequest, BatchResult, BatchWork, Candidate, ListScope, changed,
};

// Bound both the visible payload and the number of skipped candidates a page
// can afford to check. A short page can still have a continuation.
const PAGE_ROWS: usize = 20;
const PAGE_CALLS: u32 = 40;
// Keep one frozen notice cheap to recheck even on repeated delivery attempts.
const BATCH_CALLS: u32 = 50;
const MAX_TEXT_BYTES: usize = 64 * 1024;

pub struct Sender {
    pub address: String,
    pub name: Option<String>,
}

pub struct ListedMessage {
    pub message_ref: String,
    pub from: Option<Sender>,
    pub subject: String,
    pub received_at_ms: i64,
}

impl fmt::Debug for ListedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListedMessage([redacted])")
    }
}

#[derive(Debug)]
pub struct ListPage {
    pub messages: Vec<ListedMessage>,
    pub next_cursor: Option<String>,
}

pub struct OpenedMessage {
    pub metadata: ListedMessage,
    pub text: String,
    pub text_shortened: bool,
}

impl fmt::Debug for OpenedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenedMessage([redacted])")
    }
}

/// A batch is frozen before it can leave the store. A later recheck may only
/// return that same batch or report that it has changed, never shrink it.
/// Across edits, only an exact settlement of the old batch can move past it.
pub fn next_batch(
    store: &Store,
    gmail: &mut impl Gmail,
    clock: &impl Clock,
    request: BatchRequest<'_>,
) -> Result<BatchResult, Error> {
    next_batch_verified(store, gmail, clock, request, || true)
}

/// Verify live authority again before advancing past anything that was
/// rechecked at Google. A reply that cannot be released must not skip mail.
pub fn next_batch_verified(
    store: &Store,
    gmail: &mut impl Gmail,
    clock: &impl Clock,
    request: BatchRequest<'_>,
    still_authorized: impl FnOnce() -> bool,
) -> Result<BatchResult, Error> {
    let route = store
        .route(request.assignment_id, request.revision)
        .map_err(route_error)?;
    let (pending, accepted, candidates) =
        match store.prepare_batch(&route, request, clock.now_ms(), BATCH_CALLS)? {
            BatchWork::Reset => return Ok(BatchResult::PositionReset),
            BatchWork::SettlementRefused => return Ok(BatchResult::SettlementRefused),
            BatchWork::Changed(pending) => return Ok(changed(pending)),
            BatchWork::Check {
                pending,
                accepted,
                candidates,
            } => (pending, accepted, candidates),
        };
    let mut session = Session {
        store,
        gmail,
        clock,
        account: &route.account,
        units: 0,
    };
    let (mut kept, mut gone) = (Vec::new(), Vec::new());
    for candidate in &candidates {
        match recheck(&mut session, &route, candidate, MessageFormat::Minimal)? {
            Checked::Fits(_) => kept.push(candidate),
            Checked::Gone => gone.push(candidate),
            Checked::Excludes => {}
        }
    }
    if !still_authorized() {
        return Err(Error::Temporary);
    }
    Ok(store.finish_batch(
        &route,
        BatchCheck {
            pending: pending.as_ref(),
            accepted,
            through: candidates.last().map(|c| c.position),
            kept: &kept,
            gone: &gone,
            now_ms: clock.now_ms(),
            supplied_position: request.accepted_position,
        },
    )?)
}

/// Return only currently matching rows, continuing across excluded candidates
/// without treating a provider outage as an empty page.
pub fn list(
    store: &Store,
    gmail: &mut impl Gmail,
    clock: &impl Clock,
    scope: ListScope<'_>,
) -> Result<ListPage, Error> {
    let route = store
        .route(scope.assignment_id, scope.revision)
        .map_err(route_error)?;
    let work = store
        .candidates(&route, scope, clock.now_ms(), PAGE_CALLS)
        .map_err(route_error)?;
    let mut session = Session {
        store,
        gmail,
        clock,
        account: &route.account,
        units: 0,
    };
    let (mut kept, mut gone, mut messages) = (Vec::new(), Vec::new(), Vec::new());
    let mut examined = 0;
    for candidate in &work.candidates {
        match recheck(&mut session, &route, candidate, MessageFormat::Minimal)? {
            Checked::Fits(message) => {
                kept.push(candidate);
                messages.push(message);
            }
            Checked::Gone => gone.push(candidate),
            Checked::Excludes => {}
        }
        examined += 1;
        if kept.len() == PAGE_ROWS {
            break;
        }
    }
    let through = if examined < work.candidates.len() || work.has_more {
        Some(work.candidates[examined - 1].position)
    } else {
        None
    };
    let (refs, cursor) = store
        .finish_page(
            &route,
            scope.batch_ref,
            &kept,
            &gone,
            through,
            clock.now_ms(),
        )
        .map_err(route_error)?;
    Ok(ListPage {
        messages: messages
            .into_iter()
            .zip(refs)
            .map(|(message, reference)| message.metadata(reference))
            .collect(),
        next_cursor: cursor,
    })
}

/// Resolve an opaque reference only after checking the exact live assignment.
/// The caller must enforce authoritative assignment and caller checks around
/// this operation; neither an opaque reference nor a candidate does that.
pub fn open(
    store: &Store,
    gmail: &mut impl Gmail,
    clock: &impl Clock,
    assignment_id: &str,
    revision: &str,
    message_ref: &str,
) -> Result<OpenedMessage, Error> {
    let route = store.route(assignment_id, revision).map_err(route_error)?;
    let candidate = store
        .candidate_ref(&route, message_ref, clock.now_ms())?
        .ok_or(Error::Unavailable)?;
    let mut session = Session {
        store,
        gmail,
        clock,
        account: &route.account,
        units: 0,
    };
    match recheck(&mut session, &route, &candidate, MessageFormat::PlainText)? {
        Checked::Fits(message)
            if store.finish_open(&route, &candidate, false, clock.now_ms())? =>
        {
            message.opened(message_ref.into())
        }
        Checked::Gone => {
            store.finish_open(&route, &candidate, true, clock.now_ms())?;
            Err(Error::Unavailable)
        }
        _ => Err(Error::Unavailable),
    }
}

fn route_error(error: StoreError) -> Error {
    match error {
        StoreError::Stale => Error::Unavailable,
        StoreError::InvalidCursor => Error::InvalidCursor,
        other => other.into(),
    }
}

enum Checked {
    Fits(Releasable),
    Gone,
    Excludes,
}

// Keep a type boundary between a durable candidate and the contents of a live
// reply that has passed the same checks as admission.
struct Releasable(Message);

impl Releasable {
    fn metadata(&self, message_ref: String) -> ListedMessage {
        ListedMessage {
            message_ref,
            from: self.0.sender_address().map(|address| Sender {
                address: address.into(),
                name: self.0.sender_name().map(Into::into),
            }),
            // A rule without a subject filter also lets mail through whose subject can't be read.
            subject: self.0.subject().unwrap_or_default().into(),
            received_at_ms: self.0.received_at_ms().expect("checked receipt time"),
        }
    }

    fn opened(self, reference: String) -> Result<OpenedMessage, Error> {
        let body = self.0.text().ok_or(Error::Unavailable)?;
        let bytes = body.floor_char_boundary(MAX_TEXT_BYTES);
        Ok(OpenedMessage {
            metadata: self.metadata(reference),
            text: body[..bytes].into(),
            text_shortened: bytes < body.len(),
        })
    }
}

fn recheck(
    session: &mut Session<'_, impl Gmail, impl Clock>,
    route: &Route,
    candidate: &Candidate,
    format: MessageFormat,
) -> Result<Checked, Error> {
    let reply = session.call(ITEM_UNITS, |gmail, account| {
        gmail.get_message(account, &candidate.message, format)
    })?;
    let Some((body, allowance)) = reply else {
        return Ok(Checked::Gone);
    };
    let Some(message) = google::get_message(body, format == MessageFormat::PlainText)? else {
        return Ok(Checked::Gone);
    };
    if message.id() != Some(&candidate.message) {
        return Ok(Checked::Excludes);
    }
    if message.in_trash_or_spam() {
        return Ok(Checked::Gone);
    }
    // A provider timestamp that changed cannot prove this is the same receipt.
    // Take the wider uncertainty: the original check may have occurred under
    // worse clock skew than this recheck.
    let allowance = allowance.max(candidate.allowance_ms);
    let now = session.clock.now_ms();
    if message.received_at_ms() == Some(candidate.receipt_ms)
        && candidate.receipt_ms > now - RETENTION
        && candidate.receipt_ms.saturating_sub(i64::from(allowance)) >= route.floor_ms
        && route.history.fits(&message, now, allowance)
    {
        Ok(Checked::Fits(Releasable(message)))
    } else {
        Ok(Checked::Excludes)
    }
}
