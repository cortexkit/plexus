//! What a poll asks its service for.
//!
//! The executor builds its requests with these functions, and
//! [`every_request`] uses the same ones to say in advance what a watch can
//! send. `own_requests` checks a tool that its server changed against that, so
//! a tool is only taken over when the next polls really fit it.

use super::{
    ordered_timestamp_initial_cursor, strategy_for, PollShape, SortedHeadScan, CURSOR_TOKEN_KEY,
};
use crate::manifest::PollPagination;
use serde_json::{json, Map, Value};

/// How a watch asks for further pages by the cursor in the last answer. Only
/// the ordered-timestamp poll drains its pages this way.
pub(super) fn cursor_pagination<'a>(
    cursor_kind: &str,
    shape: Option<&'a PollShape>,
) -> Option<&'a PollPagination> {
    shape
        .filter(|_| cursor_kind == "ordered_timestamp")
        .and_then(|shape| shape.pagination.as_ref())
}

/// The arguments of a poll's first page. `cursor_args` are the ones that the
/// strategy made of the stored cursor.
pub(super) fn first_page(
    shape: Option<&PollShape>,
    pagination: Option<&PollPagination>,
    fixed_args: &Map<String, Value>,
    cursor_args: &Map<String, Value>,
) -> Map<String, Value> {
    let mut args = fixed_args.clone();
    // Manifest request constants are part of the action definition, so they
    // override per-subscription fixed arguments for the same key. This also
    // makes malformed legacy rows deterministic; new subscriptions refuse
    // the collision.
    if let Some(constants) = shape.and_then(|shape| shape.request_constants.as_ref()) {
        args.extend(constants.clone());
    }
    // Cursor arguments are extended last so a malformed legacy row cannot
    // pin the watermark even if it bypassed subscribe-time validation.
    args.extend(cursor_args.clone());
    // Only the cursor state may supply a continuation, never fixed legacy args.
    if let Some(pagination) = pagination {
        if !cursor_args.contains_key(&pagination.request_cursor_field) {
            args.remove(&pagination.request_cursor_field);
        }
    }
    args
}

/// Turn the request for one page into the one for the page at `cursor`. The
/// original filter and ordering stay: a cursor must traverse the same result
/// set, not a newly widened one.
pub(super) fn follow_cursor(
    args: &mut Value,
    pagination: &PollPagination,
    cursor: impl Into<Value>,
) {
    args[&pagination.request_cursor_field] = cursor.into();
}

/// Each different request that a watch of this shape sends: those of a watch
/// that has seen nothing yet, and those of one that has, both with every
/// further page. Empty when nothing polls such a shape. A cursor and a token
/// come from the service itself, so they are only stand-ins here.
pub(crate) fn every_request(shape: &PollShape, fixed_args: &Map<String, Value>) -> Vec<Value> {
    let cursor_kind = shape.cursor_kind.as_str();
    let Some(strategy) = strategy_for(cursor_kind, Some(shape)) else {
        return Vec::new();
    };
    let pagination = cursor_pagination(cursor_kind, Some(shape));
    // Each strategy reads only its own part of the state.
    let mut seen = ordered_timestamp_initial_cursor(1_700_000_000_000);
    seen[CURSOR_TOKEN_KEY] = json!("token");
    let mut requests = Vec::new();
    for cursor_state in [json!({}), seen] {
        let Ok(Value::Object(cursor_args)) = strategy.build_args(&cursor_state) else {
            return Vec::new();
        };
        let args = first_page(Some(shape), pagination, fixed_args, &cursor_args);
        let mut args = Value::Object(args);
        requests.push(args.clone());
        if let Some(pagination) = pagination {
            follow_cursor(&mut args, pagination, "cursor");
            requests.push(args.clone());
        }
        if let Some(mut scan) = SortedHeadScan::new(shape, &cursor_state) {
            for _ in 1..scan.most_pages() {
                scan.next_page(&mut args);
                requests.push(args.clone());
            }
        }
    }
    requests
}
