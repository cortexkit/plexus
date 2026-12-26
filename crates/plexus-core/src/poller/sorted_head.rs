use super::{
    read_i64, CursorAdvance, CursorError, DropReason, PollShape, SortedHeadStrategy,
    WATERMARK_MS_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// A numbered scan derives each page against the original watermark. Its events
/// and cursor are committed together only when the scan has finished.
pub(super) struct SortedHeadScan<'a> {
    strategy: SortedHeadStrategy,
    page_field: &'a str,
    prior: &'a Value,
    remaining: usize,
    page: usize,
    seen: BTreeSet<String>,
    advance: Option<CursorAdvance>,
}

impl<'a> SortedHeadScan<'a> {
    pub(super) fn new(shape: &'a PollShape, prior: &'a Value) -> Option<Self> {
        let pagination = shape.sorted_head_pagination.as_ref()?;
        read_i64(prior, WATERMARK_MS_KEY).ok()??;
        Some(Self {
            strategy: SortedHeadStrategy::new(Some(shape))?,
            page_field: &pagination.request_page_field,
            prior,
            remaining: pagination.depth,
            page: 1,
            seen: BTreeSet::new(),
            advance: None,
        })
    }

    /// How many pages a new scan reads at most. Every page before the last is
    /// full, or the scan ends there.
    pub(super) fn most_pages(&self) -> usize {
        self.remaining.div_ceil(self.strategy.page_size)
    }

    pub(super) fn next_page(&mut self, args: &mut Value) {
        self.page += 1;
        args[self.page_field] = json!(self.page);
    }

    pub(super) fn push(
        &mut self,
        response: Option<&Value>,
    ) -> Result<Option<CursorAdvance>, CursorError> {
        let response =
            response.ok_or_else(|| CursorError::InvalidResponse("missing page".into()))?;
        if let Some(field) = &self.strategy.items_field {
            if !response.get(field).is_some_and(Value::is_array) {
                return Err(CursorError::InvalidResponse(format!(
                    "{field} must be an array"
                )));
            }
        }
        let items = self.strategy.items(response)?;
        let count = items.len().min(self.remaining).min(self.strategy.page_size);
        // Keep the request size constant, even at a partial depth boundary:
        // changing it would make the vendor calculate a different page offset.
        let full = count < items.len() || items.len() >= self.strategy.page_size;
        let page =
            self.strategy
                .derive_items(self.prior, &items[..count], full, Some(&mut self.seen))?;
        self.remaining -= count;
        // A row just below the watermark can have become visible only now, so
        // the scan goes on until it meets a row that is too old for that. The
        // gap keeps its own condition: it says that news past the watermark may
        // be unread, and one row below the watermark rules that out.
        let past_late_rows = page
            .dropped
            .iter()
            .any(|(_, reason)| *reason == DropReason::OlderThanWatermark);
        let needs_more = full && !past_late_rows && self.remaining > 0;
        if let Some(advance) = self.advance.as_mut() {
            // Freeze the watermark at page 1. An update can lift an unread item
            // to a page we already read. Its new timestamp is at or after the
            // head we saw. The next poll includes rows tied at the watermark
            // and compares their payloads with storage so same-second edits
            // are eligible too. An item pushed down can appear again on a
            // later page; keep its first observation and count the repeat.
            advance.events.extend(page.events);
            advance.dropped.extend(page.dropped);
            advance.items_examined += page.items_examined;
            advance.coverage_gap = advance.coverage_gap.take().and(page.coverage_gap);
        } else {
            self.advance = Some(page);
        }
        if needs_more {
            Ok(None)
        } else {
            Ok(self.advance.take())
        }
    }
}
