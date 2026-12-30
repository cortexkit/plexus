//! How a daemon crate writes a log line.
//!
//! Every line is one plain `tracing` macro with a literal target, named fields
//! and a fixed sentence:
//!
//! ```ignore
//! tracing::warn!(
//!     target: "governance",
//!     connection_id = %id,
//!     error = %error,
//!     "local server could not be held"
//! );
//! ```
//!
//! A user's public problem report may show only sentences and fields listed in
//! `crates/plexus-module/doctor-manifest.json`, and that list is generated from
//! these calls. So a value never goes into the sentence, and a call never sits
//! inside another macro's arguments (`tokio::select!`, `macro_rules!`), where
//! the generator cannot see it.
//!
//! CONTRIBUTING.md, under "Log lines", says how to choose the level, the target
//! and the field names, and how to regenerate the list.

/// The closed set of targets a log line may name: the part of the module an
/// operator filters on (`CK_LOG=plexus.wire=debug`).
///
/// Each name has to correspond to something that exists in the code rather than
/// to a category someone liked. The shared log maps a target it cannot parse
/// back to the bare `plexus` root, so a typo would cost the attribution
/// silently; the module crate's doctor tests fail on a target missing here. A
/// name is lowercase letters, digits and hyphens: with an underscore the shared
/// log can't parse it.
pub const COMPONENTS: &[&str] = &[
    // Publishing event notices to the fleet bus: the outbox drain and the labels
    // each notice carries.
    "bus",
    // Vendor catalog discovery and the action inventory it maintains.
    "catalog",
    // Consent cards filed with Approvals (Cingulate) for calls held for approval,
    // and the user's answers read back from them.
    "consent",
    // Authorization, the audit journal, uncertain-write reconciliation, and the
    // operator's changes to grants, ceilings and policies.
    "governance",
    // What the module reports about its own liveness, and the probes behind it.
    "health",
    // The mail that a person assigned to a Fonso, read through Gmail. Never an
    // address, a sender or a subject.
    "mail",
    // One poll cycle's execution: actor enrichment and the drop ledger.
    "poller",
    // Hosted webhook connection, sequence gaps, and admission/drop decisions.
    "relay",
    // One scheduling pass: due selection, retention trims, per-pass diagnosis.
    "scheduler",
    // The governed web search tool: its rate limits, cache and backend calls.
    "search",
    // The store itself: schema posture, and store faults answered on the facade.
    "storage",
    // The vendor transports: MCP remote, the local MCP route adapter, REST.
    "transport",
    // The subc route surface: binds, frames, and call admission.
    "wire",
];
