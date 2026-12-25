//! What a Fonso's GitHub bot may do on this computer: the vault's view of which
//! bot has which repository, the rules that say which requests exist, and the
//! plan that brings the stored grants in line with both.

pub mod bot_grants;
mod check;
mod model;
pub(crate) mod plan;
mod suffix;

pub use check::{check_github, CheckedGitHub, Unserved};
pub(super) use model::{only_true, Approval, Class, Extractor, Kind, Leg, Request};
pub use model::{Action, Binding, Rules};
pub use plan::{AgentChange, ApplyPlan, PolicyConflict};
pub use suffix::SuffixMatch;
pub(super) use suffix::{is_suffix_get, match_suffix_kinds, SuffixKind};

pub(super) fn valid_grant_id(id: &str) -> bool {
    model::lower_hex(id, 32)
}

#[cfg(test)]
mod tests;
