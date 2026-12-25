//! What a Fonso's GitHub bot may do on this computer: the vault's view of which
//! bot has which repository, the rules that say which requests exist, and the
//! plan that brings the stored grants in line with both.

mod check;
pub(crate) mod plan;
mod rules;
mod suffix;
pub mod vault_view;

pub use check::{check_github, CheckedGitHub, Unserved};
pub use plan::{AgentChange, ApplyPlan, PermissionConflict};
pub(super) use rules::{only_true, Approval, Class, Extractor, Kind, Leg, Request};
pub use rules::{Action, Binding, Rules};
pub use suffix::SuffixMatch;
pub(super) use suffix::{is_suffix_get, match_suffix_kinds, SuffixKind};

pub(super) fn valid_grant_id(id: &str) -> bool {
    rules::lower_hex(id, 32)
}

#[cfg(test)]
mod tests;
