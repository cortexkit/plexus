//! Vault-verified agent policy documents and the Plexus GitHub load check.

pub mod bot_grants;
mod check;
mod model;
pub(crate) mod plan;
mod suffix;
mod wire;

pub use check::{check_github, CheckedGitHub, Unserved};
pub use model::{AgentPolicy, Binding, MAX_POLICY_BYTES};
pub(super) use model::{Class, Request};
pub use plan::{AgentChange, ApplyPlan, PolicyConflict};
pub use suffix::SuffixMatch;
pub(super) use suffix::{is_suffix_get, match_suffix_kinds};
pub use wire::{read_active, ActivePolicy, PolicyRollout, ReadFailure, WatchNotice};

pub(super) fn valid_grant_id(id: &str) -> bool {
    model::lower_hex(id, 32)
}

#[cfg(test)]
mod tests;
