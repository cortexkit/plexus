//! Vault-verified agent policy documents and the Plexus GitHub load check.

mod check;
mod model;
pub(crate) mod plan;
mod suffix;
mod wire;

pub use check::{check_github, CheckedGitHub, Unserved};
pub use model::{AgentPolicy, MAX_POLICY_BYTES};
pub(super) use model::{Class, Request};
pub use plan::{AgentChange, ApplyPlan, PolicyConflict};
pub(super) use suffix::{is_suffix_get, match_suffix_kinds};
pub use suffix::{repo_get_suffix_template, SuffixMatch};
pub use wire::{read_active, ActivePolicy, PolicyRollout, ReadFailure, WatchNotice};

#[cfg(test)]
mod tests;
