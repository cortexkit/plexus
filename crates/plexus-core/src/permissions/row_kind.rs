//! What a row of the Permissions page stands for, read from its id.
//!
//! The page and the apps keep the id without looking into it. Everything here
//! that does something with a row asks [`RowKind::of`] and matches every kind,
//! so a new kind doesn't compile until each of those places has decided.

use crate::storage::{fleet_allows, fleet_denies};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKind {
    /// One or more grants: a bot, a search, a label or a plugin. Always allows.
    Grants,
    /// A standing rule of this computer, an "Always allow" or a "Don't allow".
    Rule(LocalRule),
    /// What a paired computer may or may not do.
    Paired,
    /// An "Always allow" that a signed record gives on several computers.
    SharedAllow,
    /// A "Don't allow" that a signed record gives on several computers.
    SharedDeny,
    /// No row has such an id. Nothing may be changed for it.
    Unknown,
}

/// The two tables that hold this computer's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRule {
    Target,
    Email,
}

impl RowKind {
    /// The kind is only how the id reads. Whether the row is still there, and
    /// whether it allows or denies, is for the store to say at that moment.
    pub fn of(id: &str) -> Self {
        [
            ("plx_", Self::Grants),
            ("plxr_", Self::Rule(LocalRule::Target)),
            ("plxe_", Self::Rule(LocalRule::Email)),
            ("plxf_", Self::Paired),
            (fleet_allows::ID_PREFIX, Self::SharedAllow),
            (fleet_denies::ID_PREFIX, Self::SharedDeny),
        ]
        .into_iter()
        .find(|(prefix, _)| id.starts_with(*prefix))
        .map_or(Self::Unknown, |(_, kind)| kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_of_row_is_known_by_its_id() {
        for (id, kind) in [
            ("plx_0123456789ab", RowKind::Grants),
            ("plxr_0123", RowKind::Rule(LocalRule::Target)),
            ("plxe_0123", RowKind::Rule(LocalRule::Email)),
            ("plxf_0123", RowKind::Paired),
            ("fleet-allow:grant:0123", RowKind::SharedAllow),
            ("fleet-deny:deny:0123", RowKind::SharedDeny),
            // A family that this version doesn't have yet, and what only looks
            // like one of these.
            ("plxg_0123", RowKind::Unknown),
            ("plx", RowKind::Unknown),
            ("plxr", RowKind::Unknown),
            ("fleet-allow", RowKind::Unknown),
            (" plx_0123", RowKind::Unknown),
            ("", RowKind::Unknown),
        ] {
            assert_eq!(RowKind::of(id), kind, "{id}");
        }
    }
}
