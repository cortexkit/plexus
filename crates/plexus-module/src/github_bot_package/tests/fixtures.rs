//! Requests and replies recorded by Basal's package management surface.

macro_rules! vector {
    ($name:literal) => {
        include_str!(concat!(
            "../../../tests/fixtures/basal-package-owner-v1/",
            $name,
            ".json"
        ))
    };
}

pub(super) const REGISTERED_PENDING: &str = vector!("register-first");
pub(super) const REGISTERED_APPROVED: &str = vector!("register-approved");
pub(super) const REGISTERED_SAME_BYTES: &str = vector!("register-same-bytes");
pub(super) const NON_OWNER: &str = vector!("register-non-owner");
pub(super) const ENSURED: &str = vector!("ensure-new");
pub(super) const REPLAY: &str = vector!("ensure-replay");
pub(super) const REMOVED: &str = vector!("remove-present");
pub(super) const ALREADY_ABSENT: &str = vector!("remove-already-absent");
pub(super) const PENDING: &str = vector!("ensure-version-pending");
pub(super) const MOVED: &str = vector!("ensure-agent-moved");
pub(super) const ARCHIVED: &str = vector!("ensure-agent-archived");
pub(super) const STALE: &str = vector!("ensure-generation-stale");
pub(super) const CONFLICT: &str = vector!("ensure-generation-conflict");
