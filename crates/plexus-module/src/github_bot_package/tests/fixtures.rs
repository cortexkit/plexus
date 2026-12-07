//! Synthetic Basal replies used until the package ownership contract has recorded replies.

pub(super) const REGISTERED_PENDING: &str = r#"{"result":{"outcome":"card_raised","state":"pending","new":true,"card_id":"card-v1","install_id":"install-v1","attempt":1,"code_hash":"sha256-v1"}}"#;
pub(super) const REGISTERED_APPROVED: &str = r#"{"result":{"state":"approved","new":false}}"#;
pub(super) const ENSURED: &str = r#"{"result":{"outcome":"ensured"}}"#;
pub(super) const REMOVED: &str = r#"{"result":{"outcome":"removed"}}"#;
pub(super) const ALREADY_ABSENT: &str = r#"{"result":{"outcome":"already_absent"}}"#;
pub(super) const PENDING: &str = r#"{"error":{"code":"version_pending","message":"approval pending","detail":{"retryable":true}}}"#;
pub(super) const MOVED: &str = r#"{"error":{"code":"agent_moved","message":"agent moved","detail":{"holder_box":"other-box"}}}"#;
pub(super) const ARCHIVED: &str =
    r#"{"error":{"code":"agent_archived","message":"agent archived"}}"#;
pub(super) const STALE: &str =
    r#"{"error":{"code":"generation_stale","message":"generation stale","detail":{"current":41}}}"#;
pub(super) const CONFLICT: &str =
    r#"{"error":{"code":"generation_conflict","message":"generation conflict"}}"#;
pub(super) const NOT_FOUND: &str =
    r#"{"error":{"code":"not_found","message":"version not registered"}}"#;
