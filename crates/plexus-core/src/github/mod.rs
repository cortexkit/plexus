//! GitHub App bot writes: repository resolution, bounded list pagination, the
//! scoped vault credential used at dispatch, and the receipt ledger that keeps
//! a retried request from being sent twice. Handle, binding and receipt
//! storage, and the store-backed governance projections, live under
//! `storage::github_store`.

pub mod bot_action;
pub mod bot_permissions;
pub mod control;
pub mod credential;
pub mod facade;
pub mod manifest_binding;
pub mod moved_bot;
pub mod pagination;
pub mod reads;
pub mod receipt;
pub mod resolver;
pub mod sweeper;
pub mod vocabulary;

/// The principal that bot requests from AFT's GitHub shim carry when they
/// reach plexus. Each imported handle's write grants name it. Other modules
/// reach the bot-request facade only through a module grant of their own on
/// the handle connection (prefrontal's seen-marker reaction, or one an
/// operator adds with `github.handle.grant`).
pub const AFT_PRINCIPAL: &str = "reserved:aft";

pub const PREFRONTAL_MODULE_ID: &str = "prefrontal";
pub const PREFRONTAL_PRINCIPAL: &str = "reserved:prefrontal";

pub fn is_prefrontal(principal: &str) -> bool {
    principal == PREFRONTAL_PRINCIPAL
}

/// The one stored and compared form of a GitHub `owner/repo` name: ASCII
/// lowercase. GitHub resolves owner and repository names without regard to
/// case, so `Org/Repo` and `org/repo` are one repository and must find one
/// binding. Event keys, repository ownership and the repository id cache
/// already key on the lowercase name (SQL `lower`, which is ASCII-only, as
/// this is).
pub fn canonical_repository(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// `name` in its stored form, or `None` when it isn't a well-formed `owner/name`.
/// It says nothing about whether GitHub has such a repository: a name with a
/// full stop at the end is well-formed.
pub fn repository_name(name: &str) -> Option<String> {
    let name = canonical_repository(name);
    let (owner, repo) = resolver::split_repository(&name).ok()?;
    let plain = [owner, repo].iter().all(|part| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    });
    (plain && !matches!(repo, "." | "..")).then_some(name)
}

pub(crate) fn is_bot_author(author: &serde_json::Value, bot_login: &str) -> bool {
    author["login"]
        .as_str()
        .is_some_and(|login| login.eq_ignore_ascii_case(bot_login))
        && author["type"].as_str() == Some("Bot")
}
