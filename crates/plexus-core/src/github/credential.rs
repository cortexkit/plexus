//! Refusals and policy tokens for requests made with a GitHub App.

use crate::credentials::{CredentialError, CredentialFailure, ResolvedCredential, ScopeReason};

mod refusal_log;
pub(crate) use refusal_log::{HandleReadRefusalLog, VaultRefusalLog};
#[cfg(feature = "test-support")]
pub mod test_support;

/// Refusal codes for a handle token plexus could not obtain. Callers match on
/// the `handle_credential_unresolvable` prefix; the brace detail says whether
/// retrying can help. `transient` may clear on retry. `auth_required` needs a
/// person to repair the GitHub App (uninstalled, or installed on two
/// accounts). `permanent` is a plexus setup fault such as a missing vault
/// grant, a malformed reference, or a token the vault served that Plexus must
/// refuse.
pub const UNRESOLVABLE_TRANSIENT: &str = "handle_credential_unresolvable{class: transient}";
pub const UNRESOLVABLE_AUTH_REQUIRED: &str = "handle_credential_unresolvable{class: auth_required}";
pub const UNRESOLVABLE_PERMANENT: &str = "handle_credential_unresolvable{class: permanent}";
/// The bot can't do this at GitHub yet: the person hasn't given a permission,
/// or the bot's App can't use the repository or lacks a GitHub permission. No
/// retry helps by itself, and no operator on this computer can repair it, so it
/// has a code of its own. The `gh` shim reads it.
pub const PERMISSION_NOT_GIVEN: &str = "bot_permission_not_given";

/// What the Fonso reads with [`PERMISSION_NOT_GIVEN`] after `grant_not_in_effect`.
/// Both names come from Plexus: the vocabulary's action for the request, and
/// the bound repository.
pub(crate) fn permission_not_given(action: &str, repository: &str) -> String {
    format!(
        "Your GitHub bot doesn't have the permission for this yet ({action} on {repository}). \
         The person gives it on an approval card."
    )
}

const PAUSED: &str = "Your GitHub bot's permissions are paused";

/// Whether a refusal before sending brings a sentence that the Fonso is to
/// read. Every other one keeps the general words of its code.
pub fn says_why(code: &str, message: &str) -> bool {
    code == PERMISSION_NOT_GIVEN || message.starts_with(PAUSED)
}

/// What the Fonso reads when the vault answers `grant_paused`. The vault goes on
/// by itself once it has every removal that the person's other computers made.
pub(crate) fn permissions_paused(action: &str, repository: &str) -> String {
    format!(
        "{PAUSED} until this computer has caught up with the person's other computers \
         ({action} on {repository}). It goes on by itself once one of them is on."
    )
}

/// The way out when the repository belongs to another owner now. A bot's app is
/// private, and GitHub installs such an app only on the account that owns it.
/// It says no more than GitHub's own pages, read 26 December 2026:
/// <https://docs.github.com/en/apps/maintaining-github-apps/transferring-ownership-of-a-github-app>
/// and <https://docs.github.com/en/apps/using-github-apps/installing-a-github-app-from-a-third-party>.
const REPOSITORY_MOVED: &str =
    "If the repository was moved to another account or an organization, that page doesn't offer it \
     until the app belongs to that account, too: the person transfers the app to it, in the app's \
     settings at GitHub under \"Advanced\", and then installs it there. In an organization, an \
     owner may have to install it.";

/// What the Fonso reads with [`PERMISSION_NOT_GIVEN`] after the vault's
/// grants-mode `policy_token_scope_unavailable`. `slug` comes from Plexus's own
/// `github_app:<slug>` reference and `reason` is already checked, so the vault
/// reply never writes text of its own into the sentence.
pub(crate) fn app_scope_unavailable(
    reason: Option<&ScopeReason>,
    slug: &str,
    action: &str,
    repository: &str,
) -> String {
    use crate::credentials::ScopeReason;
    match reason {
        Some(ScopeReason::RepositoryNotAccessible) => format!(
            "Your GitHub bot's app can't use {repository} yet ({action}). The person adds it at \
             https://github.com/apps/{slug}/installations/new, under \"Repository access\". \
             {REPOSITORY_MOVED}"
        ),
        Some(ScopeReason::MissingPermissions(permissions)) => {
            let listed: Vec<String> = permissions
                .iter()
                .map(|(name, access)| format!("{name} ({access})"))
                .collect();
            format!(
                "Your GitHub bot's app lacks a permission at GitHub for this: {} \
                 ({action} on {repository}). The person adds it in the app's settings at GitHub. \
                 If the app asks for it already, they accept it at \
                 https://github.com/apps/{slug}/installations/new.",
                crate::permissions::joined(&listed)
            )
        }
        None => format!(
            "Your GitHub bot's app can't do this at GitHub yet ({action} on {repository}). \
             Mostly the app can't use the repository: the person adds it at \
             https://github.com/apps/{slug}/installations/new, under \"Repository access\". \
             If it's there already, the app lacks a permission, or a new one waits there to be accepted. \
             {REPOSITORY_MOVED}"
        ),
    }
}

pub type BotCredentialFailure = CredentialFailure<BotCredentialDenial>;

#[derive(Clone, Copy, Debug)]
pub enum BotCredentialDenial {
    Transient,
    AuthRequired,
    Permanent,
    NotGiven,
    /// The App can't use the repository at GitHub or lacks a GitHub permission.
    /// It shares [`PERMISSION_NOT_GIVEN`] with [`Self::NotGiven`] so callers
    /// handle it the same way, with a sentence of its own.
    AppScopeUnavailable,
    KindNotServed,
    ActionDigestUnsupported,
}

impl BotCredentialDenial {
    pub(crate) fn code(self) -> &'static str {
        match self {
            // Keep the existing code for policy refusals as well as for
            // temporarily unavailable policy snapshots.
            Self::Transient | Self::KindNotServed => UNRESOLVABLE_TRANSIENT,
            Self::AuthRequired => UNRESOLVABLE_AUTH_REQUIRED,
            Self::Permanent => UNRESOLVABLE_PERMANENT,
            Self::NotGiven | Self::AppScopeUnavailable => PERMISSION_NOT_GIVEN,
            Self::ActionDigestUnsupported => super::vocabulary::UNSUPPORTED,
        }
    }

    pub(crate) fn read_retryable(self) -> bool {
        matches!(self, Self::Transient)
    }
}
pub(crate) const APP_PREFIX: &str = "github_app:";

pub(crate) fn app_reference(app_handle_id: &str) -> String {
    format!("{APP_PREFIX}{app_handle_id}")
}

pub(crate) fn bot_login(reference: &str) -> Option<String> {
    reference
        .strip_prefix(APP_PREFIX)
        .filter(|slug| !slug.is_empty())
        .map(|slug| format!("{slug}[bot]"))
}

/// The refusal code for a vault read failure, keyed on the class the vault's
/// own error reports rather than a class chosen here.
impl From<CredentialError> for BotCredentialDenial {
    fn from(error: CredentialError) -> Self {
        match error {
            CredentialError::AuthRequired => Self::AuthRequired,
            CredentialError::Permanent(_) => Self::Permanent,
            CredentialError::Transient(_) => Self::Transient,
        }
    }
}

/// Mints a policy token for a governed GitHub request. An error refuses the
/// request; governed bot legs cannot use an installation-wide credential.
pub trait GithubPolicyTokens: Send + Sync {
    /// Mint for an ordinary handle read. This path needs the vault's view of
    /// the bots and never gives the caller permission to use a broad credential.
    fn prepare_handle_read(
        &self,
        agent: &str,
        identity: &str,
        action: &str,
        repository: &str,
        args: &serde_json::Value,
    ) -> Result<ResolvedCredential, BotCredentialFailure>;

    fn prepare(
        &self,
        agent: &str,
        identity: &str,
        kind: &str,
        repository: &str,
        binding: Option<&super::vocabulary::ActionBinding>,
    ) -> Result<ResolvedCredential, BotCredentialFailure>;

    fn prepare_repo_get_suffix(
        &self,
        agent: &str,
        identity: &str,
        repository: &str,
        args: &serde_json::Value,
        binding: Option<&super::vocabulary::ActionBinding>,
    ) -> Result<ResolvedCredential, RepoGetFailure>;

    fn bind_repo_get_suffix(
        &self,
        repository: &str,
        args: &serde_json::Value,
        digest: Option<&str>,
    ) -> Result<super::vocabulary::ActionBinding, &'static str>;

    fn record_leg(&self);
}

/// A failed suffix read plus the kind selected for its narrowed
/// attempt, if any. The vault refusal stays inside `failure`; the kind only
/// names the fixed catalog entry so the refusal log can separate kinds.
pub struct RepoGetFailure {
    pub failure: BotCredentialFailure,
    pub policy_kind: Option<String>,
}

impl RepoGetFailure {
    pub fn new(failure: BotCredentialFailure, policy_kind: Option<String>) -> Self {
        Self {
            failure,
            policy_kind,
        }
    }
}

impl From<BotCredentialFailure> for RepoGetFailure {
    fn from(failure: BotCredentialFailure) -> Self {
        Self {
            failure,
            policy_kind: None,
        }
    }
}
