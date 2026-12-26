//! Handle credential preparation: the vault mints an installation token; Plexus
//! never receives an App signing key or exchanges an App JWT with GitHub.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::credentials::{
    CkcredCredentialSource, CkcredRoutePeer, CredentialError, CredentialFailure,
    ResolvedCredential, ScopeReason,
};

mod refusal_log;
pub(crate) use refusal_log::{HandleReadRefusalLog, VaultRefusalLog};
#[cfg(feature = "test-support")]
pub mod test_support;

const EXPIRY_MARGIN_MS: i64 = 60_000;

/// Refusal codes for a handle token plexus could not obtain. Callers match on
/// the `handle_credential_unresolvable` prefix; the brace detail says whether
/// retrying can help. `transient` may clear on retry. `auth_required` needs a
/// person to repair the GitHub App (uninstalled, or installed on two
/// accounts). `permanent` is a plexus setup fault such as a missing vault
/// grant, a malformed reference, or a token the vault served that plexus must
/// refuse. The codes are fixed strings so the provider trait can keep its
/// `&'static str` error type.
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

/// Secret-bearing operations supplied to the store-backed governance seam.
/// The seam owns the handle identity; callers cannot supply a vault reference.
pub trait HandleCredentialProvider: Send + Sync {
    fn prepare(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, &'static str>;

    fn vendor_status(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
        refused_version: u64,
        status: u16,
    );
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

/// An injectable clock keeps cache expiry independent of wall-clock tests.
pub struct HandleCredentialPreparer<P> {
    source: CkcredCredentialSource<P>,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    invalidation: std::sync::atomic::AtomicU64,
    cache: Mutex<HashMap<(String, i64), ResolvedCredential>>,
}

impl<P: CkcredRoutePeer + 'static> HandleCredentialPreparer<P> {
    pub fn new(
        source: CkcredCredentialSource<P>,
        now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            source,
            now_ms,
            invalidation: std::sync::atomic::AtomicU64::new(0),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The reference and generation come from the handle row, never the caller.
    /// Refuse a mismatched resolved id before a token can reach the transport.
    pub fn prepare(
        &self,
        app_handle_id: &str,
        credential_generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, &'static str> {
        self.prepare_inner(app_handle_id, credential_generation, reference)
            .map_err(|failure| failure.error.code())
    }

    fn prepare_inner(
        &self,
        app_handle_id: &str,
        credential_generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        use BotCredentialDenial::{Permanent, Transient};
        if !reference.starts_with(APP_PREFIX) || reference.len() <= APP_PREFIX.len() {
            return Err(Permanent.into());
        }
        let key = (app_handle_id.to_owned(), credential_generation);
        let mut cache = self.cache.lock().map_err(|_| Transient)?;
        if let Some(token) = cache.get(&key) {
            if token
                .expires_at_ms
                .is_some_and(|expiry| expiry.saturating_sub(EXPIRY_MARGIN_MS) > (self.now_ms)())
            {
                return Ok(token.clone());
            }
        }
        cache.remove(&key);
        let invalidation = self.invalidation.load(std::sync::atomic::Ordering::SeqCst);
        drop(cache);
        // Vault I/O must not hold the cache lock: unrelated handles can prepare
        // their credentials while this handle waits for its token.
        let scoped = self
            .source
            .get_scoped_with_refusal(reference)
            .map_err(|failure| {
                failure.map_error(|error| {
                    tracing::warn!(
                        target: "transport",
                        %app_handle_id,
                        credential_reference = %reference,
                        %error,
                        "scoped credential read failed"
                    );
                    BotCredentialDenial::from(error)
                })
            })?;
        if scoped.credential_id != reference {
            tracing::warn!(
                target: "transport",
                %app_handle_id,
                credential_reference = %reference,
                resolved_credential = %scoped.credential_id,
                "scoped credential read answered for a different credential"
            );
            return Err(BotCredentialFailure::from(Permanent).after_vault_read());
        }
        if !scoped
            .credential
            .expires_at_ms
            .is_some_and(|expiry| expiry.saturating_sub(EXPIRY_MARGIN_MS) > (self.now_ms)())
        {
            tracing::warn!(
                target: "transport",
                %app_handle_id,
                credential_reference = %reference,
                "scoped credential has no expiry or expires within the refresh margin"
            );
            let denial = if scoped.credential.expires_at_ms.is_some() {
                Transient
            } else {
                Permanent
            };
            return Err(BotCredentialFailure::from(denial).after_vault_read());
        }
        let mut cache = self.cache.lock().map_err(|_| Transient)?;
        cache.retain(|(id, generation), _| {
            id != app_handle_id || *generation >= credential_generation
        });
        // Do not repopulate the cache from a vault read that overlapped a 401.
        // The caller still receives the vault's answer; the next call fetches
        // again rather than reusing a possibly rejected token.
        if invalidation == self.invalidation.load(std::sync::atomic::Ordering::SeqCst) {
            cache.insert(key, scoped.credential.clone());
        }
        Ok(scoped.credential)
    }

    /// A GitHub 401 invalidates only the rejected generation. 403 means the
    /// token was accepted but lacks permission for the requested resource.
    pub fn vendor_status(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
        refused_version: u64,
        status: u16,
    ) {
        if status == 401 {
            if let Ok(mut cache) = self.cache.lock() {
                self.invalidation
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                cache.remove(&(app_handle_id.to_owned(), generation));
            }
            self.source
                .report_scoped_auth_failure(reference, refused_version, status);
        }
    }
}

impl<P: CkcredRoutePeer + 'static> HandleCredentialProvider for HandleCredentialPreparer<P> {
    fn prepare(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, &'static str> {
        HandleCredentialPreparer::prepare(self, app_handle_id, generation, reference)
    }

    fn vendor_status(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
        refused_version: u64,
        status: u16,
    ) {
        HandleCredentialPreparer::vendor_status(
            self,
            app_handle_id,
            generation,
            reference,
            refused_version,
            status,
        )
    }
}
