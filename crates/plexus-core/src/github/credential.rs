//! Handle credential preparation: the vault mints an installation token; Plexus
//! never receives an App signing key or exchanges an App JWT with GitHub.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::credentials::{
    CkcredCredentialSource, CkcredRoutePeer, CredentialError, CredentialFailure, ResolvedCredential,
};

mod refusal_log;
pub(crate) use refusal_log::{HandleReadRefusalLog, VaultKeyPath, VaultRefusalLog};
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
pub type BotCredentialFailure = CredentialFailure<BotCredentialDenial>;

#[derive(Clone, Copy, Debug)]
pub enum BotCredentialDenial {
    Transient,
    AuthRequired,
    Permanent,
    KindNotServed,
    ActionDigestUnsupported,
    Legacy(&'static str),
}

impl BotCredentialDenial {
    pub(crate) fn code(self) -> &'static str {
        match self {
            // Keep the existing code for policy refusals as well as for
            // temporarily unavailable policy snapshots.
            Self::Transient | Self::KindNotServed => UNRESOLVABLE_TRANSIENT,
            Self::AuthRequired => UNRESOLVABLE_AUTH_REQUIRED,
            Self::Permanent => UNRESOLVABLE_PERMANENT,
            Self::ActionDigestUnsupported => super::vocabulary::UNSUPPORTED,
            Self::Legacy(code) => code,
        }
    }

    pub(crate) fn from_legacy_code(code: &'static str) -> Self {
        match code {
            UNRESOLVABLE_TRANSIENT => Self::Transient,
            UNRESOLVABLE_AUTH_REQUIRED => Self::AuthRequired,
            UNRESOLVABLE_PERMANENT => Self::Permanent,
            _ => Self::Legacy(code),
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

    fn prepare_bot_leg(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        Ok(self
            .prepare(app_handle_id, generation, reference)
            .map_err(BotCredentialDenial::from_legacy_code)?)
    }

    fn vendor_status(&self, app_handle_id: &str, generation: i64, reference: &str, status: u16);
}

/// Selects a policy token for a governed bot leg. `None` leaves the existing
/// scoped credential path in charge; an error must never fetch a broad token.
pub trait GithubPolicyTokens: Send + Sync {
    /// Mint for an ordinary handle read. This path requires an applied policy
    /// and never gives the caller permission to use a broad credential.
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
    ) -> Result<Option<ResolvedCredential>, BotCredentialFailure>;

    fn prepare_repo_get_suffix(
        &self,
        agent: &str,
        identity: &str,
        repository: &str,
        args: &serde_json::Value,
        binding: Option<&super::vocabulary::ActionBinding>,
    ) -> Result<RepoGetToken, RepoGetFailure>;

    fn bind_repo_get_suffix(
        &self,
        repository: &str,
        args: &serde_json::Value,
        digest: &str,
    ) -> Result<super::vocabulary::ActionBinding, &'static str>;

    fn record_leg(&self, narrowed: bool, broad_suffix: Option<BroadSuffix>);
}

pub enum RepoGetToken {
    Narrowed(ResolvedCredential),
    Broad(BroadSuffix),
}

/// A failed suffix read plus the policy kind selected for its narrowed
/// attempt, if any. The vault refusal stays inside `failure`; the kind only
/// names the fixed catalog entry so the refusal log can separate kinds.
/// A broad fallback that later fails carries no kind.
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

pub struct BroadSuffix {
    /// Redacted route label, not the request path.
    pub template: String,
    pub unmatched: bool,
}

/// The operator-log line written for every bot leg sent with an
/// installation's broad token. A leg is one HTTP request plexus sends to
/// GitHub as a bot; one agent request can take several, such as a pre-read
/// and then the write. Health's leg counters live in memory and
/// reset on restart; one line per leg lets a count over any period be read
/// back from the log. It names only the catalog action and the redacted
/// suffix label, never the request path.
pub fn broad_leg_line(action: &str, suffix: Option<&BroadSuffix>) -> String {
    match suffix {
        Some(suffix) => format!(
            "GitHub bot leg used the broad token: action={action} suffix={}",
            suffix.template
        ),
        None => format!("GitHub bot leg used the broad token: action={action}"),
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
        self.prepare_inner(app_handle_id, credential_generation, reference, true)
            .map_err(|failure| failure.error.code())
    }

    fn prepare_inner(
        &self,
        app_handle_id: &str,
        credential_generation: i64,
        reference: &str,
        log_legacy_diagnostic: bool,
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
        // The governance engine logs failures for GitHub bot requests because
        // it knows the repository. Other callers still need a diagnostic here.
        let scoped = self.source.get_scoped_with_refusal(reference).map_err(|failure| {
            failure.map_error(|error| {
                if log_legacy_diagnostic {
                    crate::diag!(warn transport:
                        "scoped credential read failed for handle {app_handle_id} ({reference}): {error}");
                }
                BotCredentialDenial::from(error)
            })
        })?;
        if scoped.credential_id != reference {
            if log_legacy_diagnostic {
                crate::diag!(warn transport:
                    "scoped credential read for handle {app_handle_id} asked for {reference} but the vault resolved {}",
                    scoped.credential_id);
            }
            return Err(BotCredentialFailure::from(Permanent).after_vault_read());
        }
        if !scoped
            .credential
            .expires_at_ms
            .is_some_and(|expiry| expiry.saturating_sub(EXPIRY_MARGIN_MS) > (self.now_ms)())
        {
            if log_legacy_diagnostic {
                crate::diag!(warn transport:
                    "scoped credential for handle {app_handle_id} ({reference}) has no expiry or expires within the refresh margin");
            }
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
        status: u16,
    ) {
        if status == 401 {
            if let Ok(mut cache) = self.cache.lock() {
                self.invalidation
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                cache.remove(&(app_handle_id.to_owned(), generation));
            }
            self.source.report_scoped_auth_failure(reference, status);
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

    fn prepare_bot_leg(
        &self,
        app_handle_id: &str,
        generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        self.prepare_inner(app_handle_id, generation, reference, false)
    }

    fn vendor_status(&self, app_handle_id: &str, generation: i64, reference: &str, status: u16) {
        HandleCredentialPreparer::vendor_status(self, app_handle_id, generation, reference, status)
    }
}

#[cfg(test)]
mod broad_leg_line_tests {
    use super::*;

    #[test]
    fn names_the_action_and_only_the_redacted_suffix() {
        let suffix = BroadSuffix {
            template: "commits/{}".into(),
            unmatched: true,
        };
        assert_eq!(
            broad_leg_line("github.repo.get", Some(&suffix)),
            "GitHub bot leg used the broad token: action=github.repo.get suffix=commits/{}"
        );
        assert_eq!(
            broad_leg_line("add_issue_comment", None),
            "GitHub bot leg used the broad token: action=add_issue_comment"
        );
    }
}
