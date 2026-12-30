//! Credential custody seam used by governance and the in-process harness.
//!
//! The trait resolves a connection's vault credential id into a zeroizing
//! payload; bindings hold only that reference, never a bearer secret. The stub
//! keys responses by a fingerprint of the id, so its configuration and
//! diagnostics never need to retain the raw value.

#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;
use std::sync::Mutex;

use zeroize::{Zeroize, Zeroizing};

mod installation_repositories;
mod policy_token;
mod refusals;
pub mod vault_start;
pub use installation_repositories::{
    InstallationRepositories, InstallationRepositoriesFailure, InstallationRepository,
};
pub use policy_token::PolicyTokenFailure;
pub(crate) use policy_token::ScopeReason;

use crate::fingerprint;

/// The supervised module that owns the credential vault.
pub const CLAUSTRUM_MODULE_ID: &str = "claustrum";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermanentCredentialError {
    NotFound,
    RefreshUnsupported,
    Corrupt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransientCredentialError {
    RefreshFailed,
    VaultLocked,
    ContextOverflow,
    /// The person signed in on another of their computers. The vault there keeps
    /// the sign-in, and it can't be reached now.
    HomeUnreachable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    Permanent(PermanentCredentialError),
    AuthRequired,
    Transient(TransientCredentialError),
}

impl CredentialError {
    pub fn class(&self) -> &'static str {
        match self {
            Self::Permanent(_) => "permanent",
            Self::AuthRequired => "auth_required",
            Self::Transient(_) => "transient",
        }
    }
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Permanent(reason) => write!(formatter, "permanent credential error: {reason:?}"),
            Self::AuthRequired => formatter.write_str("credential authentication required"),
            Self::Transient(reason) => write!(formatter, "transient credential error: {reason:?}"),
        }
    }
}

impl std::error::Error for CredentialError {}

/// A resolved credential whose payload is zeroized when dropped.
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolvedCredential {
    payload: Zeroizing<Vec<u8>>,
    pub expires_at_ms: Option<i64>,
    pub record_version: u64,
    account_id: Option<String>,
}

impl std::fmt::Debug for ResolvedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolvedCredential")
            .field("payload_present", &!self.payload.is_empty())
            .field("payload_len", &self.payload.len())
            .field("expires_at_ms", &self.expires_at_ms)
            .field("record_version", &self.record_version)
            .finish()
    }
}

impl ResolvedCredential {
    /// The credential for a vendor whose reviewed manifest declares
    /// `auth.mode = none`: an empty payload that never leaves the process,
    /// because such a vendor has nothing to present. Header binding skips
    /// empty payloads, so an anonymous credential cannot produce a header
    /// carrying only a prefix (an `Authorization: Bearer ` with no token would
    /// look like a malformed credential to the vendor rather than an absent
    /// one).
    pub fn anonymous() -> Self {
        Self {
            payload: Zeroizing::new(Vec::new()),
            expires_at_ms: None,
            record_version: 0,
            account_id: None,
        }
    }

    pub fn new(payload: Vec<u8>, expires_at_ms: Option<i64>, record_version: u64) -> Self {
        Self {
            payload: Zeroizing::new(payload),
            expires_at_ms,
            record_version,
            account_id: None,
        }
    }

    pub fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    /// The vault's identity for this exact credential, not an earlier list entry.
    pub fn account_id(&self) -> Option<&str> {
        self.account_id.as_deref()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_account_id_for_test(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }
}

/// The credential source is deliberately narrower than the claustrum vault's wire API.
pub trait CredentialSource: Send + Sync {
    fn get_by_id(&self, _credential_id: &str) -> Result<ResolvedCredential, CredentialError> {
        Err(CredentialError::Permanent(
            PermanentCredentialError::NotFound,
        ))
    }

    /// Tell the vault that a service refused this version of a credential.
    fn report_id_auth_failure(
        &self,
        _credential_id: &str,
        _record_version: u64,
        _provider_status: u16,
    ) {
    }

    /// Tell the source that a service took this credential.
    fn credential_accepted(&self, _credential_id: &str) {}

    fn email_sign_ins(&self) -> Result<Vec<crate::email::SignIn>, CredentialError> {
        Ok(Vec::new())
    }

    fn get_for_email_account(
        &self,
        account: &crate::email::Account,
    ) -> Result<ResolvedCredential, CredentialError> {
        self.get_by_id(&account.credential_id)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, PartialEq, Eq)]
pub enum StubCredentialResponse {
    Success {
        payload: Vec<u8>,
        expires_at_ms: Option<i64>,
        record_version: u64,
    },
    Error(CredentialError),
}

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Debug for StubCredentialResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Success {
                payload,
                expires_at_ms,
                record_version,
            } => formatter
                .debug_struct("Success")
                .field("payload_len", &payload.len())
                .field("expires_at_ms", expires_at_ms)
                .field("record_version", record_version)
                .finish(),
            Self::Error(error) => formatter.debug_tuple("Error").field(error).finish(),
        }
    }
}

/// Configurable in-process source for governance tests. It never exposes raw
/// credential names in its map keys or error messages.
#[derive(Clone, Default)]
#[cfg(any(test, feature = "test-support"))]
pub struct StubCredentialSource {
    responses: Arc<Mutex<HashMap<String, StubCredentialResponse>>>,
    default_response: Arc<Mutex<Option<StubCredentialResponse>>>,
    /// Auth failures reported back to the vault, as (fingerprint, status,
    /// record_version).
    ///
    /// Recorded because the trait's default implementation of
    /// `report_id_auth_failure` is an empty body, so a stub that does not override
    /// it cannot distinguish a caller that reports from one that never does.
    /// The fingerprint is stored rather than the credential name.
    auth_failure_reports: Arc<Mutex<Vec<(String, u16, u64)>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl StubCredentialSource {
    pub fn with_default_success(payload: Vec<u8>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(HashMap::new())),
            default_response: Arc::new(Mutex::new(Some(StubCredentialResponse::Success {
                payload,
                expires_at_ms: None,
                record_version: 1,
            }))),
            auth_failure_reports: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn set_default_response(&self, response: StubCredentialResponse) {
        if let Ok(mut current) = self.default_response.lock() {
            *current = Some(response);
        }
    }

    pub fn set_response(&self, handle: &[u8], response: StubCredentialResponse) {
        if let Ok(mut responses) = self.responses.lock() {
            responses.insert(fingerprint(handle), response);
        }
    }

    pub fn set_success(
        &self,
        handle: &[u8],
        payload: Vec<u8>,
        expires_at_ms: Option<i64>,
        record_version: u64,
    ) {
        self.set_response(
            handle,
            StubCredentialResponse::Success {
                payload,
                expires_at_ms,
                record_version,
            },
        );
    }

    pub fn set_error(&self, handle: &[u8], error: CredentialError) {
        self.set_response(handle, StubCredentialResponse::Error(error));
    }

    /// Auth failures this source was told about, in order.
    pub fn auth_failure_reports(&self) -> Vec<(String, u16, u64)> {
        self.auth_failure_reports
            .lock()
            .map(|reports| reports.clone())
            .unwrap_or_default()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl CredentialSource for StubCredentialSource {
    fn report_id_auth_failure(&self, id: &str, version: u64, status: u16) {
        if let Ok(mut reports) = self.auth_failure_reports.lock() {
            reports.push((fingerprint(id.as_bytes()), status, version));
        }
    }

    fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
        let key = fingerprint(id.as_bytes());
        let response = self
            .responses
            .lock()
            .map_err(|_| CredentialError::Transient(TransientCredentialError::VaultLocked))?
            .get(&key)
            .cloned()
            .or_else(|| {
                self.default_response
                    .lock()
                    .ok()
                    .and_then(|value| value.clone())
            })
            .ok_or(CredentialError::Permanent(
                PermanentCredentialError::NotFound,
            ))?;
        match response {
            StubCredentialResponse::Success {
                payload,
                expires_at_ms,
                record_version,
            } => Ok(ResolvedCredential::new(
                payload,
                expires_at_ms,
                record_version,
            )),
            StubCredentialResponse::Error(error) => Err(error),
        }
    }
}

/// Production fail-closed source used when the module is configured for the
/// real vault but the vault's credential route is missing or unreachable. It never falls
/// back to a stub payload.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedCredentialSource;

impl CredentialSource for FailClosedCredentialSource {
    fn get_by_id(&self, _credential_id: &str) -> Result<ResolvedCredential, CredentialError> {
        Err(CredentialError::Transient(
            TransientCredentialError::VaultLocked,
        ))
    }
}

/// Stored authority, not the resolved vendor secret. Debug exposes only the kind.
pub enum ConnectionCredentialBinding {
    Reference(String),
}

impl std::fmt::Debug for ConnectionCredentialBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

impl ConnectionCredentialBinding {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Reference(_) => "reference",
        }
    }

    pub(crate) fn fingerprint(&self) -> String {
        match self {
            Self::Reference(id) => fingerprint(format!("vault-reference:{id}").as_bytes()),
        }
    }

    pub fn resolve<C: CredentialSource + ?Sized>(
        &self,
        source: &C,
    ) -> Result<ResolvedCredential, CredentialError> {
        match self {
            Self::Reference(id) => source.get_by_id(id),
        }
    }

    /// `refused` is the credential that the service answered with 401. The vault
    /// needs its version: it may hold a newer one by now, which nobody refused.
    pub(crate) fn report_auth_failure<C: CredentialSource + ?Sized>(
        &self,
        source: &C,
        refused: &ResolvedCredential,
    ) {
        match self {
            Self::Reference(id) => source.report_id_auth_failure(id, refused.record_version, 401),
        }
    }

    pub(crate) fn report_accepted<C: CredentialSource + ?Sized>(&self, source: &C) {
        match self {
            Self::Reference(id) => source.credential_accepted(id),
        }
    }
}

/// OAuth and API key ids may have one account label. Each component keeps
/// the same strict ASCII grammar; a label Plexus cannot name stays unbound.
pub fn valid_credential_id(id: &str) -> bool {
    let Some((namespace, name)) = id.split_once(':') else {
        return false;
    };
    let component = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    };
    let valid_name = match name.split_once(':') {
        Some((provider, label)) => {
            matches!(namespace, "oauth" | "apikey") && component(provider) && component(label)
        }
        None => component(name),
    };
    id.len() <= 512
        && !namespace.is_empty()
        && namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && valid_name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_oauth_and_api_key_ids_accept_exactly_one_valid_label() {
        assert!(valid_credential_id("oauth:linear:work"));
        assert!(valid_credential_id("apikey:linear:work"));
        for id in [
            "oauth:linear:work:team",
            "oauth:linear:",
            "oauth::work",
            "apikey:linear:bad label",
            "github_app:x:y",
        ] {
            assert!(!valid_credential_id(id), "accepted {id}");
        }
        assert!(valid_credential_id("github_app:x"));
    }

    #[test]
    fn mcp_remote_key_samples_decode_the_scoped_read_row() {
        // The vault's `mcp-remote-key-v1` samples are pinned byte for byte.
        // The read row carries the scoped header key bytes for one remote
        // server; the list row and the inventory row name the same credential
        // in the connector group Service Connections can read.
        let bytes =
            include_bytes!("../tests/fixtures/vault-wire/mcp-remote-key-v1/mcp-remote-key.json");
        assert_eq!(
            crate::jcs::sha256_hex(bytes),
            "dd47999690a637f448886204b41226784f5afffdcdedf38e6a4957ff4cc0dee0"
        );
        let sums = include_str!("../tests/fixtures/vault-wire/mcp-remote-key-v1/SHA256SUMS");
        assert!(
            sums.contains(
                "dd47999690a637f448886204b41226784f5afffdcdedf38e6a4957ff4cc0dee0  mcp-remote-key.json"
            ),
            "{sums}"
        );
        let sample: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(sample["v"], "ck-mcp-remote-key-samples/v1");
        let id = "apikey:mcp-remote:example.com-0123abcd";
        assert!(valid_credential_id(id));
        assert_eq!(
            sample["apikey.create"]["name"],
            "mcp-remote:example.com-0123abcd"
        );
        let mut body = sample["credential.get_scoped"]["body"].clone();
        assert_eq!(body["result"]["credential_id"], id);
        let credential = take_credential(&mut body).expect("scoped read row");
        assert_eq!(credential.payload(), b"fixture-private-desktop-key");
        assert_eq!(credential.record_version, 1);
        assert_eq!(body["result"]["credential_id"], id);
        assert!(
            body["result"]["payload"]
                .as_array()
                .is_some_and(|payload| payload.iter().all(|byte| byte == 0)),
            "the reply still carries the token"
        );
        assert_eq!(
            sample["credential.list_scoped"]["body"]["result"]["credentials"][0]["id"],
            id
        );
        assert_eq!(
            sample["connectors.list"]["body"]["result"]["rows"][0]["id"],
            id
        );
    }

    #[test]
    fn fail_closed_id_lookup_is_transient_vault_locked() {
        assert_eq!(
            FailClosedCredentialSource
                .get_by_id("ckcred:fixture")
                .unwrap_err(),
            CredentialError::Transient(TransientCredentialError::VaultLocked)
        );
    }

    #[test]
    fn stub_response_debug_never_prints_payload_bytes() {
        let response = StubCredentialResponse::Success {
            payload: b"CANARY-STUB-SECRET".to_vec(),
            expires_at_ms: None,
            record_version: 1,
        };
        let debug = format!("{response:?}");
        assert!(debug.contains("payload_len"));
        assert!(!debug.contains("CANARY"));
        assert!(
            !debug.contains("67, 65, 78"),
            "Debug must not render raw secret bytes"
        );
    }

    #[test]
    fn resolved_credential_debug_omits_payload_bytes_in_all_renderings() {
        let credential = ResolvedCredential::new(b"AAAA".to_vec(), Some(1_700_000_000_000), 7);
        let rendered = format!("{credential:?}");

        assert!(
            !rendered.contains("AAAA"),
            "debug projection exposed credential payload as text"
        );
        assert!(
            !rendered.contains("65, 65, 65, 65"),
            "debug projection exposed credential payload as decimal bytes"
        );
        assert!(
            rendered
                == "ResolvedCredential { payload_present: true, payload_len: 4, expires_at_ms: Some(1700000000000), record_version: 7 }",
            "debug projection shape changed from its four non-secret fields"
        );
    }

    #[test]
    fn anonymous_credential_debug_is_distinguishable_without_claiming_payload() {
        let anonymous = format!("{:?}", ResolvedCredential::anonymous());
        let populated = format!("{:?}", ResolvedCredential::new(b"AAAA".to_vec(), None, 0));

        assert!(
            anonymous.contains("payload_present: false"),
            "anonymous credential projection claimed a payload"
        );
        assert!(
            anonymous.contains("payload_len: 0"),
            "anonymous credential projection omitted its empty length"
        );
        assert!(
            anonymous != populated,
            "anonymous and populated credential projections were indistinguishable"
        );
    }
}

/// Errors raised while carrying a vault credential request over the subc route. The
/// route peer deliberately exposes no response body in its error type because
/// credential-module payloads are not safe diagnostic material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CkcredRouteError {
    NotSent,
    OutcomeUnknown,
    Transport,
}

impl CkcredRouteError {
    /// The code that health and the log show for a call without a refusal.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NotSent => "not_sent",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Transport => "transport",
        }
    }
}

/// A classified failure plus the vault's diagnostic fields, if a vault read
/// produced the failure. The refusal's code and retryability come from `error`;
/// only a `VaultRefusal` field that was checked for a sentence may word it.
pub struct CredentialFailure<E> {
    pub error: E,
    pub(crate) vault_refusal: Option<VaultRefusal>,
}

impl<E: std::fmt::Debug> std::fmt::Debug for CredentialFailure<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep ordinary error diagnostics on the classified error. Only the
        // bot dispatch warning should render fields from the vault reply.
        self.error.fmt(f)
    }
}

impl<E> CredentialFailure<E> {
    /// Keep causes only when listing which keys Service Connections may use.
    pub fn scoped_list_causes(&self) -> Option<&cortexkit_causes::Causes> {
        self.vault_refusal.as_ref()?.scoped_list_causes.as_deref()
    }

    fn from_vault(error: E, refusal: VaultRefusal) -> Self {
        Self {
            error,
            vault_refusal: Some(refusal),
        }
    }

    pub(crate) fn after_vault_read(mut self) -> Self {
        self.vault_refusal.get_or_insert_with(VaultRefusal::default);
        self
    }

    pub fn map_error<F>(self, map: impl FnOnce(E) -> F) -> CredentialFailure<F> {
        CredentialFailure {
            error: map(self.error),
            vault_refusal: self.vault_refusal,
        }
    }
}

impl<E> From<E> for CredentialFailure<E> {
    fn from(error: E) -> Self {
        Self {
            error,
            vault_refusal: None,
        }
    }
}

#[derive(Default)]
pub(crate) struct VaultRefusal {
    pub(crate) code: Option<String>,
    pub(crate) class: Option<String>,
    /// The checked `reason` and `missing` of a `policy_token_scope_unavailable`
    /// refusal. Never holds raw text from the reply.
    pub(crate) scope_reason: Option<ScopeReason>,
    scoped_list_causes: Option<Box<cortexkit_causes::Causes>>,
}

impl VaultRefusal {
    fn from_error(error: &serde_json::Value) -> Self {
        Self {
            code: error["code"].as_str().map(str::to_owned),
            class: error["class"].as_str().map(str::to_owned),
            scope_reason: None,
            scoped_list_causes: None,
        }
    }
}

/// Narrow route seam used by the vault credential adapter. Production code can implement
/// it with a subc route client; tests use a route-peer mock rather than mocking
/// the credential source itself.
/// What a vault declares that takes up to 1,000 names in one
/// `manifest.propose_bindings`.
const LONG_BINDING_LISTS: &str = "bot-binding-proposals-1000/v1";

pub trait CkcredRoutePeer: Send + Sync {
    fn call(
        &self,
        operation: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CkcredRouteError>;

    fn call_with_refusal(
        &self,
        operation: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CredentialFailure<CkcredRouteError>> {
        Ok(self.call(operation, params)?)
    }

    /// Hold the scoped metadata watch on the same authenticated vault route.
    fn watch_scoped(&self) -> Result<CkcredWatch, CkcredRouteError> {
        Err(CkcredRouteError::Transport)
    }

    fn watch_bot_grants(&self) -> Result<CkcredWatch, CkcredRouteError> {
        Err(CkcredRouteError::Transport)
    }

    fn bot_grants_active(&self) -> Result<serde_json::Value, CkcredRouteError> {
        Err(CkcredRouteError::Transport)
    }

    fn policy_token(
        &self,
        identity: &str,
        kind: &str,
        resource: &str,
        binding: Option<&crate::github::vocabulary::ActionBinding>,
    ) -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>> {
        let mut params = policy_token::params(identity, kind, resource);
        if binding.is_some() {
            policy_token::include_action(
                &mut params,
                binding,
                self.supports_policy_token_action(),
            )?;
        }
        self.call_with_refusal(policy_token::OPERATION, params)
            .map_err(|failure| failure.map_error(|_| PolicyTokenFailure::Unavailable))
            .and_then(|reply| policy_token::decode(WipingValue(reply)))
            .map_err(CredentialFailure::after_vault_read)
    }

    fn installation_repositories(
        &self,
        credential_id: &str,
    ) -> Result<InstallationRepositories, CredentialFailure<InstallationRepositoriesFailure>> {
        self.call_with_refusal(
            installation_repositories::OPERATION,
            serde_json::json!({"credential_id":credential_id}),
        )
        .map_err(|failure| {
            let unsupported = failure
                .vault_refusal
                .as_ref()
                .and_then(|refusal| refusal.code.as_deref())
                .is_some_and(installation_repositories::unsupported);
            failure.map_error(|_| {
                if unsupported {
                    InstallationRepositoriesFailure::Unsupported
                } else {
                    InstallationRepositoriesFailure::Unavailable
                }
            })
        })
        .and_then(installation_repositories::decode)
        .map_err(CredentialFailure::after_vault_read)
    }

    fn supports_policy_token_action(&self) -> bool {
        false
    }

    /// Whether the vault takes up to 1,000 names in one
    /// `manifest.propose_bindings`. Also false when nobody can tell, because a
    /// vault without long lists refuses one with more than 64 names.
    fn takes_long_binding_lists(&self) -> bool {
        false
    }

    /// Manifest replies contain no credentials. Transport Error frames have
    /// no domain-refusal class: preserve their codes so an unsupported method
    /// stops the worker, while a broken route can reconnect and retry.
    fn manifest_call(
        &self,
        operation: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CkcredRouteError> {
        self.call(operation, params)
    }
}

/// Dropping the watch cancels its forwarding task and the held subscription.
pub struct CkcredWatch {
    pub events: tokio::sync::mpsc::Receiver<serde_json::Value>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CkcredWatch {
    pub fn from_events(events: tokio::sync::mpsc::Receiver<serde_json::Value>) -> Self {
        Self { events, task: None }
    }
}

impl Drop for CkcredWatch {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Claustrum vault credential source speaking the shipped `credential.get` and
/// `credential.report_auth_failure` operations over a route peer.
pub struct CkcredCredentialSource<P> {
    peer: std::sync::Arc<P>,
    /// The queue feeding the one thread that sends auth-failure reports,
    /// started by the first report and shared by every clone of this source.
    reports: std::sync::Arc<Mutex<Option<std::sync::mpsc::SyncSender<WipingValue>>>>,
    refusals: std::sync::Arc<Mutex<refusals::Refusals>>,
}

/// Queue ownership includes wiping reports that are dropped before delivery.
struct WipingValue(serde_json::Value);
impl Drop for WipingValue {
    fn drop(&mut self) {
        zeroize_json_strings(&mut self.0);
    }
}

/// How many auth-failure reports may wait for the vault at once. A report is
/// best effort, so once this many are waiting a new one is dropped (and
/// logged) instead of queueing without limit or blocking the caller.
const AUTH_FAILURE_REPORT_QUEUE: usize = 64;

impl<P> Clone for CkcredCredentialSource<P> {
    fn clone(&self) -> Self {
        Self {
            peer: std::sync::Arc::clone(&self.peer),
            reports: std::sync::Arc::clone(&self.reports),
            refusals: std::sync::Arc::clone(&self.refusals),
        }
    }
}

impl<P> CkcredCredentialSource<P> {
    pub fn new(peer: std::sync::Arc<P>) -> Self {
        Self {
            peer,
            reports: std::sync::Arc::new(Mutex::new(None)),
            refusals: Default::default(),
        }
    }
}

impl<P: CkcredRoutePeer + 'static> CredentialSource for CkcredCredentialSource<P> {
    fn email_sign_ins(&self) -> Result<Vec<crate::email::SignIn>, CredentialError> {
        crate::email::list_sign_ins(self.peer.as_ref())
    }

    fn get_for_email_account(
        &self,
        account: &crate::email::Account,
    ) -> Result<ResolvedCredential, CredentialError> {
        let scoped = self.get_scoped(&account.credential_id)?;
        // The vault refuses re-sign-in under the same credential id when the
        // account changes. Dispatch checks the verified sign-in around this read.
        if scoped.credential_id != account.credential_id {
            return Err(CredentialError::Permanent(
                PermanentCredentialError::Corrupt,
            ));
        }
        Ok(scoped.credential)
    }
    fn get_by_id(&self, credential_id: &str) -> Result<ResolvedCredential, CredentialError> {
        let scoped = self.get_scoped(credential_id)?;
        if scoped.credential_id != credential_id {
            return Err(CredentialError::Permanent(
                PermanentCredentialError::Corrupt,
            ));
        }
        Ok(scoped.credential)
    }

    fn report_id_auth_failure(
        &self,
        credential_id: &str,
        record_version: u64,
        provider_status: u16,
    ) {
        if provider_status != 401 {
            return;
        }
        let report = self
            .refusals
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .refused(credential_id, record_version, std::time::Instant::now());
        if !report {
            return;
        }
        self.queue_auth_failure_report(serde_json::json!({
            "credential_id": credential_id,
            "record_version": record_version,
            "provider_status": provider_status,
        }));
    }

    fn credential_accepted(&self, credential_id: &str) {
        self.refusals
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .accepted(credential_id);
    }
}

impl<P: CkcredRoutePeer + 'static> CkcredCredentialSource<P> {
    /// Hand one report to the reporting thread without waiting for the vault.
    /// The provider call has already reached its outcome, so a report that
    /// cannot be queued is dropped rather than delaying the caller.
    fn queue_auth_failure_report(&self, params: serde_json::Value) {
        let params = WipingValue(params);
        let mut reports = self
            .reports
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if reports.is_none() {
            let (sender, receiver) =
                std::sync::mpsc::sync_channel::<WipingValue>(AUTH_FAILURE_REPORT_QUEUE);
            let peer = std::sync::Arc::clone(&self.peer);
            let refusals = std::sync::Arc::clone(&self.refusals);
            // The thread ends once every clone of this source is gone, because
            // that drops the last sender.
            let spawned = std::thread::Builder::new()
                .name("ckcred-auth-failure-report".into())
                .spawn(move || {
                    // Talk to the vault only from a thread other same-user
                    // programs cannot tamper with. Ending here drops the queue,
                    // so queued reports are logged as dropped and the next
                    // report tries a new thread.
                    if let Err(error) = crate::thread_protection::protect_current_thread() {
                        tracing::error!(
                            target: "transport",
                            %error,
                            "credential auth-failure reporting thread stopped"
                        );
                        return;
                    }
                    for mut params in receiver {
                        let id = params.0["credential_id"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned();
                        let version = params.0["record_version"].as_u64().unwrap_or_default();
                        let answer = peer
                            .call_with_refusal("credential.report_auth_failure", params.0.take())
                            .and_then(|reply| match reply.pointer("/result/error") {
                                Some(error) => Err(CredentialFailure::from_vault(
                                    CkcredRouteError::OutcomeUnknown,
                                    VaultRefusal::from_error(error),
                                )),
                                None => Ok(()),
                            });
                        match answer {
                            Ok(()) => refusals
                                .lock()
                                .unwrap_or_else(|poison| poison.into_inner())
                                .reported(&id, version),
                            Err(failure) => {
                                let refusal = failure.vault_refusal.unwrap_or_default();
                                tracing::warn!(
                                    target: "transport",
                                    refusal_code = refusal
                                        .code
                                        .as_deref()
                                        .unwrap_or_else(|| failure.error.code()),
                                    "credential auth-failure report failed"
                                );
                            }
                        }
                    }
                });
            match spawned {
                Ok(_) => *reports = Some(sender),
                Err(error) => {
                    tracing::warn!(
                        target: "transport",
                        %error,
                        "credential auth-failure report dropped: reporting thread could not start"
                    );
                    return;
                }
            }
        }
        let Some(sender) = reports.as_ref() else {
            return;
        };
        match sender.try_send(params) {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                tracing::warn!(
                    target: "transport",
                    "credential auth-failure report dropped: queue full"
                );
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                // The reporting thread died; the next report starts another.
                *reports = None;
                tracing::warn!(
                    target: "transport",
                    "credential auth-failure report dropped: reporting thread gone"
                );
            }
        }
    }
}

impl<P: CkcredRoutePeer> CkcredCredentialSource<P> {
    /// Read a scoped credential by vault id, never an App private key.
    /// The daemon's subc client authenticates the module on this route.
    ///
    /// The vault answers `get_scoped` with the same body as `credential.get`:
    /// the token as a JSON array of byte integers plus `expires_at_ms` and
    /// `record_version`, with the `credential_id` it actually resolved beside
    /// them. Optional account_id identifies an OAuth mailbox; consumers that
    /// pin account identity must refuse when it is absent. The token bytes are
    /// opaque. GitHub's installation token format is
    /// GitHub's choice, and a vault can serve one that is neither `ghs_`
    /// prefixed nor 40 characters, so nothing here inspects its shape.
    pub fn get_scoped(&self, credential_id: &str) -> Result<ScopedCredential, CredentialError> {
        self.get_scoped_with_refusal(credential_id)
            .map_err(|failure| failure.error)
    }

    pub(crate) fn get_scoped_with_refusal(
        &self,
        credential_id: &str,
    ) -> Result<ScopedCredential, CredentialFailure<CredentialError>> {
        let mut response = self
            .peer
            .call_with_refusal(
                "credential.get_scoped",
                serde_json::json!({ "credential_id": credential_id }),
            )
            .map_err(|failure| {
                failure
                    .map_error(route_error_to_credential_error)
                    .after_vault_read()
            })?;
        let resolved_id = response
            .get("result")
            .and_then(|result| result.get("credential_id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let mut credential = take_credential(&mut response).map_err(|error| {
            let refusal = response["result"].get("error").unwrap_or(&response);
            CredentialFailure::from_vault(error, VaultRefusal::from_error(refusal))
        })?;
        credential.account_id = response
            .pointer("/result/account_id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        let resolved_id = resolved_id.ok_or_else(|| {
            CredentialFailure::from_vault(
                CredentialError::Permanent(PermanentCredentialError::Corrupt),
                VaultRefusal::default(),
            )
        })?;
        Ok(ScopedCredential {
            credential_id: resolved_id,
            credential,
        })
    }
}

/// Vault response includes the resolved id, so callers can reject a reply
/// for a different credential.
#[derive(Debug)]
pub struct ScopedCredential {
    pub credential_id: String,
    pub credential: ResolvedCredential,
}

fn route_error_to_credential_error(error: CkcredRouteError) -> CredentialError {
    match error {
        CkcredRouteError::NotSent
        | CkcredRouteError::OutcomeUnknown
        | CkcredRouteError::Transport => {
            CredentialError::Transient(TransientCredentialError::RefreshFailed)
        }
    }
}

/// Read the credential out of a `credential.get` style response and then
/// overwrite the token in the response itself. The response carries the token
/// as JSON numbers; they are overwritten whether or not the body parsed, so
/// no copy of the token outlives this call in the response.
fn take_credential(
    response: &mut serde_json::Value,
) -> Result<ResolvedCredential, CredentialError> {
    let parsed = read_credential_body(response);
    wipe_credential_payload(response);
    parsed
}

/// Overwrite every token byte a `credential.get` style response carries, in
/// place. Each array element is replaced by the number 0 (the same JSON number
/// shape, so the old value's memory is written over) and a string payload, the
/// shape an older vault used, is zeroized.
fn wipe_credential_payload(response: &mut serde_json::Value) {
    let Some(payload) = response.pointer_mut("/result/payload") else {
        return;
    };
    match payload {
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                *item = serde_json::Value::from(0_u64);
            }
        }
        serde_json::Value::String(text) => text.zeroize(),
        _ => {}
    }
}

fn read_credential_body(
    response: &serde_json::Value,
) -> Result<ResolvedCredential, CredentialError> {
    let result = response
        .get("result")
        .and_then(serde_json::Value::as_object)
        .ok_or(CredentialError::Permanent(
            PermanentCredentialError::Corrupt,
        ))?;
    if let Some(error) = result.get("error") {
        return Err(map_ckcred_error(error));
    }

    let payload = result
        .get("payload")
        .and_then(serde_json::Value::as_array)
        .ok_or(CredentialError::Permanent(
            PermanentCredentialError::Corrupt,
        ))?;
    // Zeroizing from the first byte: a malformed element or a missing
    // record_version below returns early, and the bytes read so far must be
    // wiped on that path as well.
    let mut bytes = Zeroizing::new(Vec::with_capacity(payload.len()));
    for value in payload {
        let byte = value
            .as_u64()
            .filter(|value| *value <= u8::MAX as u64)
            .map(|value| value as u8)
            .ok_or(CredentialError::Permanent(
                PermanentCredentialError::Corrupt,
            ))?;
        bytes.push(byte);
    }
    let record_version = result
        .get("record_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or(CredentialError::Permanent(
            PermanentCredentialError::Corrupt,
        ))?;
    let expires_at_ms = result
        .get("expires_at_ms")
        .and_then(serde_json::Value::as_i64);
    // Moving the buffer out leaves an empty one behind, so the token has one
    // owner, the zeroizing credential.
    Ok(ResolvedCredential::new(
        std::mem::take(&mut *bytes),
        expires_at_ms,
        record_version,
    ))
}

fn map_ckcred_error(error: &serde_json::Value) -> CredentialError {
    let code = error
        .get("code")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let class = error
        .get("class")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("transient");
    match class {
        "permanent" => CredentialError::Permanent(match code {
            "refresh_unsupported" => PermanentCredentialError::RefreshUnsupported,
            "corrupt" => PermanentCredentialError::Corrupt,
            _ => PermanentCredentialError::NotFound,
        }),
        "auth_required" => CredentialError::AuthRequired,
        // MIS-SHAPED ARM, KNOWN AND DELIBERATELY DEFERRED: the vault's
        // context_overflow class carries fixed-cap refusals (get_many item cap,
        // signing payload cap, unsatisfiable min_ttl_ms demand). Their contract
        // is reduce-the-request-then-retry; an identical retry fails identically
        // forever, and for the TTL code each retry buys another upstream token
        // mint. Filing them Transient gives them wait-and-retry semantics
        // (bounded poller backoff, retry advice on dispatch), which is the wrong
        // remedy. This stands only because the class is unreachable from this
        // module BY OPERATION SET: every code under it requires get_many, sign,
        // or a min_ttl_ms demand, and plexus invokes none of those. If you are
        // adding the first such call, re-file this arm as a request-bounds
        // family whose holders surface demand-vs-ceiling and correct the
        // request, without marking the credential, handle, or connection.
        "context_overflow" => CredentialError::Transient(TransientCredentialError::ContextOverflow),
        "transient" => CredentialError::Transient(match code {
            "vault_locked" => TransientCredentialError::VaultLocked,
            "home_unreachable" => TransientCredentialError::HomeUnreachable,
            _ => TransientCredentialError::RefreshFailed,
        }),
        _ => CredentialError::Transient(TransientCredentialError::RefreshFailed),
    }
}

/// Production route peer backed by the shared subc Rust client. A dedicated
/// runtime keeps the connection's background I/O alive. The synchronous
/// credential seam waits for tasks there without retaining credential bytes.
pub struct SubcCkcredRoutePeer {
    consumer: std::sync::Arc<subc_client_rs::SubcConsumer>,
    connection_file: std::path::PathBuf,
    bot_grants_consumer: std::sync::Arc<tokio::sync::OnceCell<subc_client_rs::SubcConsumer>>,
    target: subc_protocol::RouteTarget,
    identity: subc_protocol::BindIdentity,
    unsupported_policy_token_route: Mutex<Option<subc_client_rs::RouteHandle>>,
    /// Dedicated long-lived runtime that OWNS the consumer's background I/O
    /// tasks. The consumer must execute on the same runtime it was created on:
    /// a per-call throwaway runtime would destroy those tasks the moment the
    /// creating call returned, leaving a dead connection that fails every
    /// subsequent call as NotSent after the route retry deadline.
    ///
    /// Calls run as tasks on this runtime's worker (see `run_on`) while the
    /// caller waits on a bounded channel. The synchronous seam can therefore
    /// run inside an async handler without nesting Tokio runtimes.
    ///
    /// Held in an Option so `Drop` can take it: dropping a Runtime while inside
    /// an async context panics ("cannot drop a runtime in a context where
    /// blocking is not allowed") and would kill the module mid-request, since
    /// this peer is owned by the module's credential source and released on an
    /// async worker.
    runtime: Option<std::sync::Arc<tokio::runtime::Runtime>>,
}

impl Drop for SubcCkcredRoutePeer {
    fn drop(&mut self) {
        // Blocking shutdown is illegal on an async worker, so hand the runtime
        // its own background shutdown instead of letting the drop glue block.
        if let Some(runtime) = self.runtime.take() {
            if let Some(owned) = std::sync::Arc::into_inner(runtime) {
                owned.shutdown_background();
            }
        }
    }
}

impl SubcCkcredRoutePeer {
    pub fn connect(
        connection_file: &std::path::Path,
        module_id: impl Into<String>,
        identity: subc_protocol::BindIdentity,
    ) -> Result<Self, CkcredRouteError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .on_thread_start(crate::thread_protection::protect_runtime_thread)
            .enable_all()
            .build()
            .map(std::sync::Arc::new)
            .map_err(|_| CkcredRouteError::Transport)?;
        let connection_file = connection_file.to_path_buf();
        let consumer_file = connection_file.clone();
        let connected = run_on(&runtime, async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                subc_client_rs::SubcConsumer::connect(
                    &consumer_file,
                    subc_client_rs::ConsumerOptions::default(),
                ),
            )
            .await
            .map_err(|_| CkcredRouteError::NotSent)?
            .map_err(|_| CkcredRouteError::NotSent)
        });
        let consumer = match connected {
            Ok(consumer) => consumer,
            Err(error) => {
                // Same hazard as Drop: this early return would otherwise drop a
                // live Runtime on whatever context called connect.
                if let Some(owned) = std::sync::Arc::into_inner(runtime) {
                    owned.shutdown_background();
                }
                return Err(error);
            }
        };
        Ok(Self {
            runtime: Some(runtime),
            consumer: std::sync::Arc::new(consumer),
            connection_file,
            bot_grants_consumer: Default::default(),
            // The vault registers ManagementSurface only: a ToolProvider target
            // is refused by the daemon at route.open (verified live: the
            // role-match check rejects before any body is sent).
            target: subc_protocol::RouteTarget::ManagementSurface {
                module_id: module_id.into(),
            },
            identity,
            unsupported_policy_token_route: Mutex::new(None),
        })
    }
}

impl SubcCkcredRoutePeer {
    fn watch_operation(&self, operation: &'static str) -> Result<CkcredWatch, CkcredRouteError> {
        let runtime = self.runtime.as_ref().ok_or(CkcredRouteError::Transport)?;
        let consumer = self.consumer.clone();
        let target = self.target.clone();
        let identity = self.identity.clone();
        let bot_grants_consumer = self.bot_grants_consumer.clone();
        let connection_file = self.connection_file.clone();
        let mut subscription = run_on(runtime, async move {
            // The vault has one watch per route. Use a separate consumer's
            // route so opening bot_grants.watch cannot replace another watch.
            let consumer = if operation == "bot_grants.watch" {
                bot_grants_consumer
                    .get_or_try_init(|| async {
                        subc_client_rs::SubcConsumer::connect(&connection_file, Default::default())
                            .await
                            .map_err(|_| CkcredRouteError::NotSent)
                    })
                    .await?
            } else {
                consumer.as_ref()
            };
            consumer
                .subscribe(
                    target,
                    identity,
                    serde_json::to_vec(&serde_json::json!({"method":operation,"params":{}}))
                        .map_err(|_| CkcredRouteError::NotSent)?,
                    subc_client_rs::SubscribeOptions::default(),
                )
                .await
                .map_err(|_| CkcredRouteError::NotSent)
        })?;
        let (sender, events) = tokio::sync::mpsc::channel(16);
        let task = runtime.spawn(async move {
            while let Some(bytes) = subscription.events().recv().await {
                let Ok(notice) = serde_json::from_slice(&bytes) else {
                    return;
                };
                if sender.send(notice).await.is_err() {
                    return;
                }
            }
            // Preserve a terminal refusal (including an older vault's
            // unknown_method) so consumers can distinguish it from a notice.
            let terminal = match subscription.ended().await {
                subc_client_rs::SubscriptionEnd::Response(bytes) => {
                    serde_json::from_slice(&bytes).ok()
                }
                subc_client_rs::SubscriptionEnd::Error(error) => {
                    Some(serde_json::json!({"code":error.code}))
                }
                _ => None,
            };
            if let Some(terminal) = terminal {
                let _ = sender.send(terminal).await;
            }
        });
        Ok(CkcredWatch {
            events,
            task: Some(task),
        })
    }
    fn call_preserving_refusal(
        &self,
        operation: &str,
        params: serde_json::Value,
        options: subc_client_rs::CallOptions,
    ) -> Result<serde_json::Value, CkcredRouteError> {
        let runtime = self.runtime.as_ref().ok_or(CkcredRouteError::Transport)?;
        let consumer = self.consumer.clone();
        let target = self.target.clone();
        let identity = self.identity.clone();
        let body = serde_json::to_vec(&serde_json::json!({"method":operation,"params":params}))
            .map_err(|_| CkcredRouteError::NotSent)?;
        run_on(runtime, async move {
            match consumer.call(target, identity, body, options).await {
                Ok(bytes) => {
                    serde_json::from_slice(&bytes).map_err(|_| CkcredRouteError::Transport)
                }
                Err(error) => {
                    if let Some(body) = error.route_open_refusal() {
                        return Ok(serde_json::json!({"code":body.code}));
                    }
                    match error {
                        subc_client_rs::CallError::Module(body) => {
                            Ok(serde_json::json!({"code":body.code}))
                        }
                        subc_client_rs::CallError::NotSent(_) => Err(CkcredRouteError::NotSent),
                        _ => Err(CkcredRouteError::OutcomeUnknown),
                    }
                }
            }
        })
    }
}

impl CkcredRoutePeer for SubcCkcredRoutePeer {
    fn watch_scoped(&self) -> Result<CkcredWatch, CkcredRouteError> {
        self.watch_operation("auth.watch_scoped")
    }

    fn watch_bot_grants(&self) -> Result<CkcredWatch, CkcredRouteError> {
        self.watch_operation("bot_grants.watch")
    }

    fn bot_grants_active(&self) -> Result<serde_json::Value, CkcredRouteError> {
        self.call_preserving_refusal(
            "bot_grants.active",
            serde_json::json!({}),
            Default::default(),
        )
    }

    fn policy_token(
        &self,
        identity: &str,
        kind: &str,
        resource: &str,
        binding: Option<&crate::github::vocabulary::ActionBinding>,
    ) -> Result<ResolvedCredential, CredentialFailure<PolicyTokenFailure>> {
        self.call_policy_token(policy_token::params(identity, kind, resource), binding)
            .map_err(CredentialFailure::after_vault_read)
    }

    fn takes_long_binding_lists(&self) -> bool {
        let subc_protocol::RouteTarget::ManagementSurface { module_id } = self.target.clone()
        else {
            return false;
        };
        let Some(runtime) = self.runtime.as_ref() else {
            return false;
        };
        let consumer = std::sync::Arc::clone(&self.consumer);
        run_on(runtime, async move {
            let entry = consumer.catalog_snapshot(Some(&module_id));
            let list = tokio::time::timeout(std::time::Duration::from_secs(2), entry)
                .await
                .map_err(|_| CkcredRouteError::NotSent)?
                .map_err(|_| CkcredRouteError::NotSent)?;
            policy_token::catalog_declares(&list.modules, &module_id, LONG_BINDING_LISTS)
                .ok_or(CkcredRouteError::NotSent)
        })
        .unwrap_or(false)
    }

    fn manifest_call(
        &self,
        operation: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CkcredRouteError> {
        // Proposing performs bounded upstream reads before its serialized
        // commit. Repeating the same agent and repositories returns the live
        // proposal, or its stored version if approval already won.
        self.call_preserving_refusal(
            operation,
            params,
            subc_client_rs::CallOptions {
                timeout: std::time::Duration::from_secs(120),
                ..Default::default()
            },
        )
    }

    fn call(
        &self,
        operation: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CkcredRouteError> {
        self.call_with_refusal(operation, params)
            .map_err(|failure| failure.error)
    }

    fn call_with_refusal(
        &self,
        operation: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CredentialFailure<CkcredRouteError>> {
        // ReadRequest on the module side keys the operation as `method`
        // (credentials-module main.rs read dispatch), not `op`.
        let params = WipingValue(params);
        #[derive(serde::Serialize)]
        struct Request<'a> {
            method: &'a str,
            params: &'a serde_json::Value,
        }
        let body = Zeroizing::new(
            serde_json::to_vec(&Request {
                method: operation,
                params: &params.0,
            })
            .map_err(|_| CkcredRouteError::Transport)?,
        );
        let consumer = std::sync::Arc::clone(&self.consumer);
        let target = self.target.clone();
        let identity = self.identity.clone();
        // Execute on the connection-owning runtime (see the `runtime` field).
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(CkcredRouteError::Transport.into());
        };
        let is_scoped_list = operation == "credential.list_scoped";
        let bytes = Zeroizing::new(run_on(runtime, async move {
            Ok(consumer
                .call(
                    target,
                    identity,
                    // The route client takes ownership of an ordinary Vec; its
                    // internal wire buffers cannot be wiped through this API.
                    body.to_vec(),
                    subc_client_rs::CallOptions::default(),
                )
                .await
                .map_err(|error| match error {
                    subc_client_rs::CallError::Module(body) => CredentialFailure::from_vault(
                        CkcredRouteError::OutcomeUnknown,
                        VaultRefusal {
                            code: Some(body.code),
                            class: None,
                            scope_reason: None,
                            scoped_list_causes: is_scoped_list
                                .then(|| {
                                    body.detail
                                        .as_ref()
                                        .and_then(cortexkit_causes::Causes::from_detail)
                                })
                                .flatten()
                                .map(Box::new),
                        },
                    ),
                    subc_client_rs::CallError::NotSent(_) => CkcredRouteError::NotSent.into(),
                    _ => CkcredRouteError::OutcomeUnknown.into(),
                }))
        })??);
        // The reply body can carry a token; `bytes` is zeroized when dropped.
        serde_json::from_slice(&bytes).map_err(|_| CkcredRouteError::Transport.into())
    }
}

/// Zeroize every string in a JSON value, in place, at any depth.
fn zeroize_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(zeroize_json_strings),
        serde_json::Value::Object(fields) => fields.values_mut().for_each(zeroize_json_strings),
        _ => {}
    }
}

/// Run `future` on the peer's long-lived runtime and block the caller until
/// it completes. Waiting on the result channel avoids nesting Tokio runtimes.
fn run_on<F, T>(
    runtime: &std::sync::Arc<tokio::runtime::Runtime>,
    future: F,
) -> Result<T, CkcredRouteError>
where
    F: std::future::Future<Output = Result<T, CkcredRouteError>> + Send + 'static,
    T: Send + 'static,
{
    crate::transport::wait_on_runtime(runtime, future)
        .map_err(|_| CkcredRouteError::OutcomeUnknown)?
}

#[cfg(test)]
mod ckcred_wire_tests {
    use super::*;
    use crate::test_scratch::Scratch;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct MockRoutePeer {
        responses: Mutex<VecDeque<Result<serde_json::Value, CkcredRouteError>>>,
        calls: Mutex<Vec<(String, serde_json::Value)>>,
    }

    impl MockRoutePeer {
        fn push(&self, response: serde_json::Value) {
            self.responses
                .lock()
                .expect("response queue lock")
                .push_back(Ok(response));
        }

        fn push_error(&self, error: CkcredRouteError) {
            self.responses
                .lock()
                .expect("response queue lock")
                .push_back(Err(error));
        }
    }

    impl CkcredRoutePeer for MockRoutePeer {
        fn call(
            &self,
            operation: &str,
            params: serde_json::Value,
        ) -> Result<serde_json::Value, CkcredRouteError> {
            self.calls
                .lock()
                .expect("call log lock")
                .push((operation.to_string(), params));
            self.responses
                .lock()
                .expect("response queue lock")
                .pop_front()
                .unwrap_or(Err(CkcredRouteError::Transport))
        }
    }

    fn source() -> (CkcredCredentialSource<MockRoutePeer>, Arc<MockRoutePeer>) {
        let peer = Arc::new(MockRoutePeer::default());
        (CkcredCredentialSource::new(Arc::clone(&peer)), peer)
    }

    #[test]
    fn labelled_credential_id_round_trips_unchanged_in_get_scoped() {
        let (source, peer) = source();
        let id = "oauth:linear:work";
        peer.push(
            serde_json::json!({"result":{"credential_id":id,"payload":[42],"record_version":1}}),
        );
        let scoped = source.get_scoped(id).unwrap();
        assert_eq!(scoped.credential_id, id);
        assert_eq!(scoped.credential.payload(), &[42]);
        assert_eq!(
            peer.calls.lock().unwrap().as_slice(),
            &[(
                "credential.get_scoped".into(),
                serde_json::json!({"credential_id":id})
            )]
        );
    }

    #[test]
    fn credential_payload_is_an_integer_array_and_base64_drift_is_rejected() {
        let (source, peer) = source();
        peer.push(serde_json::json!({
            "result": {"credential_id":"credential", "payload": [67, 65, 78, 65, 82, 89], "record_version": 7}
        }));
        let resolved = source
            .get_by_id("credential")
            .expect("integer array payload");
        assert_eq!(resolved.payload(), b"CANARY");
        assert_eq!(resolved.record_version, 7);

        peer.push(serde_json::json!({
            "result": {"credential_id":"credential", "payload": "Q0FOQVJZ", "record_version": 8}
        }));
        assert_eq!(
            source.get_by_id("credential"),
            Err(CredentialError::Permanent(
                PermanentCredentialError::Corrupt
            ))
        );
    }

    #[test]
    fn stale_auth_failure_report_error_leaves_connection_active() {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

        // The macOS clock ticks in microseconds, so the counter prevents same-tick test nonce collisions.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let path = Scratch::database("ckcred-report");
        let descriptor = StorageDescriptor {
            module_id: "plexus".to_string(),
            storage_namespace: format!("ckcred-report-test-{unique}"),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        let store = crate::test_scratch::open_store(&descriptor).expect("report test store");
        store
            .insert_connection(
                "direct",
                "connection",
                "mock",
                "pending",
                &serde_json::json!({"required": [], "write_enabling": []}),
            )
            .expect("connection");
        let handle = b"test:stale-report-handle";
        let ticket = store
            .create_binding_ticket("direct", "connection", handle)
            .expect("binding ticket");
        store
            .connect_with_ticket("direct", &ticket.ticket_id)
            .expect("consume binding ticket")
            .expect("active connection");

        let (source, peer) = source();
        peer.push(serde_json::json!({
            "result": {"credential_id":"test:stale-report-handle", "payload": [67, 65, 78, 65, 82, 89], "record_version": 9}
        }));
        peer.push_error(CkcredRouteError::Transport);
        let credential = source
            .get_by_id(std::str::from_utf8(handle).unwrap())
            .expect("credential get");
        assert_eq!(credential.record_version, 9);
        source.report_id_auth_failure(
            std::str::from_utf8(handle).unwrap(),
            credential.record_version,
            401,
        );

        let deadline = std::time::Instant::now() + crate::bounded::HANG_GUARD;
        loop {
            if peer.calls.lock().expect("call log lock").len() >= 2 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "report should be dispatched"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            store
                .connection("direct", "connection")
                .expect("read connection")
                .expect("connection row")
                .status,
            "active"
        );
        let _ = std::fs::remove_file(path);
    }

    /// Reading a credential out of a vault reply overwrites the token the reply
    /// carried, both when it parses and when it is refused as corrupt partway
    /// through.
    #[test]
    fn reading_a_credential_wipes_the_token_from_the_reply() {
        let mut served = serde_json::json!({
            "result": {"credential_id":"credential", "payload": [67, 65, 78, 65, 82, 89], "record_version": 7}
        });
        let credential = take_credential(&mut served).expect("credential");
        assert_eq!(credential.payload(), b"CANARY");
        assert_eq!(
            served["result"]["payload"],
            serde_json::json!([0, 0, 0, 0, 0, 0]),
            "the reply still carries the token"
        );

        let mut corrupt = serde_json::json!({
            "result": {"payload": [67, 65, 300, 65], "record_version": 7}
        });
        assert_eq!(
            take_credential(&mut corrupt),
            Err(CredentialError::Permanent(
                PermanentCredentialError::Corrupt
            ))
        );
        assert_eq!(
            corrupt["result"]["payload"],
            serde_json::json!([0, 0, 0, 0]),
            "the reply still carries the token"
        );

        let mut drifted = serde_json::json!({
            "result": {"payload": "Q0FOQVJZ", "record_version": 7}
        });
        assert!(take_credential(&mut drifted).is_err());
        assert_eq!(drifted["result"]["payload"], "");
    }

    #[test]
    fn zeroizing_json_strings_reaches_every_depth() {
        let mut params = serde_json::json!({
            "handle": "ckh_secret",
            "nested": {"list": ["ckh_other", 7]},
            "provider_status": 401,
        });
        zeroize_json_strings(&mut params);
        assert_eq!(
            params,
            serde_json::json!({"handle": "", "nested": {"list": ["", 7]}, "provider_status": 401})
        );
    }

    /// A peer whose report calls record the thread they ran on and, while
    /// `held` is set, wait until it is cleared.
    #[derive(Default)]
    struct ReportPeer {
        threads: Mutex<Vec<std::thread::ThreadId>>,
        held: Mutex<bool>,
        released: std::sync::Condvar,
    }

    #[test]
    fn scoped_auth_failure_report_does_not_block_on_the_vault() {
        let peer = Arc::new(ReportPeer::default());
        *peer.held.lock().unwrap() = true;
        let source = CkcredCredentialSource::new(Arc::clone(&peer));
        let (done, finished) = std::sync::mpsc::channel();
        let reporter = std::thread::spawn(move || {
            source.report_id_auth_failure("ckcred:fixture", 1, 401);
            done.send(()).unwrap();
        });
        let returned = finished.recv_timeout(crate::bounded::HANG_GUARD);
        *peer.held.lock().unwrap() = false;
        peer.released.notify_all();
        reporter.join().unwrap();
        assert!(
            returned.is_ok(),
            "scoped reporting must not block the caller"
        );
        wait_for_reports(&peer, 1);
    }

    impl CkcredRoutePeer for ReportPeer {
        fn call(
            &self,
            _: &str,
            _: serde_json::Value,
        ) -> Result<serde_json::Value, CkcredRouteError> {
            let mut held = self.held.lock().expect("held lock");
            while *held {
                held = self.released.wait(held).expect("held lock");
            }
            drop(held);
            self.threads
                .lock()
                .expect("thread log lock")
                .push(std::thread::current().id());
            Ok(serde_json::json!({"result": {}}))
        }
    }

    fn wait_for_reports(peer: &ReportPeer, count: usize) {
        let deadline = std::time::Instant::now() + crate::bounded::HANG_GUARD;
        while peer.threads.lock().expect("thread log lock").len() < count {
            assert!(
                std::time::Instant::now() < deadline,
                "reports were not dispatched"
            );
            std::thread::yield_now();
        }
    }

    /// Auth-failure reports are sent off the caller's thread, and all of them,
    /// however many are made, go through a single reporting thread.
    #[test]
    fn auth_failure_reports_share_one_reporting_thread() {
        let peer = Arc::new(ReportPeer::default());
        let source = CkcredCredentialSource::new(Arc::clone(&peer));
        for version in 0..20 {
            source.report_id_auth_failure("credential", version, 401);
        }
        wait_for_reports(&peer, 20);
        let threads = peer.threads.lock().expect("thread log lock");
        let distinct: std::collections::HashSet<_> = threads.iter().collect();
        assert_eq!(distinct.len(), 1, "one reporting thread");
        assert!(!distinct.contains(&std::thread::current().id()));
    }

    /// The vault refuses a report without the version, and one with a newer
    /// version than the refused one would take back a good sign-in.
    #[test]
    fn a_report_names_the_refused_version_and_the_vault_hears_it_once() {
        #[derive(Default)]
        struct Vault(Mutex<Vec<serde_json::Value>>);
        impl CkcredRoutePeer for Vault {
            fn call(
                &self,
                operation: &str,
                params: serde_json::Value,
            ) -> Result<serde_json::Value, CkcredRouteError> {
                assert_eq!(operation, "credential.report_auth_failure");
                let mut calls = self.0.lock().unwrap();
                calls.push(params);
                Ok(if calls.len() == 1 {
                    serde_json::json!({"result": {"error": {"code": "vault_busy", "class": "transient"}}})
                } else {
                    serde_json::json!({"result": {}})
                })
            }
        }
        let vault = Arc::new(Vault::default());
        let source = CkcredCredentialSource::new(Arc::clone(&vault));
        let heard = |count: usize| {
            let deadline = std::time::Instant::now() + crate::bounded::HANG_GUARD;
            while vault.0.lock().unwrap().len() < count {
                assert!(std::time::Instant::now() < deadline, "no report");
                std::thread::yield_now();
            }
        };
        // The vault didn't take the first one, so the next refusal says it again.
        source.report_id_auth_failure("oauth:google", 101, 401);
        heard(1);
        source.report_id_auth_failure("oauth:google", 101, 401);
        heard(2);
        while !source.refusals.lock().unwrap().is_reported("oauth:google") {
            std::thread::yield_now();
        }
        source.report_id_auth_failure("oauth:google", 101, 401);
        source.report_id_auth_failure("oauth:google", 102, 401);
        heard(3);
        let report = |version| {
            serde_json::json!({
                "credential_id": "oauth:google", "record_version": version, "provider_status": 401
            })
        };
        assert_eq!(
            *vault.0.lock().unwrap(),
            [report(101), report(101), report(102)]
        );
    }

    /// While the vault is slow, reports beyond the queue bound are dropped
    /// instead of blocking the caller or piling up.
    #[test]
    fn a_full_report_queue_drops_reports_instead_of_blocking() {
        let peer = Arc::new(ReportPeer::default());
        *peer.held.lock().expect("held lock") = true;
        let source = CkcredCredentialSource::new(Arc::clone(&peer));
        let (done, finished) = std::sync::mpsc::channel();
        let reporter = source.clone();
        std::thread::spawn(move || {
            for _ in 0..AUTH_FAILURE_REPORT_QUEUE * 2 {
                reporter.report_id_auth_failure("credential", 1, 401);
            }
            let _ = done.send(());
        });
        let returned = finished.recv_timeout(crate::bounded::HANG_GUARD);
        *peer.held.lock().expect("held lock") = false;
        peer.released.notify_all();
        assert!(returned.is_ok(), "reporting blocked the caller");
        // While the peer was held, one report could be in flight and at most
        // AUTH_FAILURE_REPORT_QUEUE more could wait in the queue; every other
        // report was dropped.
        wait_for_reports(&peer, 1);
        drop(source);
        let deadline = std::time::Instant::now() + crate::bounded::HANG_GUARD;
        while Arc::strong_count(&peer) > 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "reporting thread did not end"
            );
            std::thread::yield_now();
        }
        let sent = peer.threads.lock().expect("thread log lock").len();
        assert!(sent <= AUTH_FAILURE_REPORT_QUEUE + 1, "{sent} reports sent");
    }

    /// The vault's answer when the person signed in on another computer and that
    /// one can't be reached. Its other temporary answers stay one code.
    #[test]
    fn an_unreachable_home_vault_is_a_reason_of_its_own() {
        for (code, expected) in [
            (
                "home_unreachable",
                TransientCredentialError::HomeUnreachable,
            ),
            ("home_unavailable", TransientCredentialError::RefreshFailed),
        ] {
            let (source, peer) = source();
            peer.push(serde_json::json!({
                "result": {"error": {"code": code, "class": "transient"}}
            }));
            assert_eq!(
                source.get_by_id("credential"),
                Err(CredentialError::Transient(expected)),
                "{code}"
            );
        }
    }

    #[test]
    fn unknown_error_class_fails_closed_as_recoverable_transient() {
        let (source, peer) = source();
        peer.push(serde_json::json!({
            "result": {"error": {"code": "new_code", "class": "future_class"}}
        }));
        assert_eq!(
            source.get_by_id("credential"),
            Err(CredentialError::Transient(
                TransientCredentialError::RefreshFailed
            ))
        );
    }
}

#[cfg(test)]
mod report_diagnostic_tests {
    use super::*;
    use crate::test_logging as logging;

    #[test]
    fn vault_report_failures_are_logged_without_credential_material() {
        const TEST: &str = "credentials::report_diagnostic_tests::vault_report_failures_are_logged_without_credential_material";
        if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_some() {
            logging::init_child();
            struct Peer {
                calls: std::sync::atomic::AtomicUsize,
                reached_second: std::sync::mpsc::Sender<()>,
            }
            impl CkcredRoutePeer for Peer {
                fn call(
                    &self,
                    operation: &str,
                    params: serde_json::Value,
                ) -> Result<serde_json::Value, CkcredRouteError> {
                    self.call_with_refusal(operation, params)
                        .map_err(|failure| failure.error)
                }

                fn call_with_refusal(
                    &self,
                    operation: &str,
                    params: serde_json::Value,
                ) -> Result<serde_json::Value, CredentialFailure<CkcredRouteError>>
                {
                    assert_eq!(operation, "credential.report_auth_failure");
                    assert_eq!(
                        params["provider_status"], 401,
                        "403 must never report a credential bad"
                    );
                    if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                        self.reached_second.send(()).unwrap();
                    }
                    Err(CredentialFailure::from_vault(
                        CkcredRouteError::OutcomeUnknown,
                        VaultRefusal {
                            code: Some("not_the_owner".into()),
                            ..Default::default()
                        },
                    ))
                }
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let source = CkcredCredentialSource::new(std::sync::Arc::new(Peer {
                calls: std::sync::atomic::AtomicUsize::new(0),
                reached_second: tx,
            }));
            source.report_id_auth_failure("PRIVATE-CREDENTIAL-NAME", 1, 403);
            source.report_id_auth_failure("PRIVATE-CREDENTIAL-NAME", 1, 401);
            source.report_id_auth_failure("PRIVATE-CREDENTIAL-NAME", 1, 401);
            rx.recv_timeout(crate::bounded::HANG_GUARD)
                .expect("second report proves the first reporting-loop iteration finished");
            return;
        }
        let output = crate::test_http::bounded::child_test_output(
            TEST,
            &[("PLEXUS_LOG_STDERR_CHILD", "1")],
            "vault report diagnostic",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("credential auth-failure report failed refusal_code=not_the_owner"),
            "the log must say why the vault refused: {stderr}"
        );
        assert!(
            !stderr.contains("PRIVATE-CREDENTIAL-NAME"),
            "credential material must stay out of diagnostics: {stderr}"
        );
    }
}
