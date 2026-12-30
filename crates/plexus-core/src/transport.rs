//! Transport seam and deterministic MockTransport for the substrate harness.
//!
//! The mock records a redacted request projection. The authorization header is
//! accepted as the one intentional secret sink, but it is kept in a separate
//! test-only inspection channel rather than in the request projection.

#[cfg(any(test, feature = "test-support"))]
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::connect_problem::ConnectProblem;
use crate::credentials::ResolvedCredential;
#[cfg(test)]
use crate::fingerprint;
use crate::scope_challenge::ScopeChallenge;
use crate::service_message::ServiceMessage;

type LeaseAdmission = Option<(Box<dyn Send>, Duration)>;
type AdmitLeg = dyn Fn(&str) -> Result<LeaseAdmission, String> + Send + Sync;

/// Lease policy for an explicitly marked, synchronous GitHub watch call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GithubWatchLeg {
    Bootstrap,
    Watching,
}

thread_local! {
    static GITHUB_WATCH_LEG: std::cell::RefCell<Option<(GithubWatchLeg, String)>> = const { std::cell::RefCell::new(None) };
}

pub fn github_watch_leg(connection_id: &str) -> Option<GithubWatchLeg> {
    GITHUB_WATCH_LEG.with_borrow(|scope| {
        scope.as_ref().and_then(|(leg, connection)| {
            (*leg == GithubWatchLeg::Watching || connection == connection_id).then_some(*leg)
        })
    })
}

pub(crate) fn with_github_watch_leg<T>(
    leg: GithubWatchLeg,
    connection_id: &str,
    call: impl FnOnce() -> T,
) -> T {
    struct Reset(Option<(GithubWatchLeg, String)>);
    impl Drop for Reset {
        fn drop(&mut self) {
            GITHUB_WATCH_LEG.set(self.0.take());
        }
    }
    let _reset = Reset(GITHUB_WATCH_LEG.replace(Some((leg, connection_id.into()))));
    call()
}

/// Run `call` as the GitHub watcher sends its polls, for tests of what the
/// `watch.github` role gates.
#[cfg(any(test, feature = "test-support"))]
pub fn as_github_watch_leg_for_test<T>(connection_id: &str, call: impl FnOnce() -> T) -> T {
    with_github_watch_leg(GithubWatchLeg::Watching, connection_id, call)
}

/// Fence each outbound leg after its local preparation and connection locks.
/// The gate is asked with the leg's connection id. It admits a leg that needs
/// no fleet role without a permit or a timeout clamp.
/// Dropping the returned permit tells the lease holder the leg has settled.
#[derive(Clone, Default)]
pub struct VendorLegGate(Option<Arc<AdmitLeg>>);

impl VendorLegGate {
    pub fn new(
        admit: impl Fn(&str) -> Result<LeaseAdmission, String> + Send + Sync + 'static,
    ) -> Self {
        Self(Some(Arc::new(admit)))
    }

    pub(crate) fn enter(&self, connection_id: &str) -> Result<VendorLeg, String> {
        // Start the budget before asking the gate so admission work cannot extend it.
        let started = Instant::now();
        let admission = self
            .0
            .as_ref()
            .map(|admit| admit(connection_id))
            .transpose()?
            .flatten();
        let (permit, deadline) = match admission {
            Some((permit, remaining)) => (Some(permit), started.checked_add(remaining)),
            None => (None, None),
        };
        let call = CALL_LIMIT.with(|limit| limit.borrow().as_ref().map(|limit| limit.deadline));
        let deadline = match (deadline, call) {
            (Some(lease), Some(call)) => Some(lease.min(call)),
            (lease, call) => lease.or(call),
        };
        Ok(VendorLeg {
            _permit: permit,
            deadline,
        })
    }
}

/// A deadline for every vendor leg one call makes, and a mark set when the
/// call is handed to its transport to send.
struct CallLimit {
    deadline: Instant,
    left: Arc<std::sync::atomic::AtomicBool>,
}

thread_local! {
    static CALL_LIMIT: std::cell::RefCell<Option<CallLimit>> = const { std::cell::RefCell::new(None) };
}

/// Note that the current call is being handed to its transport, so the
/// vendor may see it from now on. Does nothing outside [`with_call_deadline`].
pub(crate) fn mark_call_leaving() {
    CALL_LIMIT.with(|limit| {
        if let Some(limit) = limit.borrow().as_ref() {
            limit.left.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
}

/// Run `call` with every vendor leg it starts on this thread cut off at
/// `deadline`, as well as at the transport's own limits. `left` is set when
/// the call is handed to its transport, so a caller that gives up waiting can
/// tell whether the vendor may have seen the request. Only transports that
/// send on the calling thread through a [`VendorLegGate`] (remote MCP and
/// REST) are cut off; others keep their own limits.
pub fn with_call_deadline<T>(
    deadline: Instant,
    left: Arc<std::sync::atomic::AtomicBool>,
    call: impl FnOnce() -> T,
) -> T {
    struct Reset(Option<CallLimit>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let previous = self.0.take();
            CALL_LIMIT.with(|limit| *limit.borrow_mut() = previous);
        }
    }
    let previous =
        CALL_LIMIT.with(|limit| limit.borrow_mut().replace(CallLimit { deadline, left }));
    let _reset = Reset(previous);
    call()
}

pub(crate) struct VendorLeg {
    _permit: Option<Box<dyn Send>>,
    deadline: Option<Instant>,
}

impl VendorLeg {
    pub(crate) fn deadline(&self, deadline: Instant) -> Instant {
        self.deadline.map_or(deadline, |lease| deadline.min(lease))
    }

    pub(crate) fn timeout(&self, timeout: Duration) -> Duration {
        self.deadline.map_or(timeout, |lease| {
            timeout.min(lease.saturating_duration_since(Instant::now()))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmissionState {
    NotSent,
    /// The request was sent and has a definitive response, successful or not.
    Sent,
    OutcomeUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retryability {
    Terminal,
    AutoRetryable,
    Throttle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportRequest {
    pub request_id: String,
    pub connection_id: String,
    pub action: String,
    pub args: Value,
    /// Input schema pinned at authorization, for transports that need it on the wire.
    pub input_schema: Option<Arc<Value>>,
    pub credential_fingerprint: String,
    /// Whether the person already consented to this exact dispatch. Governance
    /// sets it; a transport may rely on it only to answer a vendor's in-call
    /// approval request for this one call.
    pub consent: DispatchConsent,
    /// Where a transport reports what it did with a vendor's in-call approval
    /// request, so governance can write it on the dispatch audit row.
    pub vendor_approval: VendorApprovalRecord,
}

/// The person's consent to one exact dispatch, as governance established it
/// before anything was sent.
///
/// Only the two cases where the person decided about this call count. A read
/// that runs without a card, or a call allowed by connection policy alone, is
/// `None`: the person never saw it, so nothing may be approved on their behalf.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DispatchConsent {
    #[default]
    None,
    /// The person approved a consent card for these exact arguments.
    ApprovedCard,
    /// A live "Always allow" rule the person created matched this call.
    AllowRule,
}

impl DispatchConsent {
    pub fn is_given(self) -> bool {
        self != Self::None
    }

    /// The audit spelling of the basis.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ApprovedCard => "approved_card",
            Self::AllowRule => "allow_rule",
        }
    }
}

/// What a transport did when the vendor paused a call to ask for approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorApprovalEvent {
    /// Answered "allow once" for the person, on the strength of their consent.
    Answered,
    /// Not answered, and no consent would change that: the request was not one
    /// the connector may answer. The call ended without anything running.
    Refused,
    /// Not answered only because the person has not consented to this call.
    /// The vendor asked with exactly the form the connector may answer, so a
    /// consent card can still settle it. The call ended without anything
    /// running.
    NeedsConsent,
}

impl VendorApprovalEvent {
    /// The audit spelling of the event.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Refused => "refused",
            Self::NeedsConsent => "needs_consent",
        }
    }
}

/// A shared outcome cell the transport writes and the request's creator reads
/// after dispatch. Clones share the cell.
///
/// It always compares equal and is not part of a request's identity: two
/// requests for the same call are the same request whatever their cells hold.
/// A transport clears the cell when a dispatch starts, so a cloned or reused
/// request never reports an event from an earlier dispatch.
#[derive(Clone, Default)]
pub struct VendorApprovalRecord(Arc<std::sync::Mutex<Option<VendorApprovalEvent>>>);

impl VendorApprovalRecord {
    /// The event recorded by the latest dispatch, if the vendor asked.
    pub fn event(&self) -> Option<VendorApprovalEvent> {
        self.0.lock().map_or(None, |event| *event)
    }

    pub(crate) fn clear(&self) {
        self.set(None);
    }

    pub(crate) fn record(&self, event: VendorApprovalEvent) {
        self.set(Some(event));
    }

    fn set(&self, value: Option<VendorApprovalEvent>) {
        // A poisoned cell only loses an audit detail; the call's own outcome
        // is reported independently of it.
        if let Ok(mut event) = self.0.lock() {
            *event = value;
        }
    }
}

impl PartialEq for VendorApprovalRecord {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for VendorApprovalRecord {}

impl std::fmt::Debug for VendorApprovalRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("VendorApprovalRecord")
            .field(&self.event())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TransportResponse {
    pub transmission: TransmissionState,
    pub retryability: Retryability,
    pub response: Option<Value>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub vendor_request_id: Option<String>,
    /// Route-plane success provenance. This stays absent for direct vendor transports.
    pub served_from: Option<String>,
    /// Epoch milliseconds when a route-plane adapter observed the response.
    pub observed_at_ms: Option<u64>,
    /// Adapter-supplied cooldown remaining before a request may be retried.
    pub retry_after_ms: Option<u64>,
    /// Fixed manifest-declared signal; never raw vendor diagnostics.
    pub error_signal: Option<crate::manifest::ErrorSignal>,
    /// Why the GitHub code search vendor rejected a query, in its own words.
    /// Only `github_code_search` reads this. `error_message` stays the fixed
    /// phrase, so no other caller is shown vendor text.
    pub(crate) rejected_query: Option<RejectedQuery>,
    /// What the service itself says about its tool's error, for the caller of
    /// this call only. `error_message` stays the fixed phrase, so whoever keeps
    /// or logs an outcome never keeps a service's text.
    pub service_message: Option<ServiceMessage>,
    /// The permissions the service says this call needs, when that is why it
    /// refused.
    pub scope_challenge: Option<ScopeChallenge>,
}

/// Raw vendor text explaining a rejected search query. It is untrusted: the
/// reader must shorten and clean it before showing it. `Debug` leaves the text
/// out, so logging a response or an outcome does not copy it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RejectedQuery(String);

impl RejectedQuery {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn vendor_text(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RejectedQuery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RejectedQuery(..)")
    }
}

impl TransportResponse {
    pub(crate) fn github_watch_refusal(message: String) -> Self {
        let mut refusal = Self::vendor_error(crate::governance::GITHUB_WATCH_NOT_HELD).not_sent();
        refusal.error_message = Some(message);
        refusal
    }

    /// Nothing was sent, because the caller's [`BeforeSend`] check stopped the
    /// call. The caller already holds the refusal its check decided and answers
    /// with that one.
    pub(crate) fn refused_before_send() -> Self {
        Self::vendor_error("aborted_stale_authorization").not_sent()
    }

    /// Return the provider HTTP status encoded by an auth rejection without
    /// exposing any vendor response body. Without a reviewed credential signal,
    /// treat HTTP 403 as a permission refusal; it does not establish that the
    /// credential was rejected.
    pub fn provider_auth_status(&self) -> Option<u16> {
        if self.error_signal == Some(crate::manifest::ErrorSignal::CredentialRejected) {
            return Some(401);
        }
        let code = self.error_code.as_deref()?;
        code.strip_prefix("http_")
            .and_then(|status| status.parse::<u16>().ok())
            .filter(|status| *status == 401)
    }

    /// Whether the service itself answered the call, with a result, with an
    /// error of the tool or by asking for a pause. Any of them shows that it is
    /// there and speaks to us. Some errors are everyday answers: GitHub reports
    /// a repository without releases as one.
    pub(crate) fn service_answered(&self) -> bool {
        self.transmission == TransmissionState::Sent
            && matches!(
                self.error_code.as_deref(),
                None | Some("mcp_tool_error" | "throttled")
            )
    }

    pub fn success(response: Value) -> Self {
        Self {
            transmission: TransmissionState::Sent,
            retryability: Retryability::Terminal,
            response: Some(response),
            error_code: None,
            error_message: None,
            vendor_request_id: None,
            served_from: None,
            observed_at_ms: None,
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
        }
    }

    pub(crate) fn not_sent(mut self) -> Self {
        self.transmission = TransmissionState::NotSent;
        self
    }

    pub(crate) fn with_error_signal(
        mut self,
        signal: Option<crate::manifest::ErrorSignal>,
    ) -> Self {
        self.error_signal = signal;
        self
    }

    /// Note why the service refused. A challenge that names permissions says the
    /// sign-in works but is too narrow, so a manifest rule that reads the same
    /// refusal as a rejected credential must not end the sign-in.
    pub(crate) fn with_scope_challenge(mut self, challenge: ScopeChallenge) -> Self {
        self.scope_challenge = Some(challenge);
        self.error_signal = self
            .error_signal
            .filter(|signal| *signal != crate::manifest::ErrorSignal::CredentialRejected);
        self
    }

    pub(crate) fn timeout(protocol: &str) -> Self {
        let mut response = Self::unknown();
        response.error_code = Some("timeout".to_string());
        response.error_message = Some(format!("{protocol} request timed out"));
        response
    }

    /// A vendor refusal carrying `code`. Its message is always the fixed
    /// [`OPERATOR_DIAGNOSTIC_MESSAGE`], so a cause worth keeping belongs in the
    /// operator log. The one text of a service that a caller reads is
    /// [`Self::service_message`].
    pub fn vendor_error(code: &str) -> Self {
        Self {
            transmission: TransmissionState::Sent,
            retryability: Retryability::Terminal,
            response: None,
            error_code: Some(code.to_string()),
            error_message: Some(OPERATOR_DIAGNOSTIC_MESSAGE.to_string()),
            vendor_request_id: None,
            served_from: None,
            observed_at_ms: None,
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
        }
    }

    pub fn unknown() -> Self {
        Self::unknown_with_error("outcome_unknown")
    }

    /// An uncertain outcome carrying `code`, with the fixed caller-facing
    /// message described on [`Self::vendor_error`].
    pub fn unknown_with_error(code: &str) -> Self {
        Self {
            transmission: TransmissionState::OutcomeUnknown,
            retryability: Retryability::Terminal,
            response: None,
            error_code: Some(code.to_string()),
            error_message: Some(OPERATOR_DIAGNOSTIC_MESSAGE.to_string()),
            vendor_request_id: None,
            served_from: None,
            observed_at_ms: None,
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
        }
    }

    /// A local failure before anything was sent, worth retrying, with the
    /// fixed caller-facing message described on [`Self::vendor_error`].
    pub fn transient_not_sent() -> Self {
        Self {
            transmission: TransmissionState::NotSent,
            retryability: Retryability::AutoRetryable,
            response: None,
            error_code: Some("transport_transient".to_string()),
            error_message: Some(OPERATOR_DIAGNOSTIC_MESSAGE.to_string()),
            vendor_request_id: None,
            served_from: None,
            observed_at_ms: None,
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
        }
    }

    /// Like [`Self::transient_not_sent`], for a failure whose cause is known. Its
    /// message is a fixed text of ours, so the caller may see it.
    pub(crate) fn no_connection(problem: ConnectProblem) -> Self {
        Self {
            error_message: Some(problem.text().to_string()),
            ..Self::transient_not_sent()
        }
    }
}

/// The caller's last look at whether a call may still go out. Answers `false`
/// to stop it; the caller keeps its own record of why.
pub type BeforeSend<'a> = dyn FnMut() -> bool + 'a;

/// Transport implementations receive a resolved credential only for the
/// duration of the call. Implementations must not retain it.
pub trait Transport: Send + Sync {
    /// Assigned-mail reads must never fall back to a transport that can log
    /// vendor text or pass it on as an error.
    #[doc(hidden)]
    fn dispatch_assigned_mail(
        &self,
        _request: TransportRequest,
        _credential: &ResolvedCredential,
        _before_send: &mut BeforeSend<'_>,
    ) -> Result<
        crate::governance::assigned_mail::AssignedMailReply,
        crate::governance::assigned_mail::AssignedMailRefusal,
    > {
        Err(crate::governance::assigned_mail::AssignedMailRefusal::Temporary)
    }

    /// Dispatch only if `before_send` allows it, and send nothing otherwise.
    /// `github_facade` selects [`Self::dispatch_github_facade`].
    ///
    /// A call can wait a long time for an earlier call on the same connection,
    /// and the authority it was admitted on can end meanwhile. A transport that
    /// makes calls wait must therefore ask `before_send` once, after every such
    /// wait and before the first byte leaves for the vendor. The default suits
    /// transports that do not wait.
    fn dispatch_after_check(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
        github_facade: bool,
        before_send: &mut BeforeSend<'_>,
    ) -> TransportResponse {
        if !before_send() {
            TransportResponse::refused_before_send()
        } else if github_facade {
            self.dispatch_github_facade(request, credential)
        } else {
            self.dispatch(request, credential)
        }
    }

    /// Facade-only dispatch; non-REST transports retain their ordinary behavior.
    fn dispatch_github_facade(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        self.dispatch(request, credential)
    }

    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse;
}

/// Run a synchronous route request on its peer's existing runtime, without
/// nesting runtimes or creating an OS thread for every call. A panicking or
/// cancelled task drops the sender, allowing the caller to classify the outcome.
pub(crate) fn wait_on_runtime<F, T>(
    runtime: &std::sync::Arc<tokio::runtime::Runtime>,
    future: F,
) -> Result<T, ()>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    runtime.spawn(async move {
        let _ = send.send(future.await);
    });
    receive.recv().map_err(|_| ())
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "test-support"))]
pub enum MockResponse {
    Success(Value),
    VendorError {
        code: String,
        message: String,
    },
    Throttled {
        retry_after_ms: Option<u64>,
        message: String,
    },
    /// The vendor's tool ran and answered that it rejects the query.
    QueryRejected {
        text: String,
    },
    /// A tool of `service` reports an error and says `text` about it, at a
    /// connection whose tools come from the server.
    ToolError {
        service: String,
        text: String,
    },
    OutcomeUnknown,
    TransientNotSent {
        message: String,
    },
    NoConnection(ConnectProblem),
}

#[cfg(any(test, feature = "test-support"))]
impl Default for MockResponse {
    fn default() -> Self {
        Self::Success(serde_json::json!({"ok": true}))
    }
}

/// Deterministic transport used by the harness and by facade wiring in this
/// slice. Received requests never include the credential payload.
#[derive(Clone, Default)]
#[cfg(any(test, feature = "test-support"))]
pub struct MockTransport {
    requests: Arc<Mutex<Vec<TransportRequest>>>,
    authorization_headers: Arc<Mutex<Vec<Vec<u8>>>>,
    response: Arc<Mutex<MockResponse>>,
    response_overrides: Arc<Mutex<HashMap<(String, String), MockResponse>>>,
    /// Per action/method response queues for tests that need a first attempt to
    /// fail and a retry to succeed. The last queued response repeats once the
    /// queue is down to one element, so a sequence never silently falls back to
    /// the default poll response mid-test.
    response_sequences: Arc<Mutex<HashMap<(String, String), ResponseSequence>>>,
    /// Actions whose dispatch stays "on the wire" until the test releases it.
    holds: Arc<Mutex<HashMap<String, Arc<HeldAction>>>>,
}

/// The transport's side of a [`MockHold`].
#[cfg(any(test, feature = "test-support"))]
struct HeldAction {
    entered: std::sync::mpsc::Sender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

/// A test's handle on one held action: every dispatch of that action reports
/// that it has started, then waits for a release before it answers.
#[cfg(any(test, feature = "test-support"))]
pub struct MockHold {
    entered: std::sync::mpsc::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

#[cfg(any(test, feature = "test-support"))]
impl MockHold {
    /// Wait for the next held dispatch to start; false if none started in time.
    pub fn wait_entered(&self, within: Duration) -> bool {
        self.entered.recv_timeout(within).is_ok()
    }

    /// Let `count` held dispatches (current or later) answer.
    pub fn release(&self, count: usize) {
        for _ in 0..count {
            let _ = self.release.send(());
        }
    }
}

/// How long a held dispatch waits for its release before answering anyway, so
/// a test that forgets to release fails on its assertions instead of hanging.
#[cfg(any(test, feature = "test-support"))]
const MOCK_HOLD_LIMIT: Duration = crate::bounded::HANG_GUARD;

/// A per action/method queue of responses consumed in order across successive
/// dispatches, used to model a transient failure followed by a success.
#[cfg(any(test, feature = "test-support"))]
type ResponseSequence = VecDeque<MockResponse>;

#[cfg(any(test, feature = "test-support"))]
impl MockTransport {
    pub fn set_response(&self, response: MockResponse) {
        if let Ok(mut current) = self.response.lock() {
            *current = response;
        }
    }

    /// Override the response for one action/method pair while leaving the
    /// default response in place for the poll that triggers a follow-up read.
    pub fn set_response_for_method(&self, action: &str, method: &str, response: MockResponse) {
        if let Ok(mut responses) = self.response_overrides.lock() {
            responses.insert((action.to_string(), method.to_string()), response);
        }
    }

    /// Queue a sequence of responses for one action/method pair, consumed in
    /// order across successive dispatches. The final element repeats, so a
    /// transient-then-success sequence yields the failure on the first attempt
    /// and the success on the retry.
    pub fn set_response_sequence_for_method(
        &self,
        action: &str,
        method: &str,
        responses: Vec<MockResponse>,
    ) {
        if let Ok(mut sequences) = self.response_sequences.lock() {
            sequences.insert(
                (action.to_string(), method.to_string()),
                responses.into_iter().collect(),
            );
        }
    }

    /// What the remote MCP transport reports when a service asks for a
    /// confirmation that the person hasn't given.
    pub fn needs_consent(request: &TransportRequest) -> TransportResponse {
        request
            .vendor_approval
            .record(VendorApprovalEvent::NeedsConsent);
        TransportResponse::vendor_error("server_input_required_unsupported").not_sent()
    }

    pub fn requests(&self) -> Vec<TransportRequest> {
        self.requests
            .lock()
            .map(|requests| requests.clone())
            .unwrap_or_default()
    }

    /// Hold every later dispatch of `action` on the wire until the returned
    /// handle releases it.
    pub fn hold_action(&self, action: &str) -> MockHold {
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release) = std::sync::mpsc::channel();
        if let Ok(mut holds) = self.holds.lock() {
            holds.insert(
                action.to_string(),
                Arc::new(HeldAction {
                    entered,
                    release: Mutex::new(release),
                }),
            );
        }
        MockHold {
            entered: entered_rx,
            release: release_tx,
        }
    }

    /// This is the one intentional sink allowed to inspect the canary in the
    /// harness: the transport's Authorization header.
    pub fn authorization_headers(&self) -> Vec<Vec<u8>> {
        self.authorization_headers
            .lock()
            .map(|headers| headers.clone())
            .unwrap_or_default()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Transport for MockTransport {
    fn dispatch(
        &self,
        mut request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        let response_key = (
            request.action.clone(),
            request
                .args
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        );
        let held = self
            .holds
            .lock()
            .ok()
            .and_then(|holds| holds.get(&request.action).cloned());
        request.args = crate::http_support::redact_value(&request.args);
        if let Ok(mut requests) = self.requests.lock() {
            requests.push(request);
        }
        if let Some(held) = held {
            let _ = held.entered.send(());
            if let Ok(release) = held.release.lock() {
                let _ = release.recv_timeout(MOCK_HOLD_LIMIT);
            }
        }
        if let Ok(mut headers) = self.authorization_headers.lock() {
            let mut header = b"Bearer ".to_vec();
            header.extend_from_slice(credential.payload());
            headers.push(header);
        }
        let response = self
            .response_sequences
            .lock()
            .ok()
            .and_then(|mut sequences| {
                let queue = sequences.get_mut(&response_key)?;
                let next = queue.pop_front()?;
                // Keep the last element so a sequence never runs dry and falls
                // back to the default poll response mid-test.
                if queue.is_empty() {
                    queue.push_back(next.clone());
                }
                Some(next)
            })
            .or_else(|| {
                self.response_overrides
                    .lock()
                    .ok()
                    .and_then(|responses| responses.get(&response_key).cloned())
            })
            .or_else(|| self.response.lock().ok().map(|response| response.clone()))
            .unwrap_or(MockResponse::TransientNotSent {
                message: "mock transport state unavailable".to_string(),
            });
        match response {
            // The response is returned verbatim, matching both real transports.
            // The mock previously redacted it, which made it diverge from the
            // thing it stands in for: a test could only see a vendor field whose
            // name avoided the secret-key list, so any test involving a field
            // like `nextSyncToken` silently exercised a fingerprint instead.
            // The REQUEST projection above stays redacted, because that is a
            // recorded diagnostic and the arguments are ours.
            MockResponse::Success(value) => TransportResponse {
                transmission: TransmissionState::Sent,
                retryability: Retryability::Terminal,
                response: Some(value),
                error_code: None,
                error_message: None,
                vendor_request_id: Some("mock-vendor-request".to_string()),
                served_from: None,
                observed_at_ms: None,
                retry_after_ms: None,
                error_signal: None,
                rejected_query: None,
                service_message: None,
                scope_challenge: None,
            },
            MockResponse::VendorError { code, .. } => TransportResponse::vendor_error(&code),
            MockResponse::Throttled {
                retry_after_ms,
                message,
            } => TransportResponse {
                transmission: TransmissionState::Sent,
                retryability: Retryability::Throttle,
                response: None,
                error_code: Some("throttled".to_string()),
                error_message: Some(message),
                vendor_request_id: None,
                served_from: None,
                observed_at_ms: None,
                retry_after_ms: retry_after_ms.filter(|delay| *delay != 0),
                error_signal: None,
                rejected_query: None,
                service_message: None,
                scope_challenge: None,
            },
            MockResponse::QueryRejected { text } => TransportResponse {
                rejected_query: Some(RejectedQuery::new(text)),
                ..TransportResponse::vendor_error("mcp_tool_error")
            },
            MockResponse::ToolError { service, text } => TransportResponse {
                service_message: ServiceMessage::new(&service, &text, credential),
                ..TransportResponse::vendor_error("mcp_tool_error")
            },
            MockResponse::OutcomeUnknown => TransportResponse::unknown(),
            MockResponse::TransientNotSent { .. } => TransportResponse::transient_not_sent(),
            MockResponse::NoConnection(problem) => TransportResponse::no_connection(problem),
        }
    }
}

/// The fixed phrase that stands in for a vendor's own words on the
/// CALLER-FACING reply. The constructors that report a failure take only a
/// code, so no call site can write an explanation that would silently reach
/// nobody.
///
/// This reply crosses the facade to an AGENT, and a vendor error body is
/// attacker-influenced text that can carry instructions, payload content or
/// provider-side secrets. So the detail belongs on the OPERATOR path instead,
/// the daemon log: `rest_api::log_rest_error` and the MCP vendor error logging
/// are that path. A transport that discards detail on BOTH paths leaves an
/// operator with a status code and nothing else, and a bare 403 fits half a
/// dozen causes equally well.
///
/// There are two exceptions. Where a plugin or an added server at a web address
/// lists its own tools, the service's text about a tool's error reaches the
/// caller in [`TransportResponse::service_message`]. The successful answers of
/// the same tools are passed on as they are, so holding back only the text that
/// says which argument was wrong protected nobody. `service_message.rs` cuts
/// and cleans it, removes the credential and marks whose words they are. The
/// other one is [`RejectedQuery`], for the code search. HTTP and transport
/// failures, built-in connections and local programs have no such exception.
///
/// If any other call site has something an operator needs, LOG IT; do not route
/// it here.
pub(crate) const OPERATOR_DIAGNOSTIC_MESSAGE: &str =
    "vendor request failed; plexus logged the full diagnostic (see `ck module logs plexus`)";

#[cfg(test)]
mod tests {
    use super::*;

    /// After a call without an answer a server's whole tool list is read again,
    /// so an everyday error must not count as one.
    #[test]
    fn a_tools_error_and_a_pause_are_answers_of_the_service() {
        let paused = || crate::http_support::throttled_response("MCP", Duration::from_secs(30));
        assert!(TransportResponse::success(serde_json::json!({})).service_answered());
        assert!(TransportResponse::vendor_error("mcp_tool_error").service_answered());
        assert!(paused().service_answered());
        // During a pause nothing is sent, so nobody answers either.
        assert!(!paused().not_sent().service_answered());
        for code in [
            "http_401",
            "http_502",
            "mcp_request_failed",
            "mcp_transport_error",
        ] {
            assert!(
                !TransportResponse::vendor_error(code).service_answered(),
                "{code}"
            );
        }
        assert!(!TransportResponse::unknown().service_answered());
    }

    /// Inside `with_call_deadline` every vendor leg ends by the call's
    /// deadline, whether or not a lease also limits it, and the call is
    /// marked as handed to its transport only when that happens. Outside,
    /// legs keep their own limits.
    #[test]
    fn call_deadline_cuts_off_every_leg() {
        let now = Instant::now();
        let call = now + Duration::from_secs(25);
        let far = now + Duration::from_secs(300);
        let left = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let leased = VendorLegGate::new(|_| {
            Ok(Some((
                Box::new(()) as Box<dyn Send>,
                Duration::from_secs(60),
            )))
        });
        let (open, lease) = with_call_deadline(call, left.clone(), || {
            let open = VendorLegGate::default()
                .enter("conn-plugin")
                .unwrap()
                .deadline(far);
            let lease = leased.enter("conn-github").unwrap().deadline(far);
            assert!(!left.load(std::sync::atomic::Ordering::SeqCst));
            mark_call_leaving();
            (open, lease)
        });
        assert_eq!(open, call);
        assert_eq!(lease, call);
        assert!(left.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            VendorLegGate::default()
                .enter("conn-plugin")
                .unwrap()
                .deadline(far),
            far
        );
    }

    #[test]
    fn provider_auth_status_is_limited_to_401() {
        let response = TransportResponse {
            transmission: TransmissionState::Sent,
            retryability: Retryability::Terminal,
            response: None,
            error_code: Some("http_401".to_string()),
            error_message: Some("redacted".to_string()),
            vendor_request_id: None,
            served_from: None,
            observed_at_ms: None,
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
        };
        assert_eq!(response.provider_auth_status(), Some(401));

        for code in ["http_403", "http_429", "http_500", "network"] {
            let response = TransportResponse {
                transmission: TransmissionState::Sent,
                retryability: Retryability::Terminal,
                response: None,
                error_code: Some(code.to_string()),
                error_message: Some("redacted".to_string()),
                vendor_request_id: None,
                served_from: None,
                observed_at_ms: None,
                retry_after_ms: None,
                error_signal: None,
                rejected_query: None,
                service_message: None,
                scope_challenge: None,
            };
            assert_eq!(response.provider_auth_status(), None);
        }
    }

    #[test]
    fn mock_request_projection_is_the_diagnostic_redaction() {
        let mock = MockTransport::default();
        let credential = ResolvedCredential::new(b"CANARY".to_vec(), None, 1);
        let args = serde_json::json!({
            "query": "visible",
            "token": "t",
            "items": [{"password": {"x": 1}}, "plain"],
        });
        mock.dispatch(
            TransportRequest {
                request_id: "req".to_string(),
                connection_id: "conn".to_string(),
                action: "call".to_string(),
                args: args.clone(),
                input_schema: None,
                credential_fingerprint: fingerprint(b"CANARY"),
                consent: crate::transport::DispatchConsent::None,
                vendor_approval: Default::default(),
            },
            &credential,
        );
        let expected = serde_json::json!({
            "query": "visible",
            "token": fingerprint(br#""t""#),
            "items": [{"password": fingerprint(br#"{"x":1}"#)}, "plain"],
        });
        assert_eq!(
            mock.requests()[0].args,
            expected,
            "the mock records the diagnostic redaction"
        );
        assert_eq!(crate::http_support::redact_value(&args), expected);
    }

    /// Redaction must reach secrets NESTED inside the argument tree, and must
    /// leave ordinary arguments alone.
    ///
    /// The test above only ever places a secret at the top level, so removing
    /// the recursive call in the redaction walk — leaving nested values verbatim —
    /// passed the whole core suite. A caller who wraps a credential one level
    /// down, which is the ordinary shape for a structured argument, would have
    /// had it recorded in full.
    ///
    /// The second half matters just as much: a redactor that replaced
    /// EVERYTHING would satisfy an absence assertion perfectly while destroying
    /// the audit trail it exists to protect. Absence alone cannot distinguish
    /// correct redaction from total erasure.
    #[test]
    fn redaction_reaches_nested_secrets_and_spares_ordinary_arguments() {
        let mock = MockTransport::default();
        let credential = ResolvedCredential::new(b"CANARY".to_vec(), None, 1);
        mock.dispatch(
            TransportRequest {
                request_id: "req".to_string(),
                connection_id: "conn".to_string(),
                action: "call".to_string(),
                args: serde_json::json!({
                    "query": "ordinary-visible-value",
                    "auth": {"token": "NESTED_CANARY"},
                    "items": [{"api_key": "ARRAY_CANARY"}],
                }),
                input_schema: None,
                credential_fingerprint: fingerprint(b"CANARY"),
                consent: crate::transport::DispatchConsent::None,
                vendor_approval: Default::default(),
            },
            &credential,
        );

        let recorded = mock.requests()[0].args.to_string();
        assert!(
            !recorded.contains("NESTED_CANARY"),
            "a secret nested one level down survived redaction: {recorded}"
        );
        assert!(
            !recorded.contains("ARRAY_CANARY"),
            "a secret inside an array survived redaction: {recorded}"
        );
        assert!(
            recorded.contains("ordinary-visible-value"),
            "redaction erased a non-secret argument, destroying the audit trail: {recorded}"
        );
    }

    /// The mock's request projection redacts every key that
    /// `http_support::is_secret_key` matches, including `Authorization`. The
    /// projection must use that one key list rather than a copy of its own,
    /// because copies drift.
    #[test]
    fn request_projection_redacts_every_shared_secret_key() {
        let mock = MockTransport::default();
        let keys = [
            "token",
            "Secret",
            "password",
            "handle",
            "payload",
            "credential",
            "api_key",
            "Authorization",
        ];
        let args = Value::Object(
            keys.iter()
                .map(|key| (key.to_string(), Value::String(format!("CANARY-{key}"))))
                .collect(),
        );
        mock.dispatch(
            TransportRequest {
                request_id: "req".to_string(),
                connection_id: "conn".to_string(),
                action: "call".to_string(),
                args,
                input_schema: None,
                credential_fingerprint: fingerprint(b"CANARY"),
                consent: crate::transport::DispatchConsent::None,
                vendor_approval: Default::default(),
            },
            &ResolvedCredential::anonymous(),
        );
        let recorded = mock.requests()[0].args.to_string();
        for key in keys {
            assert!(
                !recorded.contains(&format!("CANARY-{key}")),
                "the value under `{key}` survived redaction: {recorded}"
            );
        }
    }
}
