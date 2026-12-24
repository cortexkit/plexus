//! Public code search authorized by the caller's module grant.
//! Agent identities are recorded for audit attribution, not used to grant access.

pub mod query;
pub mod reply;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::credentials::CredentialSource;
use crate::governance::{AuthorizationRequest, GovernanceEngine};
use crate::grant_refusal::{GrantRefusal, GrantTarget, Layer};
use crate::scope::{resolve_call_agent, CallScope};
use crate::storage::RelayOrigin;
use crate::transport::Transport;
use crate::web_search::facade::{self, SearchDenial, SearchTarget, SearchTool};
use crate::web_search::limiter::{default_limits, CallerKey, RateLimiter};
use crate::web_search::{dispatch_fits, CardWaitCancellation, WaitClock};

pub use query::CodeSearchQuery;
pub use reply::CodeSearchResponse;

pub const BACKEND: &str = "grep_app";
pub const ACTION: &str = "searchGitHub";
pub const TOOL_NAME: &str = "github_code_search";
pub(crate) const DISPLAY_LABEL: &str = "GitHub code search";

/// The longest vendor rate limit a search waits out inside the call. A longer
/// one is handed to the caller to retry.
const MAX_THROTTLE_WAIT: Duration = Duration::from_secs(30);

/// Most characters of the vendor's own text a refusal quotes.
const MAX_VENDOR_QUOTE_CHARS: usize = 300;

const TARGET: SearchTarget = SearchTarget {
    tool: SearchTool::Code,
    app_key: BACKEND,
    action: ACTION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusalCode {
    Governance(&'static str),
    NotGranted,
    /// A flow's typed grant refusal at the named layer.
    GrantAbsent(Layer),
    PolicyBlocked,
    RateLimited,
    InvalidQuery,
    ConsentUnavailable,
    AskFirst,
    BackendUnavailable,
    BackendAmbiguous,
    BackendQuarantined,
}

impl RefusalCode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Governance(code) => code,
            Self::NotGranted => "code_search_not_granted",
            Self::GrantAbsent(Layer::Module) => "module_grant_absent",
            Self::GrantAbsent(Layer::Agent) => "agent_grant_absent",
            Self::PolicyBlocked => "policy_blocked",
            Self::RateLimited => "rate_limited",
            Self::InvalidQuery => "invalid_query",
            Self::ConsentUnavailable => "consent_unavailable",
            Self::AskFirst => "policy_ask_first",
            Self::BackendUnavailable => "backend_unavailable",
            Self::BackendAmbiguous => "backend_ambiguous",
            Self::BackendQuarantined => "backend_quarantined",
        }
    }
}

impl PartialEq<&str> for RefusalCode {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl std::fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
pub struct CodeSearchRefusal {
    governance: Option<Box<crate::governance::Denial>>,
    code: RefusalCode,
    field: Option<String>,
    /// Said instead of the code's fixed sentence.
    message: Option<String>,
    retry_after_ms: Option<u64>,
    /// Boxed: the typed refusal is large and rarely present.
    grant: Option<Box<GrantRefusal>>,
}

impl CodeSearchRefusal {
    fn new(code: RefusalCode) -> Self {
        Self {
            governance: None,
            code,
            field: None,
            message: None,
            retry_after_ms: None,
            grant: None,
        }
    }
    fn grant(refusal: GrantRefusal) -> Self {
        Self {
            grant: Some(Box::new(refusal.clone())),
            ..Self::new(RefusalCode::GrantAbsent(refusal.detail().layer))
        }
    }
    pub fn invalid(field: &str) -> Self {
        Self {
            field: Some(crate::text::refusal_echo(field).into_owned()),
            ..Self::new(RefusalCode::InvalidQuery)
        }
    }

    /// The vendor ran the search tool and rejected the query. Its reason is
    /// the only thing that tells the caller what to correct, so quote it as one
    /// short line. It is still vendor text, so a credential in it is removed.
    /// `None` when nothing readable is left to quote.
    fn rejected_by_vendor(reason: &str) -> Option<Self> {
        let (reason, _) = crate::secret_input::redact_secret_shaped_words(reason);
        let reason = reason.split_whitespace().collect::<Vec<_>>().join(" ");
        let reason = crate::text::bounded_label(&reason, MAX_VENDOR_QUOTE_CHARS)?;
        Some(Self {
            message: Some(format!(
                "The code search service rejected this query: {reason}"
            )),
            ..Self::invalid("query")
        })
    }

    fn rate_limited(retry_after_ms: u64) -> Self {
        Self {
            message: Some(facade::with_retry_delay(
                "code search rate limit reached",
                retry_after_ms,
            )),
            retry_after_ms: Some(retry_after_ms),
            ..Self::new(RefusalCode::RateLimited)
        }
    }

    /// Plexus connects this service by itself and hasn't finished. Its next try
    /// may be up to an hour away, but a try that already runs, or the regular
    /// health probe, can finish it within the minute this names.
    fn connecting() -> Self {
        const RETRY_AFTER_MS: u64 = 60_000;
        Self {
            message: Some(facade::with_retry_delay(
                "GitHub code search isn't connected yet; Plexus is connecting it by itself",
                RETRY_AFTER_MS,
            )),
            retry_after_ms: Some(RETRY_AFTER_MS),
            ..Self::new(RefusalCode::BackendUnavailable)
        }
    }

    pub fn to_wire(&self) -> Value {
        if let Some(denial) = &self.governance {
            return crate::web_search::federated::denial_wire(denial);
        }
        let message = match self.code {
            RefusalCode::Governance(_) => "governance denied the connector operation",
            RefusalCode::NotGranted | RefusalCode::GrantAbsent(_) => {
                "no code search backend is granted to this caller"
            }
            RefusalCode::PolicyBlocked => {
                "a policy blocks code search on the granted backend; an operator must change that policy"
            }
            RefusalCode::RateLimited => {
                "code search rate limit reached"
            }
            RefusalCode::InvalidQuery => "a code search argument is invalid; see field",
            RefusalCode::BackendAmbiguous => {
                "more than one connection could serve this code search; an operator must leave one"
            }
            RefusalCode::BackendQuarantined => {
                "the code search backend action is quarantined pending operator review"
            }
            RefusalCode::ConsentUnavailable => "flows cannot request consent for this action",
            RefusalCode::AskFirst => {
                "Searches cannot be approved per call; set the search policy to allow or block."
            }
            RefusalCode::BackendUnavailable => crate::transport::OPERATOR_DIAGNOSTIC_MESSAGE,
        };
        let message = self.message.as_deref().unwrap_or(message);
        let mut error = json!({"code": self.code.as_str(), "message": message});
        if let Some(field) = &self.field {
            error["field"] = json!(field);
        }
        if let Some(delay) = self.retry_after_ms {
            error["retry_after_ms"] = json!(delay);
        }
        if let Some(grant) = &self.grant {
            error["detail"] = json!(grant.detail());
        }
        if self.code == "consent_unavailable" {
            error["action"] = json!(ACTION);
            error["transmission"] = json!("not_sent");
        }
        json!({"error":error})
    }

    fn governance(denial: crate::governance::Denial) -> Self {
        Self {
            governance: Some(Box::new(denial.clone())),
            ..Self::new(RefusalCode::Governance(denial.static_reason_code()))
        }
    }
}

/// How long a search may wait for a vendor rate limit to end, from the
/// admitted request, never from tool arguments.
pub struct ThrottleWait {
    /// When the caller must have its reply.
    pub deadline: Instant,
    /// Ends the wait at once when the caller cancels.
    pub cancellation: Option<Arc<CardWaitCancellation>>,
}

/// Facts about one call from the admitted route, never from tool arguments.
pub struct CodeSearchCall<'a> {
    pub principal: &'a str,
    pub scope: Option<&'a CallScope>,
    pub relay_origin: Option<&'a RelayOrigin>,
    pub federated: Option<&'a crate::federated::FederatedCaller>,
    /// The federated route's `held-reply/v1` declaration and reply deadline.
    pub federated_wait: Option<(bool, Instant)>,
    /// `None` refuses a vendor rate limit at once.
    pub throttle_wait: Option<ThrottleWait>,
}

pub struct CodeSearchService {
    limiter: RateLimiter,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    wait_clock: WaitClock,
}

impl Default for CodeSearchService {
    fn default() -> Self {
        Self::with_clock(Arc::new(crate::storage::now_ms))
    }
}

impl CodeSearchService {
    pub fn with_clock(clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            limiter: RateLimiter::default(),
            clock,
            wait_clock: WaitClock::default(),
        }
    }

    /// Run waits for a vendor rate limit on a test's own clock.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_wait_clock_for_test(
        mut self,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
        sleep: Arc<dyn Fn(Duration) + Send + Sync>,
    ) -> Self {
        self.wait_clock = WaitClock::simulated(now, sleep);
        self
    }

    pub fn search_scoped<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        caller: &str,
        arguments: &Map<String, Value>,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
    ) -> Result<CodeSearchResponse, CodeSearchRefusal> {
        self.search_call(
            engine,
            arguments,
            CodeSearchCall {
                principal: caller,
                scope,
                relay_origin,
                federated: None,
                federated_wait: None,
                throttle_wait: None,
            },
        )
    }

    pub fn search_federated<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        caller: &crate::federated::FederatedCaller,
        arguments: &Map<String, Value>,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
    ) -> Result<CodeSearchResponse, CodeSearchRefusal> {
        self.search_federated_held(engine, caller, arguments, scope, relay_origin, None)
    }

    /// Search with the admitted route's `held-reply/v1` declaration and reply
    /// deadline. The optional `wait` pair comes from the binding, not arguments.
    #[allow(clippy::too_many_arguments)]
    pub fn search_federated_held<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        caller: &crate::federated::FederatedCaller,
        arguments: &Map<String, Value>,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
        wait: Option<(bool, Instant)>,
    ) -> Result<CodeSearchResponse, CodeSearchRefusal> {
        self.search_call(
            engine,
            arguments,
            CodeSearchCall {
                principal: "reserved:callosum",
                scope,
                relay_origin,
                federated: Some(caller),
                federated_wait: wait,
                throttle_wait: None,
            },
        )
    }

    /// Run one search with everything the admitted route says about the call.
    pub fn search_call<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        arguments: &Map<String, Value>,
        call: CodeSearchCall<'_>,
    ) -> Result<CodeSearchResponse, CodeSearchRefusal> {
        let CodeSearchCall {
            principal: caller,
            scope,
            relay_origin,
            federated,
            federated_wait,
            throttle_wait,
        } = call;
        let mut authority = federated
            .map(|caller| {
                crate::web_search::federated::SearchAuthorization::new(
                    caller,
                    SearchTool::Code,
                    arguments,
                )
                .map(|mut authority| {
                    authority.wait = federated_wait;
                    authority
                })
                .map_err(CodeSearchRefusal::governance)
            })
            .transpose()?;
        let mut audit = facade::SearchAudit::new(
            SearchTool::Code,
            caller,
            if authority.is_some() {
                None
            } else {
                scope.and_then(|s| s.agent_id.clone())
            },
            scope,
            relay_origin,
        );
        let outcome = (|| {
            let query = CodeSearchQuery::parse(arguments)?;
            audit.record_query(&query.query);
            audit.record_filters(query.audited_filters());
            let agent = resolve_call_agent(scope);
            let now = (self.clock)();
            let is_flow = scope.is_some_and(|scope| scope.flow_id.is_some());
            // Automations stops waiting for a flow's call after 30 seconds, on
            // this computer or a paired one, and a paired computer that did not
            // declare held replies may also stop early. None of them waits.
            let mut throttle_wait = throttle_wait.filter(|_| {
                !is_flow
                    && federated.is_none_or(|caller| {
                        caller.claim.claim_kind != "flow"
                            && federated_wait.is_some_and(|(declared, _)| declared)
                    })
            });
            // Find the granted connection first: the rate buckets are shared
            // (the global grep.app bucket serves every caller), so a caller
            // with no grant must be refused before it can spend from them.
            let resolved = if authority.is_some() {
                facade::resolve_federated_connection(engine.store(), now, TARGET)
            } else {
                facade::resolve_connection(
                    engine.store(),
                    caller,
                    now,
                    is_flow,
                    TARGET,
                    grant_target(caller),
                )
            };
            // Until discovery has pinned the action, a refusal would blame a
            // missing permission and a call would go out unreviewed.
            if !matches!(&resolved, Ok((_, action)) if action.schema_pinned())
                && engine
                    .store()
                    .built_in_connection_unfinished(
                        BACKEND,
                        federated.is_none().then_some(caller),
                        now,
                    )
                    .map_err(store_failure)?
            {
                return Err(CodeSearchRefusal::connecting());
            }
            let (connection, action) = resolved.map_err(refusal_from)?;
            audit.resolved(&connection, &action);
            let federated_request = authority.as_ref().map(|authority| {
                let mut request = authority.bind(
                    AuthorizationRequest::new(
                        caller,
                        &connection.connection_id,
                        ACTION,
                        query.vendor_args(),
                    )
                    .without_per_call_approval(),
                );
                if let Some(scope) = scope {
                    request = request.with_scope_attribution_only(scope.clone());
                }
                if let Some(origin) = relay_origin {
                    request = request.with_relay_origin(origin.clone());
                }
                request
            });
            if let Some(request) = &federated_request {
                engine
                    .preflight_federated_search(request.clone())
                    .map_err(CodeSearchRefusal::governance)?;
            }
            facade::standing_checks(engine.store(), SearchTool::Code, &connection, &action, now)
                .map_err(refusal_from)?;
            if let (Some(request), Some(authority)) = (&federated_request, authority.as_mut()) {
                engine
                    .apply_federated_search(request, authority)
                    .map_err(CodeSearchRefusal::governance)?;
                if authority.answer.is_some() {
                    engine
                        .preflight_federated_search(request.clone())
                        .map_err(CodeSearchRefusal::governance)?;
                    facade::standing_checks(
                        engine.store(),
                        SearchTool::Code,
                        &connection,
                        &action,
                        now,
                    )
                    .map_err(refusal_from)?;
                }
            }
            // Limits are stored by backend in web_search_limits. Charge the caller's
            // module bucket and the global grep.app bucket, irrespective of agent identity.
            let limits = engine
                .store()
                .web_search_limits(BACKEND)
                .map_err(store_failure)?
                .unwrap_or_else(default_limits);
            self.limiter
                .try_acquire(
                    BACKEND,
                    &if let Some(authority) = &authority {
                        authority
                            .caller_key()
                            .map_err(CodeSearchRefusal::governance)?
                    } else {
                        CallerKey {
                            principal: caller.to_string(),
                            agent_id: None,
                        }
                    },
                    limits,
                    now,
                )
                .map_err(CodeSearchRefusal::rate_limited)?;
            if let Some(authority) = authority.as_mut() {
                engine
                    .consume_federated_search(authority)
                    .map_err(CodeSearchRefusal::governance)?;
            }
            let mut request = AuthorizationRequest::new(
                caller,
                &connection.connection_id,
                ACTION,
                query.vendor_args(),
            )
            .without_per_call_approval();
            if let Some(agent_id) = &agent.attributed {
                request = request.with_attributed_agent(agent_id);
            }
            // Record the daemon's scope for attribution without requiring the
            // stamped agent to hold its own invoke grant.
            if let Some(scope) = scope {
                request = request.with_scope_attribution_only(scope.clone());
            }
            if let Some(origin) = relay_origin {
                request = request.with_relay_origin(origin.clone());
            }
            let request = if let Some(authority) = &authority {
                authority.bind(federated_request.unwrap_or(request))
            } else {
                request
            };
            // At most two attempts: the second follows a rate limit that was
            // waited out. Each is authorized afresh, since access can end during
            // the wait, and leaves its own engine rows. The search's one row
            // describes the last attempt, as a web search's does when it moves
            // on to another provider.
            let body = loop {
                let reservation = engine.authorize(request.clone()).map_err(|denial| {
                    if authority.is_some() {
                        return CodeSearchRefusal::governance(denial);
                    }
                    refusal_from(facade::denial_for(&denial, grant_target(caller)))
                })?;
                audit.request_id = Some(reservation.request_id.clone());
                let dispatched = engine.revalidate_and_dispatch(&reservation);
                audit.transmission = Some(dispatched.transmission);
                if let Some(refusal) = dispatched.rejected_query.as_ref().and_then(|rejected| {
                    CodeSearchRefusal::rejected_by_vendor(rejected.vendor_text())
                }) {
                    return Err(refusal);
                }
                match facade::vendor_body(
                    SearchTool::Code,
                    BACKEND,
                    &connection.connection_id,
                    &dispatched,
                ) {
                    Ok(body) => break body,
                    Err(SearchDenial::Throttled { retry_after_ms })
                        if throttle_wait.take().is_some_and(|wait| {
                            self.wait_out_throttle(
                                engine,
                                &wait,
                                Duration::from_millis(retry_after_ms),
                            )
                        }) =>
                    {
                        audit.new_attempt();
                    }
                    Err(denial) => return Err(refusal_from(denial)),
                }
            };
            reply::parse_reply_within(&body, query.match_limit()).map_err(|error| {
                tracing::warn!(target: "governance", %error, "github_code_search reply unreadable");
                unavailable()
            })
        })();
        let row = match &outcome {
            Ok(response) => facade::RowOutcome {
                decision: "allow",
                reason_code: "code_search_dispatched".to_string(),
                outcome: "completed",
                response_class: Some("vendor"),
                result_count: Some(response.matches.len() as i64),
            },
            Err(refusal) => audit.refused(refusal.code.as_str()),
        };
        // Code search queries are retained as text so usage can be analysed, like web search,
        // with every word shaped like a known credential format removed first.
        // Journal retention defaults to 30 days (PLEXUS_AUDIT_RETENTION_DAYS).
        // Agent identity comes only from the daemon's route scope.
        let summary = audit.summary(Map::new());
        let _ = audit.append(
            engine.store(),
            Some(BACKEND.to_string()),
            Some(ACTION.to_string()),
            summary,
            row,
        );
        outcome
    }

    /// Wait for a vendor rate limit to end, and say whether to try again.
    ///
    /// No lock is held here: the transport released the connection when the
    /// attempt ended, so other searches still reach it and other connections
    /// are unaffected. The call's work slot is given back during the wait, as
    /// it is while a person answers a consent card.
    fn wait_out_throttle<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        wait: &ThrottleWait,
        delay: Duration,
    ) -> bool {
        let fits = |start: Instant| dispatch_fits(wait.deadline, start);
        if delay > MAX_THROTTLE_WAIT || !fits(self.wait_clock.now() + delay) {
            return false;
        }
        let token = wait.cancellation.clone().unwrap_or_default();
        engine.park_for_consent(|| self.wait_clock.sleep(&token, delay));
        // Getting a work slot back can also take time.
        !token.is_cancelled() && fits(self.wait_clock.now())
    }
}

fn unavailable() -> CodeSearchRefusal {
    CodeSearchRefusal::new(RefusalCode::BackendUnavailable)
}

fn store_failure(error: cortexkit_store::StoreError) -> CodeSearchRefusal {
    tracing::error!(target: "governance", %error, "github_code_search store lookup failed");
    unavailable()
}

/// The grant a flow is told to restore when no code search connection admits
/// it: the calling module's grant for grep.app's search action.
fn grant_target(caller: &str) -> GrantTarget {
    GrantTarget::new(Layer::Module, caller, "code_search", Some(BACKEND), ACTION)
}

/// Name a shared search denial in code_search's refusal set.
fn refusal_from(denial: SearchDenial) -> CodeSearchRefusal {
    match denial {
        SearchDenial::NotGranted => CodeSearchRefusal::new(RefusalCode::NotGranted),
        SearchDenial::Blocked => CodeSearchRefusal::new(RefusalCode::PolicyBlocked),
        SearchDenial::Grant(refusal) => CodeSearchRefusal::grant(refusal),
        SearchDenial::Ambiguous => CodeSearchRefusal::new(RefusalCode::BackendAmbiguous),
        SearchDenial::AskFirst => CodeSearchRefusal::new(RefusalCode::AskFirst),
        SearchDenial::Quarantined => CodeSearchRefusal::new(RefusalCode::BackendQuarantined),
        SearchDenial::Throttled { retry_after_ms } => {
            CodeSearchRefusal::rate_limited(retry_after_ms)
        }
        SearchDenial::ConsentUnavailable { .. } => {
            CodeSearchRefusal::new(RefusalCode::ConsentUnavailable)
        }
        SearchDenial::NoConnection(problem) => CodeSearchRefusal {
            message: Some(problem.text().to_string()),
            ..unavailable()
        },
        SearchDenial::ConnectionUnusable | SearchDenial::Unavailable => unavailable(),
    }
}

/// The connection that backs a code search for a caller outside a flow.
#[cfg(test)]
fn backing_connection(
    store: &crate::storage::PlexusStore,
    caller: &str,
    now: i64,
) -> Result<
    (
        crate::storage::ConnectionRecord,
        crate::storage::CatalogAction,
    ),
    CodeSearchRefusal,
> {
    facade::resolve_connection(store, caller, now, false, TARGET, grant_target(caller))
        .map_err(refusal_from)
}

#[cfg(test)]
mod tests;
