//! `web_search`: a vendor-neutral, governed web search tool.
//!
//! The module's handler only unpacks the wire frame; everything that decides
//! whether a search runs lives here. Every search:
//!
//! 1. validates the closed argument schema;
//! 2. attributes the agent only from the daemon scope stamp;
//! 3. refuses source-code lookups without spending rate-limit budget;
//! 4. tries the cache, whose entry records the provider that served it and is
//!    used only if this caller could be served by that provider now (no
//!    routing is involved, so a hit answers even while routing is down);
//! 5. on a miss, prepares each provider's capability, resolves the caller's
//!    grant and checks policy, action status, connection health, cooldown and
//!    any monthly allowance, and offers the providers that pass to routing
//!    (see `routing`), which chooses one;
//! 6. for the chosen provider, checks the deadline, reserves any monthly
//!    allowance, charges rate limits and authorizes a governed dispatch, then
//!    reports the outcome to routing. A failed attempt asks routing again
//!    without that provider.
//!
//! The stamped agent never adds an agent grant requirement to a search.
//! Every call writes one `web_search` audit row. A dispatched call also leaves
//! the engine's own authorization and dispatch rows.
//! Federated calls use direct-owned candidates and search-subject consent instead
//! of module grants. They run all dispatch gates before row, rate and cache checks;
//! the cache-first ordering above remains local-only.

pub mod backend;
pub mod budget;
pub mod cache;
pub mod capability;
mod card_wait;
mod chain;
mod code_lookup;
pub(crate) mod facade;
pub(crate) mod federated;
pub mod limiter;
pub mod providers;
pub mod query;
pub mod routing;
mod unavailable;

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::connect_problem::ConnectProblem;
use crate::credentials::{ConnectionCredentialBinding, CredentialSource};
use crate::governance::{AuthorizationRequest, Denial, GovernanceEngine, TransportOutcome};
use crate::scope::{resolve_call_agent, CallScope};
use crate::storage::{CatalogAction, ConnectionRecord, PlexusStore, RelayOrigin};
use crate::transport::Transport;
use crate::usage::ChargeBasis;

pub(crate) use backend::zai_example_args;
pub use backend::{
    BraveRestBackend, DeepSeekRestBackend, ExaRestBackend, FirecrawlRestBackend, JinaRestBackend,
    KagiRestBackend, KimiRestBackend, OllamaRestBackend, ParallelRestBackend,
    PerplexityRestBackend, SearxngRestBackend, SyntheticRestBackend, TavilyRestBackend,
    TinyFishRestBackend, WebSearchBackend, WebSearchResult, ZaiMcpBackend, EXCERPT_MAX_CHARS,
};
pub use cache::{CacheKey, ResultCache, CACHE_CAPACITY, CACHE_TTL_MS};
pub(crate) use card_wait::{dispatch_fits, WaitClock};
pub use card_wait::{CardWaitCancellation, SearchCall, WEB_SEARCH_REPLY_MAX_MS};
pub use chain::{ProviderSkip, SkipReason, WEB_SEARCH_ATTEMPT_BOUND, WEB_SEARCH_CHAIN_DEADLINE};
pub use limiter::{
    default_limits, CallerKey, RateLimiter, DEFAULT_PER_BACKEND_PER_MINUTE,
    DEFAULT_PER_CALLER_PER_MINUTE,
};
pub use query::{Recency, WebSearchQuery};

/// Every way a `web_search` call is refused. Each has a stable wire code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSearchRefusal {
    Governance(Box<Denial>),
    /// No live connection of the backend's app carries an invoke grant for
    /// the search action to this caller.
    NotGranted,
    Grant(crate::grant_refusal::GrantRefusal),
    /// The caller may search, but none of the providers web search can use is
    /// connected on this computer. A stored key repairs that, not a grant.
    NoProvider {
        /// Connected providers that web search can't use, by title.
        unusable: Vec<&'static str>,
        /// A flow's typed refusal, whose code and detail it keeps.
        flow: Option<Box<crate::grant_refusal::GrantRefusal>>,
    },
    /// A policy blocks the search action on the connection that would serve.
    PolicyBlocked,
    RateLimited {
        retry_after_ms: u64,
    },
    /// The vendor or the transport failed, or the connection cannot serve.
    /// Vendor diagnostics stay in the log.
    BackendUnavailable {
        backend: String,
    },
    /// Routing, which chooses the provider for every search that needs a
    /// vendor, cannot be reached or cannot serve search right now. Sent as
    /// the retryable `backend_unavailable` code, with backend `routing`.
    RoutingUnavailable,
    SpendLimitReached {
        detail: Option<Box<cortexkit_role_budget::SpendLimitReached>>,
    },
    SpendApprovalPending(Box<cortexkit_role_budget::SpendApprovalPending>),
    SpendCheckUnavailable,
    SpendCheckTimedOut,
    SpendingUnsettled,
    /// The last answer for this Fonso and key was a limit or a card, and now
    /// the Spending Tracker doesn't answer.
    SpendLimitUnconfirmed,
    /// An approved search wasn't sent because of something temporary, such as
    /// a rate limit. Its resume id still runs it, without asking the person
    /// again.
    ApprovalKept {
        refusal: Box<WebSearchRefusal>,
        resume_id: String,
        retry_after_ms: Option<u64>,
    },
    InvalidArguments,
    ResumeUnavailable,
    Cancelled,
    /// The provider rejected this request; trying another account cannot repair it.
    RequestRejected {
        backend: String,
    },
    /// The backing catalog action is quarantined.
    BackendQuarantined {
        backend: String,
    },
    /// More than one connection could serve the caller, and choosing one
    /// silently would pick whose credential and quota pays for the search.
    BackendAmbiguous,
    /// No configured provider could serve. Details contain only public names
    /// and closed reasons, never transport or vendor diagnostics.
    WebSearchUnavailable {
        providers: Vec<ProviderSkip>,
    },
    /// Like [`Self::WebSearchUnavailable`], while providers are paused for a
    /// reason that the person can do something about. `providers` still says
    /// `cooldown` for them; `causes` has the reason that began the pause.
    StillPaused {
        providers: Vec<ProviderSkip>,
        causes: Vec<ProviderSkip>,
    },
    /// Like [`Self::WebSearchUnavailable`], and a provider couldn't be reached
    /// because of the computer's proxy or the certificate.
    NoConnection {
        problem: ConnectProblem,
        providers: Vec<ProviderSkip>,
    },
    /// Routing chose none of the connected providers, so nobody was asked.
    NoRoute {
        /// The providers offered to routing, by title.
        connected: Vec<&'static str>,
        providers: Vec<ProviderSkip>,
    },
    InvalidQuery {
        field: String,
    },
    /// Source-code targets belong to code search, local dependency source, or git.
    CodeLookup {
        /// A sentence naming the exact next call, when the query states one.
        next_step: Option<String>,
    },
    PerCallApprovalUnsupported,
    ConsentUnavailable {
        action: String,
    },
}

impl WebSearchRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Governance(denial) => denial.static_reason_code(),
            Self::NotGranted | Self::NoProvider { flow: None, .. } => "web_search_not_granted",
            Self::Grant(refusal) => refusal.code(),
            Self::NoProvider {
                flow: Some(refusal),
                ..
            } => refusal.code(),
            Self::PolicyBlocked => "policy_blocked",
            Self::RateLimited { .. } => "rate_limited",
            Self::BackendUnavailable { .. } | Self::RoutingUnavailable => "backend_unavailable",
            Self::SpendLimitReached { .. } => cortexkit_role_budget::SPEND_LIMIT_REACHED,
            Self::SpendApprovalPending(_) => cortexkit_role_budget::SPEND_APPROVAL_PENDING,
            Self::SpendCheckUnavailable
            | Self::SpendCheckTimedOut
            | Self::SpendLimitUnconfirmed => "spend_check_unavailable",
            Self::SpendingUnsettled => cortexkit_role_budget::SPENDING_UNSETTLED,
            Self::ApprovalKept { refusal, .. } => refusal.code(),
            Self::InvalidArguments | Self::ResumeUnavailable => "invalid_request",
            // For the daemon's route protocol (subc), tool-provider §4.4 says:
            // “A provider may still send a terminal frame after CANCEL:
            // its own reply can cross the CANCEL, or it may answer with a `cancelled`
            // error, as the Rust and TypeScript subc clients do for a handler they cancel.”
            Self::Cancelled => "cancelled",
            Self::RequestRejected { .. } => "web_search_request_rejected",
            Self::BackendQuarantined { .. } => "backend_quarantined",
            Self::BackendAmbiguous => "backend_ambiguous",
            Self::WebSearchUnavailable { .. }
            | Self::StillPaused { .. }
            | Self::NoConnection { .. }
            | Self::NoRoute { .. } => "web_search_unavailable",
            Self::InvalidQuery { .. } => "invalid_query",
            Self::CodeLookup { .. } => "web_search_code_lookup",
            Self::PerCallApprovalUnsupported => "policy_ask_first",
            Self::ConsentUnavailable { .. } => "consent_unavailable",
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::Governance(_) => "governance denied the connector operation",
            Self::NotGranted | Self::Grant(_) => "no web search backend is granted to this caller",
            Self::NoProvider { .. } => "No web search provider is connected on this computer.",
            Self::PolicyBlocked => {
                "a policy blocks web search on the granted backend; an operator must change that policy"
            }
            Self::RateLimited { .. } => "web search rate limit reached",
            Self::BackendUnavailable { .. } => crate::transport::OPERATOR_DIAGNOSTIC_MESSAGE,
            Self::RoutingUnavailable => {
                "web search provider selection is unavailable right now; retry shortly"
            }
            Self::SpendLimitReached { .. } => "the spending limit for web search was reached",
            Self::SpendApprovalPending(_) => "The person was asked to approve this search's spending.",
            Self::SpendCheckUnavailable => "the spending check is unavailable; retry with the same resume_id",
            Self::SpendCheckTimedOut => "Your spending limits can't be checked at the moment, so nothing was sent. Try again in a minute.",
            Self::SpendingUnsettled => "Your earlier spending couldn't be added up yet, so nothing was sent. Try again in a minute.",
            Self::SpendLimitUnconfirmed => "A spending limit stopped or paused the last search, and the Spending Tracker isn't answering right now. Nothing was sent. Try again in a minute.",
            Self::ApprovalKept { .. } => "The approved search wasn't sent.",
            Self::InvalidArguments => "web_search requires a query and optional search filters, or resume_id alone",
            Self::ResumeUnavailable => "This resume_id can't be used: it is unknown, expired, already used, or not yours. If you still need the results, search again with query.",
            Self::Cancelled => "the spending approval wait was cancelled",
            Self::RequestRejected { .. } => "the web search provider rejected the request",
            Self::WebSearchUnavailable { .. } | Self::StillPaused { .. } => {
                unavailable::NOBODY_CAN_TAKE_IT
            }
            Self::NoConnection { problem, .. } => problem.text(),
            Self::NoRoute { .. } => "AI Model Routing can't choose a connected provider for web search.",
            Self::BackendQuarantined { .. } => {
                "the web search backend action is quarantined pending operator review"
            }
            Self::BackendAmbiguous => {
                "more than one connection could serve this web search; an operator must leave one"
            }
            Self::InvalidQuery { .. } => "a web search argument is invalid; see field",
            Self::CodeLookup { .. } => "web_search doesn't look up source code. For public repositories use github_code_search. For a dependency, read its source on disk (for Rust, ~/.cargo/registry/src). For a commit, use git.",
            Self::ConsentUnavailable { .. } => "flows cannot request consent for this action",
            Self::PerCallApprovalUnsupported => "Searches cannot be approved per call; set the search policy to allow or block.",
        }
    }

    /// The refusal as the tool's error body.
    pub fn to_wire(&self) -> Value {
        if let Self::Governance(denial) = self {
            return federated::denial_wire(denial);
        }
        if let Self::ApprovalKept {
            refusal,
            resume_id,
            retry_after_ms,
        } = self
        {
            let why = match refusal.as_ref() {
                Self::RateLimited { .. } => {
                    " because the web search rate limit is reached".to_owned()
                }
                Self::NoConnection { problem, .. } => {
                    format!(
                        " because its provider can't be reached: {}",
                        problem.cause()
                    )
                }
                Self::WebSearchUnavailable { providers }
                    if providers.len() == 1 && providers[0].reason == SkipReason::Cooldown =>
                {
                    " because its provider is paused after a failed search".to_owned()
                }
                _ => String::new(),
            };
            let when = retry_after_ms.map_or_else(
                || "in a little while".to_owned(),
                |delay| match delay.div_ceil(1_000).max(1) {
                    1 => "in 1 second".to_owned(),
                    seconds => format!("in {seconds} seconds"),
                },
            );
            let mut wire = refusal.to_wire();
            let error = &mut wire["error"];
            error["message"] = json!(format!(
                "The approved search wasn't sent{why}. The approval is kept: call web_search with {} {when} to run it. A new search would ask the person again.",
                json!({"resume_id": resume_id})
            ));
            error["resume_id"] = json!(resume_id);
            error["retryable"] = json!(true);
            error["transmission"] = json!("not_sent");
            if let Some(delay) = retry_after_ms {
                error["retry_after_ms"] = json!(delay);
            }
            return wire;
        }
        let message = match self {
            // Negotiated tool results show the model only the rendered message,
            // not the structured detail. Include the exact runnable argument.
            Self::SpendApprovalPending(detail) => format!("{} Once they allow it, call web_search with {} to run it; nothing runs until you do.",
                self.message(), json!({"resume_id": detail.resume_id})),
            Self::RateLimited { retry_after_ms } => {
                facade::with_retry_delay(self.message(), *retry_after_ms)
            }
            Self::NoProvider { unusable, .. } => {
                let state = match unusable.as_slice() {
                    [] => self.message().to_owned(),
                    [one] => format!("Web search can't use the connected provider yet ({one})."),
                    several => format!(
                        "Web search can't use the connected providers yet ({}).",
                        several.join(", ")
                    ),
                };
                format!(
                    "{state} The person can add one in Alfonso under 'Sign-ins & keys' with an API key for {}. Searching again fails the same way until then.",
                    providers::searchable_titles()
                )
            }
            Self::NoRoute { connected, .. } => format!(
                "AI Model Routing can't choose the connected {} for web search now ({}). After a failure it leaves a provider out for up to an hour, so a later search may work. If it stays like this, the person can update CortexKit with `ck upgrade`, or add another provider in Alfonso under 'Sign-ins & keys' with an API key for {}.",
                if connected.len() == 1 { "provider" } else { "providers" },
                connected.join(", "),
                providers::searchable_titles()
            ),
            // The limit isn't what stopped these two, so nobody says that it was reached.
            Self::SpendLimitReached {
                detail: Some(detail),
            } if detail.limit.reason == Some(cortexkit_role_budget::RefuseReason::Declined) => {
                "The person didn't allow the cost of this search, so it wasn't sent. Don't search for the same thing again unless they ask for it.".to_owned()
            }
            Self::SpendLimitReached {
                detail: Some(detail),
            } if detail.limit.reason
                == Some(cortexkit_role_budget::RefuseReason::TotalsUnsynced) =>
            {
                "The spending of the person's other computers couldn't be checked against a spending limit, so this search wasn't sent.".to_owned()
            }
            Self::WebSearchUnavailable { providers } => unavailable::text(providers, &[]),
            Self::StillPaused { providers, causes } => unavailable::text(providers, causes),
            Self::CodeLookup {
                next_step: Some(next_step),
            } => format!("{} {next_step}", self.message()),
            _ => self.message().to_owned(),
        };
        let mut error = json!({"code": self.code(), "message": message});
        match self {
            Self::Grant(refusal) => error["detail"] = json!(refusal.detail()),
            Self::NoProvider {
                flow: Some(refusal),
                ..
            } => error["detail"] = json!(refusal.detail()),
            Self::RateLimited { retry_after_ms } => error["retry_after_ms"] = json!(retry_after_ms),
            Self::ConsentUnavailable { action } => {
                error["action"] = json!(action);
                error["transmission"] = json!("not_sent");
            }
            Self::BackendUnavailable { backend }
            | Self::BackendQuarantined { backend }
            | Self::RequestRejected { backend } => error["backend"] = json!(backend),
            Self::RoutingUnavailable => error["backend"] = json!("routing"),
            Self::SpendLimitReached { detail } => {
                error["transmission"] = json!("not_sent");
                if let Some(detail) = detail {
                    error["detail"] = json!(detail);
                    if detail.card_id.is_some() {
                        error["retryable"] = json!(true);
                    }
                }
            }
            Self::SpendApprovalPending(detail) => {
                error["detail"] = json!(detail);
                error["retryable"] = json!(true);
                error["transmission"] = json!("not_sent");
            }
            Self::SpendCheckUnavailable
            | Self::SpendCheckTimedOut
            | Self::SpendLimitUnconfirmed
            | Self::SpendingUnsettled => {
                error["retryable"] = json!(true);
                error["transmission"] = json!("not_sent");
            }
            Self::Cancelled => error["transmission"] = json!("not_sent"),
            Self::InvalidQuery { field } => error["field"] = json!(field),
            Self::WebSearchUnavailable { providers }
            | Self::StillPaused { providers, .. }
            | Self::NoConnection { providers, .. }
            | Self::NoRoute { providers, .. } => error["detail"] = json!(providers),
            Self::Governance(_)
            | Self::ApprovalKept { .. }
            | Self::NotGranted
            | Self::NoProvider { flow: None, .. }
            | Self::PolicyBlocked
            | Self::BackendAmbiguous
            | Self::CodeLookup { .. }
            | Self::InvalidArguments
            | Self::ResumeUnavailable
            | Self::PerCallApprovalUnsupported => {}
        }
        json!({"error": error})
    }
}

/// The backend implementing one provider in the name table, or `None` while
/// that provider has no backend yet. This is the one place a provider's
/// backend is registered: [`WebSearchService::production`] builds the module's
/// service from it, so the module needs no change when a provider is added.
/// A registered backend's `name`, `app_key` and `action` must equal its row.
pub fn registered_backend(provider: &providers::ProviderName) -> Option<Arc<dyn WebSearchBackend>> {
    match provider.name {
        "exa" => Some(Arc::new(ExaRestBackend)),
        "tavily" => Some(Arc::new(TavilyRestBackend)),
        "brave" => Some(Arc::new(BraveRestBackend)),
        "deepseek" => Some(Arc::new(DeepSeekRestBackend)),
        "firecrawl" => Some(Arc::new(FirecrawlRestBackend)),
        "jina" => Some(Arc::new(JinaRestBackend)),
        "kagi" => Some(Arc::new(KagiRestBackend)),
        "kimi" => Some(Arc::new(KimiRestBackend)),
        "ollama" => Some(Arc::new(OllamaRestBackend)),
        "parallel" => Some(Arc::new(ParallelRestBackend)),
        "perplexity" => Some(Arc::new(PerplexityRestBackend)),
        "synthetic" => Some(Arc::new(SyntheticRestBackend)),
        "tinyfish" => Some(Arc::new(TinyFishRestBackend)),
        "searxng" => Some(Arc::new(SearxngRestBackend)),
        "zai" => Some(Arc::new(ZaiMcpBackend::default())),
        _ => None,
    }
}

/// Whether a connection with this status can serve a web search. A pending
/// connection was never activated, and a disabled or revoked one was stopped
/// by an operator; every other status (active, degraded, auth-required) stays
/// a candidate, so governance can name a recoverable health condition.
/// Search resolution and the health report's `connection_present` both use
/// this, so the two cannot disagree about which connections exist.
pub fn connection_status_can_search(status: &str) -> bool {
    !matches!(status, "pending" | "disabled" | "revoked")
}

/// A successful search as the tool returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebSearchResponse {
    pub results: Vec<WebSearchResult>,
    pub backend: String,
    pub cached: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargeBasisSource {
    Override,
    Plan,
    Method,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultChargeMetadata {
    pub basis: Option<ChargeBasis>,
    pub source: Option<ChargeBasisSource>,
    pub has_monthly_allowance: bool,
}

/// The long-lived web search state: backends, rate limiter and result cache.
/// One instance serves every caller of the module.
pub struct WebSearchService {
    limiter: RateLimiter,
    cache: ResultCache,
    /// Epoch milliseconds for cache age and recency windows. The rate limiter
    /// has a clock of its own.
    /// `fetched_at` always reads the real clock, since it reports an event.
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    chain_backends: std::collections::BTreeMap<&'static str, Arc<dyn WebSearchBackend>>,
    chain_cooldowns: std::sync::Mutex<std::collections::HashMap<String, i64>>,
    /// Why the cooldown of a connection began. It says something only while
    /// that cooldown lasts.
    chain_pauses: std::sync::Mutex<std::collections::HashMap<String, chain::Pause>>,
    /// Which key the vault last listed for each reference, by the reference's
    /// fingerprint.
    listed_keys: RwLock<BTreeMap<String, chain::ListedKey>>,
    /// Why a provider, by name, couldn't be reached at its last search, and until
    /// when that counts: as long as the cooldown that the failure began.
    chain_problems: std::sync::Mutex<std::collections::HashMap<String, (ConnectProblem, i64)>>,
    /// The route to the routing provider that chooses each search's provider.
    /// Without one, a search that needs a vendor is refused as retryable.
    router: Option<Arc<dyn routing::RoutingPeer>>,
    budget_peer: Option<budget::CatalogBudgetPeer>,
    vault_charge_metadata: RwLock<BTreeMap<String, VaultChargeMetadata>>,
    withdrawal_outage: std::sync::atomic::AtomicBool,
    card_wait_clock: card_wait::WaitClock,
    /// The last `role.describe` answer that served search, with the clock
    /// time until which it is trusted.
    routing_describe: chain::RoutingDescribe,
    route_fact_publisher: Option<Arc<dyn routing::RouteFactPublisher>>,
    /// When plexus last added a route to its routing declaration, on this
    /// service's clock; see [`routing::DECLARATION_GRACE_MS`].
    routes_added_at_ms: std::sync::atomic::AtomicI64,
}

/// What the one `web_search` audit row of a call records: the fields every
/// search row has, plus the walk over the providers.
struct CallAudit {
    federated: Option<federated::SearchAuthorization>,
    budget_attribution: Option<budget::Attribution>,
    search: facade::SearchAudit,
    chain: Option<chain::ChainAudit>,
    started_at: std::time::Instant,
    deadline: std::time::Instant,
    wait_for_spending_card: bool,
    cancellation: Option<Arc<CardWaitCancellation>>,
    defer_handoff: bool,
}

impl WebSearchService {
    pub fn new(backend: Arc<dyn WebSearchBackend>) -> Self {
        let mut service = Self::with_clock(backend, Arc::new(crate::storage::now_ms));
        service.limiter = RateLimiter::default();
        service
    }

    /// A service reading time from `clock`, also for its rate limits, so a test
    /// can hold a minute still while it spends one.
    pub fn with_clock(
        backend: Arc<dyn WebSearchBackend>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            chain_backends: [(backend.name(), backend)].into(),
            chain_cooldowns: Default::default(),
            chain_pauses: Default::default(),
            listed_keys: Default::default(),
            chain_problems: Default::default(),
            router: None,
            budget_peer: None,
            vault_charge_metadata: Default::default(),
            withdrawal_outage: Default::default(),
            card_wait_clock: Default::default(),
            routing_describe: Default::default(),
            route_fact_publisher: None,
            routes_added_at_ms: std::sync::atomic::AtomicI64::new(i64::MIN),
            limiter: RateLimiter::with_clock(clock.clone()),
            cache: ResultCache::default(),
            clock,
        }
    }

    /// A service whose only search backend is Exa over REST; use
    /// [`Self::production`] for every implemented provider.
    pub fn exa() -> Self {
        Self::new(Arc::new(ExaRestBackend))
    }

    /// Choose every search's provider through `router`.
    pub fn with_router(mut self, router: Arc<dyn routing::RoutingPeer>) -> Self {
        self.router = Some(router);
        self
    }

    pub fn with_budget_peer(mut self, peer: budget::CatalogBudgetPeer) -> Self {
        self.budget_peer = Some(peer);
        self
    }

    /// Replace the previous scoped listing, not just the keys still present.
    pub fn replace_vault_charge_metadata(
        &self,
        listed: impl IntoIterator<Item = (String, VaultChargeMetadata)>,
    ) {
        let by_fingerprint = listed
            .into_iter()
            .map(|(id, metadata)| {
                (
                    ConnectionCredentialBinding::Reference(id).fingerprint(),
                    metadata,
                )
            })
            .collect();
        *self
            .vault_charge_metadata
            .write()
            .unwrap_or_else(|error| error.into_inner()) = by_fingerprint;
    }

    /// Take over which search keys the vault lists: the reference, the key's incarnation and
    /// its version. A pause that was about the key ends when the person replaces that key.
    pub fn note_listed_keys(&self, listed: impl IntoIterator<Item = (String, String, u64)>) {
        let by_fingerprint = listed
            .into_iter()
            .map(|(id, incarnation, version)| {
                (
                    ConnectionCredentialBinding::Reference(id).fingerprint(),
                    (incarnation, version),
                )
            })
            .collect();
        *self
            .listed_keys
            .write()
            .unwrap_or_else(|error| error.into_inner()) = by_fingerprint;
    }

    fn charge_basis(&self, credential_fingerprint: &str) -> ChargeBasis {
        // The vault omits an unknown basis. Treat it and keys outside the
        // active auto-search listing as pay-per-use.
        self.vault_charge_metadata
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(credential_fingerprint)
            .and_then(|metadata| metadata.basis)
            .unwrap_or_default()
    }

    /// Enable durable reports only when a body-capable drainer is installed.
    pub fn with_route_fact_publisher(
        mut self,
        publisher: Arc<dyn routing::RouteFactPublisher>,
    ) -> Self {
        self.route_fact_publisher = Some(publisher);
        self
    }

    pub async fn drain_route_facts(
        &self,
        store: &Arc<PlexusStore>,
        limit: usize,
    ) -> Result<usize, String> {
        match self.route_fact_publisher.as_deref() {
            Some(publisher) => routing::drain_route_facts(store, publisher, limit).await,
            None => Ok(0),
        }
    }

    /// Whether this service has a route to routing at all. Without one, as in
    /// a test that runs without a daemon, no search that needs a vendor can run.
    pub fn has_router(&self) -> bool {
        self.router.is_some()
    }

    /// The routing route's last look for a routing provider, if it looked.
    pub fn routing_discovery(&self) -> Option<routing::Discovery> {
        self.router.as_ref()?.last_discovery()
    }

    /// Record that plexus just added a route to its routing declaration. For
    /// [`routing::DECLARATION_GRACE_MS`] after this, a `no_route` answer is
    /// treated as routing not having read the new declaration yet.
    pub fn note_routes_added(&self) {
        self.routes_added_at_ms
            .store((self.clock)(), std::sync::atomic::Ordering::Release);
    }

    /// When [`Self::note_routes_added`] was last called, on this service's
    /// clock; `None` if never.
    #[cfg(any(test, feature = "test-support"))]
    pub fn routes_added_at_for_test(&self) -> Option<i64> {
        let at = self
            .routes_added_at_ms
            .load(std::sync::atomic::Ordering::Acquire);
        (at != i64::MIN).then_some(at)
    }

    /// The service the module runs: every backend [`registered_backend`]
    /// implements. It searches only once a router is set with
    /// [`Self::with_router`].
    pub fn production() -> Self {
        providers::PROVIDER_NAMES
            .iter()
            .filter_map(registered_backend)
            .fold(Self::exa(), Self::with_chain_backend)
    }

    /// The names of the providers a search can dispatch to, in name order.
    pub fn chain_backend_names(&self) -> Vec<&'static str> {
        self.chain_backends.keys().copied().collect()
    }

    /// The service's clock in epoch milliseconds: the time it counts monthly
    /// allowances and cooldowns against.
    pub fn now_ms(&self) -> i64 {
        (self.clock)()
    }

    /// Free the cached results that are too old to be served.
    pub fn drop_expired_results(&self) {
        self.cache.drop_expired((self.clock)());
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cached_searches_for_test(&self) -> usize {
        self.cache.len()
    }

    /// How long searches still skip `connection_id` after a failure
    /// cooled it down, in milliseconds; 0 when it is not cooling. Cooldowns
    /// live only in this process, so a restarted module reports 0.
    pub fn cooldown_remaining_ms(&self, connection_id: &str) -> u64 {
        let now = (self.clock)();
        self.paused_until(connection_id, now).map_or(0, |until| {
            u64::try_from(until.saturating_sub(now)).unwrap_or(0)
        })
    }

    /// Run one search for `caller` with the tool's closed argument schema.
    pub fn search<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        caller: &str,
        arguments: &Map<String, Value>,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        self.search_scoped(engine, caller, arguments, None, None, None)
    }

    /// [`Self::search`] for a caller whose route was bound under a daemon
    /// scope. The scope's agent is attribution and part of the rate key only:
    /// search is not an action taken as the agent, so a delegating scope adds
    /// no agent-grant requirement.
    ///
    /// `relay_origin` is the call a relayed search came from. It is written on
    /// every audit row the search makes, for attribution only.
    pub fn search_scoped<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        caller: &str,
        arguments: &Map<String, Value>,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
        budget_attribution: Option<&budget::Attribution>,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        self.search_call(
            engine,
            arguments,
            SearchCall {
                started_at: None,
                principal: caller,
                scope,
                relay_origin,
                federated: None,
                federated_wait: None,
                budget_attribution,
                deadline: std::time::Instant::now()
                    + std::time::Duration::from_millis(WEB_SEARCH_REPLY_MAX_MS),
                wait_for_spending_card: false,
                cancellation: None,
                defer_handoff: false,
            },
            |_| {},
        )
    }

    pub fn search_federated<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        caller: &crate::federated::FederatedCaller,
        arguments: &Map<String, Value>,
        scope: Option<&CallScope>,
        relay_origin: Option<&RelayOrigin>,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        self.search_federated_held(engine, caller, arguments, scope, relay_origin, None, None)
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
        wait: Option<(bool, std::time::Instant)>,
        budget_attribution: Option<&budget::Attribution>,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        self.search_call(
            engine,
            arguments,
            SearchCall {
                started_at: None,
                principal: "reserved:callosum",
                scope,
                relay_origin,
                federated: Some(caller),
                federated_wait: wait,
                budget_attribution,
                deadline: std::time::Instant::now()
                    + std::time::Duration::from_millis(WEB_SEARCH_REPLY_MAX_MS),
                wait_for_spending_card: false,
                cancellation: None,
                defer_handoff: false,
            },
            |_| {},
        )
    }

    /// `on_resume` is called only after this stamped caller claims the row;
    /// the module uses it to record the reviewed query in Chat Views.
    pub fn search_call<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        arguments: &Map<String, Value>,
        call: SearchCall<'_>,
        on_resume: impl FnOnce(&WebSearchQuery),
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        let started_at = call
            .started_at
            .unwrap_or_else(|| self.card_wait_clock.now());
        let now_ms = (self.clock)();
        let federated = call
            .federated
            .map(|caller| {
                let mut authority =
                    federated::SearchAuthorization::new(caller, facade::SearchTool::Web, arguments)
                        .map_err(|denial| WebSearchRefusal::Governance(Box::new(denial)))?;
                authority.wait = call.consent_deadline();
                Ok(authority)
            })
            .transpose()?;
        let mut audit = CallAudit {
            federated,
            budget_attribution: call.budget_attribution.cloned(),
            search: facade::SearchAudit::new(
                facade::SearchTool::Web,
                call.principal,
                None,
                call.scope,
                call.relay_origin,
            ),
            chain: None,
            started_at,
            deadline: call.deadline,
            wait_for_spending_card: call.wait_for_spending_card,
            cancellation: call.cancellation,
            defer_handoff: call.defer_handoff,
        };
        let outcome = self.run(engine, arguments, now_ms, &mut audit, on_resume);
        let recorded = self.write_audit(engine.store(), &audit, &outcome);
        match outcome {
            // A cache hit writes no engine rows, so its search row is the only
            // record that the governed read happened. Served without it, the
            // read would leave no audit trail, so it is withheld. No vendor
            // request was sent; the rate-limit charge for the call stands. A
            // retry once the store recovers can serve the same entry, if it
            // passes the checks and the rate limit again. A dispatched search
            // keeps the engine's own rows as its record and is still returned.
            Ok(response) if response.cached && recorded.is_err() => {
                tracing::error!(
                    target: "search",
                    caller = %audit.search.caller,
                    connection_id = audit.search.connection_id,
                    "web_search cache hit withheld: its audit row could not be written"
                );
                Err(WebSearchRefusal::BackendUnavailable {
                    backend: response.backend,
                })
            }
            outcome => outcome,
        }
    }

    fn run<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        arguments: &Map<String, Value>,
        now_ms: i64,
        audit: &mut CallAudit,
        on_resume: impl FnOnce(&WebSearchQuery),
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        let agent = resolve_call_agent(audit.search.scope.as_ref());
        audit.search.agent_id = if audit.federated.is_some() {
            None
        } else {
            agent.attributed.clone()
        };

        if let Some(resume_id) = arguments.get("resume_id") {
            let resume_id = resume_id
                .as_str()
                .filter(|id| cortexkit_role_budget::is_wire_id(id));
            return match (arguments.len(), resume_id) {
                (1, Some(resume_id)) => self.resume_search(engine, audit, resume_id, on_resume),
                _ => Err(WebSearchRefusal::InvalidArguments),
            };
        }
        if !arguments.contains_key("query") {
            return Err(WebSearchRefusal::InvalidArguments);
        }

        let query = WebSearchQuery::parse(arguments)?;
        audit.search.record_query(&query.query);
        audit.search.record_filters(query.audited_filters());

        // Refuse before charging quota or reading old cached source-search results.
        if code_lookup::classify(&query).is_some() {
            return Err(WebSearchRefusal::CodeLookup {
                next_step: code_lookup::next_step(&query.query),
            });
        }

        self.run_chain(engine, &query, now_ms, audit)
    }

    pub fn grant_target(caller: &str) -> crate::grant_refusal::GrantTarget {
        crate::grant_refusal::GrantTarget::new(
            crate::grant_refusal::Layer::Module,
            caller,
            "web_search",
            None,
            "search",
        )
    }

    /// Whether a search by `caller`, made from a flow, could pass: read the
    /// same candidates, connections and policy as a search, without rate
    /// charging, cache mutation, reservations, approval requests or vendor
    /// contact. Any provider whose connection the policy allows answers
    /// `allow`; otherwise the first provider that resolves a connection gives
    /// its policy's effect. With none resolving, the first provider's refusal
    /// is returned, a grant refusal naming the module-wide web search target.
    pub fn would_ask(
        &self,
        store: &PlexusStore,
        caller: &str,
    ) -> Result<&'static str, WebSearchRefusal> {
        let now = (self.clock)();
        let mut first = None;
        for provider in self.search_candidates() {
            let effect = self
                .resolve_provider(store, caller, now, true, false, provider)
                .and_then(|(connection, action)| {
                    facade::policy_effect(store, facade::SearchTool::Web, &connection, &action, now)
                        .map_err(|denial| Self::refusal_from(provider.name, denial))
                });
            if effect == Ok("allow") {
                return effect;
            }
            match (&first, &effect) {
                (None, _) | (Some(Err(_)), Ok(_)) => first = Some(effect),
                _ => {}
            }
        }
        first
            .unwrap_or(Err(WebSearchRefusal::NotGranted))
            .map_err(|refusal| Self::module_grant_refusal(refusal, caller))
    }

    /// Map a governance denial met in `authorize` onto the tool's closed
    /// refusal set. A grant refusal names `caller` as the grantee, the same
    /// target the pre-flight grant check reports, so the operator is told to
    /// grant the module that actually asked.
    fn refusal_for_denial(provider: &str, caller: &str, denial: &Denial) -> WebSearchRefusal {
        Self::refusal_from(
            provider,
            facade::denial_for(denial, Self::grant_target(caller)),
        )
    }

    /// Name a shared search denial, met at `provider`, in web_search's refusal
    /// set.
    fn refusal_from(provider: &str, denial: facade::SearchDenial) -> WebSearchRefusal {
        use facade::SearchDenial;
        match denial {
            SearchDenial::NotGranted => WebSearchRefusal::NotGranted,
            SearchDenial::Blocked => WebSearchRefusal::PolicyBlocked,
            SearchDenial::Grant(refusal) => WebSearchRefusal::Grant(refusal),
            SearchDenial::Ambiguous => WebSearchRefusal::BackendAmbiguous,
            SearchDenial::AskFirst => WebSearchRefusal::PerCallApprovalUnsupported,
            SearchDenial::Quarantined => WebSearchRefusal::BackendQuarantined {
                backend: provider.to_string(),
            },
            SearchDenial::Throttled { retry_after_ms } => {
                WebSearchRefusal::RateLimited { retry_after_ms }
            }
            SearchDenial::ConsentUnavailable { action } => {
                WebSearchRefusal::ConsentUnavailable { action }
            }
            SearchDenial::ConnectionUnusable
            | SearchDenial::NoConnection(_)
            | SearchDenial::Unavailable => WebSearchRefusal::BackendUnavailable {
                backend: provider.to_string(),
            },
        }
    }

    fn write_audit(
        &self,
        store: &PlexusStore,
        audit: &CallAudit,
        outcome: &Result<WebSearchResponse, WebSearchRefusal>,
    ) -> Result<(), cortexkit_store::StoreError> {
        let row = match outcome {
            Ok(response) if response.cached => facade::RowOutcome {
                decision: "allow",
                reason_code: "web_search_cache_hit".to_string(),
                outcome: "cached",
                response_class: Some("cached"),
                result_count: Some(response.results.len() as i64),
            },
            Ok(response) => facade::RowOutcome {
                decision: "allow",
                reason_code: "web_search_dispatched".to_string(),
                outcome: "completed",
                response_class: Some("vendor"),
                result_count: Some(response.results.len() as i64),
            },
            Err(refusal) => audit.search.refused(refusal.code()),
        };
        // A search refused before a provider was chosen names no app: nobody was
        // asked, and the person may not even have connected one.
        let attempted = audit.chain.as_ref().and_then(|chain| chain.attempted);
        let app_key = attempted.map(|provider| provider.app_key.to_string());
        let action = attempted.map(|provider| provider.action.to_string());
        let summary = audit.search.summary(match &audit.chain {
            None => Map::new(),
            Some(chain) => Map::from_iter([
                ("served_by".to_string(), json!(chain.served_by)),
                ("skipped".to_string(), json!(chain.skipped)),
            ]),
        });
        // DELIBERATE EXCEPTION to the hash-only argument policy: every other
        // audit row records arguments only as hashes, but a web search is
        // unreviewable without the words searched for. The search terms are
        // recorded as text, with every word shaped like a known credential
        // format removed (the summary says when one was), for the journal's
        // normal retention window (30 days by default), and age out with the
        // row.
        audit.search.append(store, app_key, action, summary, row)
    }
}

#[cfg(test)]
mod refusal_parity_tests;
#[cfg(test)]
mod tests;
