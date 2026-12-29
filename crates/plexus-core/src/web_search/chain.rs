//! Provider admission for every web search: plexus finds the providers that
//! could serve, routing chooses one, and plexus dispatches it.

use super::card_wait::{ReviewedDispatch, StoredSearch};
use super::routing::{self, RouteRef, RoutingPeer};
use super::*;
use crate::clock::is_due;
use crate::governance::{DispatchOutcome, Reservation};
use crate::storage::web_search_store::{
    WebSearchAllowanceAdmission, WebSearchAllowanceReservation,
};
use crate::transport::TransmissionState;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

mod outcome;
mod spend_wait;

/// Admission budget measured from entry into the ordered provider walk.
pub const WEB_SEARCH_CHAIN_DEADLINE: Duration = Duration::from_secs(120);
/// One vault read (30 s), vendor request (30 s), and maximum throttle wait (5 s).
pub const WEB_SEARCH_ATTEMPT_BOUND: Duration = Duration::from_secs(65);
const DESCRIBE_RETRY_MS: i64 = 5_000;

/// The vault's id for a stored key (its incarnation) and the version of its value. Storing a key
/// anew changes the first, replacing it in place the second.
pub(super) type ListedKey = (String, u64);

/// The key that an attempt was made with, as the vault listed it before the attempt.
#[derive(Clone)]
pub(super) struct UsedKey {
    fingerprint: String,
    listed: Option<ListedKey>,
}

/// Why a connection is paused.
pub(super) struct Pause {
    reason: SkipReason,
    key: UsedKey,
}

/// Whether the pause of a connection that ends at `until` is over.
pub(super) fn cooldown_over(until: i64, now: i64) -> bool {
    is_due(until, outcome::LONGEST_COOLDOWN_MS as i64, now)
}

#[derive(Default)]
pub(super) struct RoutingDescribe {
    state: Mutex<DescribeState>,
    ready: Condvar,
}

#[derive(Default)]
struct DescribeState {
    cached: Option<(i64, routing::DescribeFacts)>,
    failed: Option<(i64, String)>,
    refreshing: bool,
}

struct DescribeRefresh<'a>(&'a RoutingDescribe);

impl Drop for DescribeRefresh<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|err| err.into_inner());
        state.refreshing = false;
        self.0.ready.notify_all();
    }
}

/// The closed vocabulary shared by chain refusals and skip auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    Capability,
    NotGranted,
    Ambiguous,
    Policy,
    Quarantined,
    ConnectionUnusable,
    Cooldown,
    Allowance,
    /// The limit that the person set for this provider's key is reached.
    SpendLimit,
    RateLimited,
    Deadline,
    Quota,
    Throttled,
    Credential,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderSkip {
    pub provider: String,
    pub reason: SkipReason,
}

#[derive(Clone, Copy)]
pub(super) struct BackendIdentity {
    pub app_key: &'static str,
    pub action: &'static str,
}

/// One provider's reserved monthly allowance count while its attempt is in
/// progress. Dropping it hands the count back, so every early exit between
/// reservation and transmission (a rate-limit refusal, an authorize denial, an
/// unreadable limits row) releases it without a separate call at each exit.
/// `keep` settles a request that may have reached the vendor. The count was
/// committed by the reserving transaction, so a process that dies before
/// settling keeps it.
struct AllowanceHold<'a> {
    store: &'a PlexusStore,
    reservation: Option<WebSearchAllowanceReservation>,
}

struct MeteredSearch<'a> {
    backend: &'a dyn WebSearchBackend,
    budget: Option<&'a budget::CatalogBudgetPeer>,
    route: &'a RouteRef,
    prices_results: bool,
    occurred_at_ms: i64,
    attribution: Option<&'a budget::Attribution>,
    budget_request_id: Option<&'a str>,
}

fn reports_search_usage(store: &PlexusStore, reservation: &Reservation) -> bool {
    reservation.uses_credential()
        && !store
            .manifest_takes_instance_url(&reservation.app_key)
            .unwrap_or(false)
}

/// The vault's name of the key that will pay for this search. `None` if the
/// connection got another key since the search was authorized; the recheck before
/// sending refuses that search.
fn paying_key(store: &PlexusStore, reservation: &Reservation) -> Option<String> {
    let binding = store
        .connection_credential_binding(&reservation.principal, &reservation.connection_id)
        .ok()??;
    let ConnectionCredentialBinding::Reference(id) = &binding;
    (binding.fingerprint() == reservation.credential_fingerprint).then(|| id.clone())
}

fn dispatch_with_usage<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
    engine: &GovernanceEngine<C, T>,
    reservation: &Reservation,
    metering: MeteredSearch<'_>,
) -> DispatchOutcome {
    engine.dispatch_metered_search(reservation, &|response| {
        // The Tracker may have appeared or disappeared during vendor dispatch.
        if metering
            .budget
            .is_some_and(|budget| budget.tracker_absent())
        {
            return None;
        }
        // Count what the vendor returned before filtering or capping results.
        let results =
            if response.transmission == TransmissionState::Sent && response.error_code.is_none() {
                response
                    .response
                    .as_ref()
                    .filter(|body| body.get("isError").and_then(Value::as_bool) != Some(true))
                    .and_then(|body| metering.backend.raw_result_count(body))
            } else {
                None
            };
        Some(
            crate::usage::Report::request(
                &reservation.request_id,
                &metering.route.provider,
                &metering.route.model,
                metering.occurred_at_ms,
                metering.attribution,
            )
            .with_budget_request(metering.budget_request_id)
            .with_result_count(results, metering.prices_results),
        )
    })
}

impl AllowanceHold<'_> {
    /// Settle the count as spent: the request was sent, or may have been.
    fn keep(mut self) {
        self.reservation = None;
    }
}

impl Drop for AllowanceHold<'_> {
    fn drop(&mut self) {
        // A panic may have unwound out of a dispatch whose request already
        // left, so an unknown attempt keeps its count, as a crash would.
        if std::thread::panicking() {
            return;
        }
        if let Some(reservation) = self.reservation.take() {
            if let Err(error) = self.store.release_web_search_allowance(reservation) {
                tracing::error!(
                    target: "search",
                    %error,
                    "web_search allowance release failed"
                );
            }
        }
    }
}

/// What a chain cache entry records about the instance a connection searches:
/// the SHA-256 hex digest of its normalized instance address, or `None` for a
/// provider with one fixed vendor endpoint. Normalizing (the URL parser's
/// lower-cased scheme and host, default port dropped, no fragment, no
/// trailing slash) lets two spellings of one instance share entries.
///
/// `Err` means the connection's results must be neither stored nor served
/// from the cache: the address does not parse, or a SearXNG connection has
/// none, so its instance cannot be told apart from any other.
fn instance_digest(
    provider: &str,
    backend: &dyn WebSearchBackend,
    connection: &ConnectionRecord,
) -> Result<Option<String>, ()> {
    match backend.instance_url(connection) {
        Some(address) => {
            let mut url = reqwest::Url::parse(&address).map_err(|_| ())?;
            url.set_fragment(None);
            let normalized = url.as_str().trim_end_matches('/');
            Ok(Some(crate::jcs::sha256_hex(normalized.as_bytes())))
        }
        None if provider == "searxng" => Err(()),
        None => Ok(None),
    }
}

#[derive(Default)]
pub(super) struct ChainAudit {
    pub attempted: Option<BackendIdentity>,
    pub served_by: Option<String>,
    pub skipped: Vec<ProviderSkip>,
}

impl SkipReason {
    fn for_refusal(refusal: &WebSearchRefusal) -> Self {
        match refusal {
            WebSearchRefusal::NotGranted | WebSearchRefusal::Grant(_) => Self::NotGranted,
            WebSearchRefusal::BackendAmbiguous => Self::Ambiguous,
            WebSearchRefusal::PerCallApprovalUnsupported | WebSearchRefusal::PolicyBlocked => {
                Self::Policy
            }
            WebSearchRefusal::BackendQuarantined { .. } => Self::Quarantined,
            _ => Self::Unavailable,
        }
    }
}

impl WebSearchService {
    /// Register an implemented backend for routed searches. A name alone never
    /// enables dispatch.
    pub fn with_chain_backend(mut self, backend: Arc<dyn WebSearchBackend>) -> Self {
        self.chain_backends.insert(backend.name(), backend);
        self
    }

    fn chain_checks(
        &self,
        store: &PlexusStore,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        now_ms: i64,
    ) -> Result<(), SkipReason> {
        self.standing_checks(store, connection, action, now_ms)?;
        // Cooldown is connection-local. A provider's other account stays usable.
        if self
            .paused_until(&connection.connection_id, now_ms)
            .is_some()
        {
            return Err(SkipReason::Cooldown);
        }
        Ok(())
    }

    /// When the pause of this connection ends, if it is paused. A refused key and a used-up plan
    /// belong to one key, so such a pause is over once the person has replaced it.
    pub(super) fn paused_until(&self, connection_id: &str, now: i64) -> Option<i64> {
        let until = self
            .chain_cooldowns
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(connection_id)
            .copied()
            .filter(|until| !cooldown_over(*until, now))?;
        let replaced = self
            .chain_pauses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(connection_id)
            .is_some_and(|pause| {
                matches!(pause.reason, SkipReason::Credential | SkipReason::Quota)
                    && self.used_key(&pause.key.fingerprint).listed != pause.key.listed
            });
        (!replaced).then_some(until)
    }

    /// The key behind a reference as the vault lists it now. Read it before the attempt: when the
    /// person replaces the key meanwhile, the pause is then about the earlier one.
    fn used_key(&self, fingerprint: &str) -> UsedKey {
        UsedKey {
            fingerprint: fingerprint.to_owned(),
            listed: self
                .listed_keys
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .get(fingerprint)
                .cloned(),
        }
    }

    /// Skip this connection for a while after a failure. A longer pause that
    /// already runs stays, with its reason.
    fn pause(&self, connection_id: &str, reason: SkipReason, cooldown_ms: u64, key: UsedKey) {
        let now = (self.clock)();
        let until = now.saturating_add(cooldown_ms as i64);
        if self
            .paused_until(connection_id, now)
            .is_some_and(|running| until < running)
        {
            return;
        }
        self.chain_cooldowns
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(connection_id.to_owned(), until);
        self.chain_pauses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(connection_id.to_owned(), Pause { reason, key });
    }

    /// For a connection skipped with `reason`: why it is paused, if it is and the
    /// person can do something about it.
    fn cause_of_pause(
        &self,
        provider: &str,
        connection_id: &str,
        reason: SkipReason,
    ) -> Option<ProviderSkip> {
        if reason != SkipReason::Cooldown {
            return None;
        }
        self.chain_pauses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(connection_id)
            .map(|pause| pause.reason)
            .filter(|reason| unavailable::person_can_act(*reason))
            .map(|reason| ProviderSkip {
                provider: provider.to_owned(),
                reason,
            })
    }

    /// Checks 3-5: connection health, action status, then policy and per-call
    /// approval, in the order governance itself checks them. A cache hit must
    /// pass these too; cooldown, the monthly allowance and the deadline only
    /// govern contacting the vendor, so they are kept apart. (The rate limiter
    /// is separate: an eligible cache hit is still charged against it.)
    fn standing_checks(
        &self,
        store: &PlexusStore,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        now_ms: i64,
    ) -> Result<(), SkipReason> {
        // These durable refusals precede transient admission: a durable
        // refusal must not be hidden by cooldown or quota exhaustion.
        facade::standing_checks(store, facade::SearchTool::Web, connection, action, now_ms).map_err(
            |denial| match denial {
                facade::SearchDenial::ConnectionUnusable
                    if crate::storage::web_search_auto::search_key_refused(connection) =>
                {
                    SkipReason::Credential
                }
                facade::SearchDenial::ConnectionUnusable => SkipReason::ConnectionUnusable,
                facade::SearchDenial::Quarantined => SkipReason::Quarantined,
                facade::SearchDenial::AskFirst | facade::SearchDenial::Blocked => {
                    SkipReason::Policy
                }
                _ => SkipReason::Unavailable,
            },
        )
    }

    /// Serve a search from the cache, or return `None` for a miss. Cache hits
    /// need no routing: they are tried before any select, send no select and
    /// no report, and still answer while routing is unreachable.
    ///
    /// The entry was served by one provider, and a hit is used only if this
    /// caller could be served by that same provider now: the caller resolves
    /// exactly one connection for it, that connection passes policy, action
    /// status and health and the cached-read policy, and for a per-connection
    /// instance the instance matches. Cooldown and allowance limit vendor
    /// contact, not cached reads, so they do not block a hit, and a hit counts
    /// no allowance.
    ///
    /// The provider's rate buckets are charged last, only once every other
    /// condition passed. A failed condition or a rate refusal is a miss, and
    /// the walk that follows charges each provider at most once, so a miss
    /// costs no more than if the cache had held nothing.
    fn chain_cache_hit(
        &self,
        store: &PlexusStore,
        key: &CacheKey,
        caller_key: &CallerKey,
        is_flow: bool,
        now_ms: i64,
        audit: &mut CallAudit,
    ) -> Option<WebSearchResponse> {
        let entry = self.cache.get_served(key, now_ms)?;
        let name = entry.served.provider.as_str();
        let provider = providers::provider_named(name)?;
        let backend = self.chain_backends.get(provider.name)?;
        let identity = BackendIdentity {
            app_key: provider.app_key,
            action: provider.action,
        };
        let (connection, action) = self
            .resolve_provider(
                store,
                &audit.search.caller,
                now_ms,
                is_flow,
                false,
                provider,
            )
            .ok()?;
        // Policy must allow the search outright: a cache hit never parks an
        // approval request, so ask_first refuses here like block does.
        self.standing_checks(store, &connection, &action, now_ms)
            .ok()?;
        let instance = instance_digest(provider.name, backend.as_ref(), &connection).ok()?;
        if instance != entry.served.instance_digest {
            return None;
        }
        // Every other hit condition has passed: only now spend the caller's
        // and the provider's rate tokens. A refusal takes no tokens.
        let limits = store
            .web_search_limits(name)
            .ok()?
            .unwrap_or_else(default_limits);
        self.limiter.acquire(name, caller_key, limits).ok()?;
        audit.search.resolved(&connection, &action);
        let chain = audit.chain.get_or_insert_with(ChainAudit::default);
        chain.attempted = Some(identity);
        chain.served_by = Some(name.to_string());
        Some(WebSearchResponse {
            results: entry.results,
            backend: name.to_string(),
            cached: true,
        })
    }

    /// The routing facts for this search: a cached `role.describe` answer, or
    /// a fresh one. `Err` carries an operator-log reason.
    fn routing_facts(
        &self,
        peer: &dyn RoutingPeer,
        timeout: Duration,
    ) -> Result<routing::DescribeFacts, String> {
        let deadline = Instant::now() + timeout;
        let describe = &self.routing_describe;
        let mut state = describe.state.lock().unwrap_or_else(|err| err.into_inner());
        let (remaining, stale) = loop {
            let now = (self.clock)();
            let stale = state.cached.map(|(_, facts)| facts);
            if let Some((_, facts)) = state
                .cached
                .filter(|(until, _)| !is_due(*until, routing::DESCRIBE_TTL_MS, now))
            {
                return Ok(facts);
            }
            if let Some((_, why)) = state
                .failed
                .as_ref()
                .filter(|(until, _)| !is_due(*until, DESCRIBE_RETRY_MS, now))
            {
                return stale.ok_or_else(|| why.clone());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return stale.ok_or_else(|| "timed out waiting for routing description".into());
            }
            if !state.refreshing {
                state.refreshing = true;
                break (remaining, stale);
            }
            if let Some(facts) = stale {
                return Ok(facts);
            }
            (state, _) = describe
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(|err| err.into_inner());
        };
        drop(state);
        let _refresh = DescribeRefresh(describe);
        let reply = peer.call("role.describe", json!({}), None, remaining);
        let reachable = !matches!(reply, Err(routing::RoutingCallError::Unreachable(_)));
        let result = routing::read_describe_reply(reply);
        let now = (self.clock)();
        let mut state = describe.state.lock().unwrap_or_else(|err| err.into_inner());
        match result {
            Ok(facts) => {
                state.cached = Some((now.saturating_add(routing::DESCRIBE_TTL_MS), facts));
                state.failed = None;
                Ok(facts)
            }
            Err(why) => {
                if reachable {
                    state.cached = None;
                }
                state.failed = Some((now.saturating_add(DESCRIBE_RETRY_MS), why.clone()));
                stale.filter(|_| !reachable).ok_or(why)
            }
        }
    }

    fn expire_routing_facts(&self) {
        let mut state = self
            .routing_describe
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((until, _)) = state.cached.as_mut() {
            *until = i64::MIN;
        }
    }

    /// Tell routing how one attempt that reached (or may have reached) the
    /// vendor ended. Searches never wait for a stream publish.
    fn report_attempt(
        &self,
        store: &PlexusStore,
        peer: &dyn RoutingPeer,
        decision_id: &str,
        status: routing::AttemptStatus,
        facts: routing::DescribeFacts,
        scope: Option<&crate::scope::CallScope>,
    ) {
        let params = routing::report_params(decision_id, status, facts.attempt_outcomes);
        // A crash after dispatch audit but before this insert can lose one report, as today's call can.
        let queued = self.route_fact_publisher.is_some()
            && routing::route_report_message_id(&params).is_some_and(|msg_id| {
                match store.enqueue_route_fact(&msg_id, &params, crate::storage::now_ms()) {
                    Ok(queued) => queued,
                    Err(error) => {
                        tracing::warn!(
                            target: "search",
                            %decision_id,
                            %error,
                            "route fact enqueue failed"
                        );
                        false
                    }
                }
            });
        if queued && routing::routing_advertises_route_fact_stream(facts) {
            return;
        }
        if let Err(error) = peer.call(
            "route.report",
            params,
            scope,
            routing::ROUTING_REPORT_TIMEOUT,
        ) {
            tracing::warn!(
                target: "search",
                %decision_id,
                ?error,
                "web_search route.report failed"
            );
        }
    }

    /// A search that needs a vendor: work out which providers could serve it
    /// now, let routing choose among them, dispatch the chosen provider and
    /// report how the attempt ended. A failed attempt is followed by a new
    /// select without that route, at most once per eligible route.
    pub(super) fn run_chain<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        query: &WebSearchQuery,
        now_ms: i64,
        audit: &mut CallAudit,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        audit.chain = Some(ChainAudit::default());
        let is_flow = audit
            .search
            .scope
            .as_ref()
            .is_some_and(|scope| scope.flow_id.is_some());
        let caller_key = if let Some(authority) = &audit.federated {
            authority
                .caller_key()
                .map_err(|denial| WebSearchRefusal::Governance(Box::new(denial)))?
        } else {
            CallerKey {
                principal: audit.search.caller.clone(),
                agent_id: audit.search.agent_id.clone(),
            }
        };
        let cache_key = CacheKey::new(cache::CHAIN_CACHE_BACKEND, query);
        if let Some(hit) = audit
            .federated
            .is_none()
            .then(|| {
                self.chain_cache_hit(
                    engine.store(),
                    &cache_key,
                    &caller_key,
                    is_flow,
                    now_ms,
                    audit,
                )
            })
            .flatten()
        {
            return Ok(hit);
        }
        let mut deadline_at_ms =
            (self.clock)().saturating_add(WEB_SEARCH_CHAIN_DEADLINE.as_millis() as i64);
        // Owned, so the walk can update the audit record while it holds the name.
        let caller = &audit.search.caller.clone();
        let mut all_not_granted = true;
        let mut first_grant_refusal = None;
        let mut retry_after = None::<u64>;
        let mut request_rejected = false;
        let mut causes = Vec::new();
        let mut federated_gate_refusal = None;
        let mut federated_consent_refusal = None;

        // Which providers could serve this search right now, using only checks
        // that contact nobody: capability, the caller's grant, connection and
        // action status, policy, this process's cooldowns and any monthly
        // allowance the operator set. Only these are offered to routing.
        let mut eligible = Vec::<Candidate>::new();
        for (position, provider) in self.search_candidates().into_iter().enumerate() {
            let name = provider.name;
            let identity = BackendIdentity {
                app_key: provider.app_key,
                action: provider.action,
            };
            let backend = self.chain_backends.get(provider.name);
            // Prepare capability first, but always resolve the caller's grant too.
            // A query that cannot fit a provider still contributes its grant
            // result when deciding whether every provider lacks permission.
            let prepared = backend.map(|backend| backend.prepare(query, now_ms));
            let resolved = self.resolve_provider(
                engine.store(),
                caller,
                now_ms,
                is_flow,
                audit.federated.is_some(),
                provider,
            );
            let not_granted = matches!(
                &resolved,
                Err(WebSearchRefusal::NotGranted | WebSearchRefusal::Grant(_))
            );
            all_not_granted &= not_granted;
            if position == 0 && not_granted {
                first_grant_refusal = resolved.as_ref().err().cloned();
            }
            let checked = (|| {
                let prepared = match prepared {
                    Some(Ok(prepared)) => Some(prepared),
                    Some(Err(_)) => return Err(SkipReason::Capability),
                    None => None,
                };
                let (connection, action) =
                    resolved.map_err(|refusal| SkipReason::for_refusal(&refusal))?;
                // Active catalog rows carry the approved pin; refresh quarantines
                // schema drift. Quarantined observations must never steer adapters.
                let prepared = if action.status == "active" {
                    match (backend, prepared) {
                        (Some(backend), Some(prepared)) => Some(
                            backend
                                .prepare_reviewed(
                                    prepared,
                                    Some(&action.schema),
                                    &connection.connection_id,
                                )
                                .map_err(|_| SkipReason::Capability)?,
                        ),
                        (_, prepared) => prepared,
                    }
                } else {
                    prepared
                };
                // A federated search meets its dispatch gates and consent
                // first, and the standing checks and cooldown after them, once
                // routing chose the provider, so a gate's own refusal or
                // consent request is what the caller sees.
                if audit.federated.is_none() {
                    if let Err(reason) =
                        self.chain_checks(engine.store(), &connection, &action, now_ms)
                    {
                        causes.extend(self.cause_of_pause(name, &connection.connection_id, reason));
                        return Err(reason);
                    }
                }
                let (Some(backend), Some(prepared), Some(route)) =
                    (backend, prepared, route_of(name))
                else {
                    return Err(SkipReason::Unavailable);
                };
                // A monthly limit caps this provider's searches, not their price.
                // The count is reserved in a transaction just before dispatch.
                match engine.store().web_search_allowance(name) {
                    Ok(None) => (),
                    Ok(Some(allowance)) => {
                        let used = engine
                            .store()
                            .web_search_allowance_used(name, &connection.principal, (self.clock)())
                            .map_err(|error| {
                                tracing::error!(
                                    target: "search",
                                    provider = %name,
                                    %error,
                                    "web_search allowance unreadable"
                                );
                                SkipReason::Unavailable
                            })?;
                        if used >= allowance {
                            return Err(SkipReason::Allowance);
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            target: "search",
                            provider = %name,
                            %error,
                            "web_search allowance unreadable"
                        );
                        return Err(SkipReason::Unavailable);
                    }
                }
                Ok(Candidate {
                    name: name.to_owned(),
                    provider,
                    identity,
                    route,
                    backend: Arc::clone(backend),
                    connection,
                    action,
                    prepared,
                })
            })();
            match checked {
                Ok(candidate) => eligible.push(candidate),
                Err(reason) => audit.chain.as_mut().unwrap().skipped.push(ProviderSkip {
                    provider: name.to_owned(),
                    reason,
                }),
            }
        }
        if all_not_granted {
            let refusal = Self::module_grant_refusal(
                first_grant_refusal.unwrap_or(WebSearchRefusal::NotGranted),
                caller,
            );
            return Err(self.without_provider(
                engine.store(),
                refusal,
                audit.federated.is_none().then_some(caller.as_str()),
                now_ms,
            ));
        }

        let peer = if eligible.is_empty() {
            None
        } else {
            match &self.router {
                Some(peer) => Some(Arc::clone(peer)),
                None => {
                    tracing::warn!(
                        target: "search",
                        "web_search has no routing provider to choose a search provider"
                    );
                    return Err(WebSearchRefusal::RoutingUnavailable);
                }
            }
        };
        // Routing uses the local search scope to resolve the project. Plexus
        // cannot carry a federated caller's scope to the routing provider, and
        // federated routing does not need it, so use Plexus's own identity.
        let route_scope = if audit.federated.is_some() {
            None
        } else {
            audit.search.scope.clone()
        };
        let selects = eligible.len();
        let mut free_routes = None;
        // The first choice whose key had no room. The others are tried before a
        // card asks the person about it, so a search has one card at most.
        let mut without_room = None::<WithoutRoom>;
        // One more than there are providers, for that last question.
        for select in 0..=selects {
            let Some(peer) = peer.as_deref() else { break };
            if eligible.is_empty() && without_room.is_none() {
                break;
            }
            // Check before selecting, so neither a select nor an attempt starts
            // without the time a whole attempt may take.
            let remaining = deadline_at_ms.saturating_sub((self.clock)());
            if remaining < WEB_SEARCH_ATTEMPT_BOUND.as_millis() as i64 {
                for candidate in eligible.drain(..) {
                    audit.chain.as_mut().unwrap().skipped.push(ProviderSkip {
                        provider: candidate.name,
                        reason: SkipReason::Deadline,
                    });
                }
                break;
            }
            let timeout = routing::ROUTING_CALL_TIMEOUT
                .min(Duration::from_millis(u64::try_from(remaining).unwrap_or(0)));
            let ask_again = eligible.is_empty();
            let (candidate, selection, facts) = if ask_again {
                let first = without_room.take().expect("checked at the loop's start");
                let skipped = &mut audit.chain.as_mut().unwrap().skipped;
                skipped.retain(|skip| skip.provider != first.candidate.name);
                (first.candidate, first.selection, first.facts)
            } else {
                let facts = match self.routing_facts(peer, timeout) {
                    Ok(facts) => facts,
                    Err(why) => {
                        tracing::warn!(
                            target: "search",
                            error = %why,
                            "web_search routing cannot serve search"
                        );
                        return Err(WebSearchRefusal::RoutingUnavailable);
                    }
                };
                let routes = eligible
                    .iter()
                    .map(|candidate| candidate.route.clone())
                    .collect::<Vec<_>>();
                // Read the balance once per search, even if a failed attempt needs
                // another selection. Only the routing hint uses it.
                let free_routes = free_routes.get_or_insert_with(|| {
                    let mut free = self.routes_with_tracker_credits(engine.store(), &eligible);
                    // A search on the person's own server costs nothing, whatever
                    // the Tracker says or whether it answers.
                    free.extend(
                        eligible
                            .iter()
                            .filter(|candidate| candidate.connection.instance_url.is_some())
                            .map(|candidate| candidate.route.clone()),
                    );
                    free
                });
                let allowance_left = free_routes
                    .iter()
                    .filter(|route| routes.contains(route))
                    .cloned()
                    .collect::<Vec<_>>();
                let selection = match routing::read_select_reply(peer.call(
                    "route.select",
                    routing::select_params(&routes, &allowance_left),
                    route_scope.as_ref(),
                    timeout,
                )) {
                    routing::SelectOutcome::Selected(selection) => selection,
                    routing::SelectOutcome::NoRoute { reason } => {
                        let added_at = self.routes_added_at_ms.load(AtomicOrdering::Acquire);
                        if (self.clock)().saturating_sub(added_at) < routing::DECLARATION_GRACE_MS {
                            // Routing may not have read a route plexus just
                            // declared, so this is not yet "nothing can serve".
                            tracing::warn!(
                                target: "search",
                                refusal_code = reason,
                                "web_search routing found no route inside the redeclaration window"
                            );
                            return Err(WebSearchRefusal::RoutingUnavailable);
                        }
                        tracing::info!(
                            target: "search",
                            refusal_code = reason,
                            "web_search routing found no adequate route"
                        );
                        let connected = eligible
                            .iter()
                            .map(|candidate| candidate.provider.title)
                            .collect::<Vec<_>>();
                        let skipped = &mut audit.chain.as_mut().unwrap().skipped;
                        skipped.extend(eligible.drain(..).map(|candidate| ProviderSkip {
                            provider: candidate.name,
                            reason: SkipReason::Unavailable,
                        }));
                        if select == 0 {
                            // No provider was asked, so "the request failed" would
                            // be untrue. Routing doesn't say whether it paused the
                            // providers or doesn't know them: an older model catalog
                            // can lack the row of one that this version connects.
                            return Err(WebSearchRefusal::NoRoute {
                                connected,
                                providers: skipped.clone(),
                            });
                        }
                        // A provider whose key had no room may still be asked about.
                        continue;
                    }
                    routing::SelectOutcome::Unavailable(why) => {
                        self.expire_routing_facts();
                        tracing::warn!(
                            target: "search",
                            error = %why,
                            "web_search route.select failed"
                        );
                        return Err(WebSearchRefusal::RoutingUnavailable);
                    }
                };
                let Some(index) = eligible
                    .iter()
                    .position(|candidate| candidate.route == selection.route)
                else {
                    tracing::warn!(
                        target: "search",
                        provider = %selection.route.provider,
                        model = %selection.route.model,
                        "web_search routing answered a route plexus did not offer"
                    );
                    return Err(WebSearchRefusal::RoutingUnavailable);
                };
                (eligible.remove(index), selection, facts)
            };
            // While another key may have room, ask about this one without a card.
            let without_card = !ask_again && (!eligible.is_empty() || without_room.is_some());
            let Candidate {
                name,
                provider,
                identity,
                route: _,
                backend,
                connection,
                action,
                prepared,
            } = &candidate;
            let mut report = None::<routing::AttemptStatus>;
            let mut terminal_search = None;
            let mut key_without_room = None;
            let attempt = (|| {
                let federated_request = audit.federated.as_ref().map(|authority| {
                    let mut request = authority.bind(
                        AuthorizationRequest::new(
                            caller,
                            &connection.connection_id,
                            provider.action,
                            prepared.vendor_args.clone(),
                        )
                        .without_per_call_approval(),
                    );
                    if let Some(scope) = &audit.search.scope {
                        request = request.with_scope_attribution_only(scope.clone());
                    }
                    if let Some(origin) = &audit.search.relay_origin {
                        request = request.with_relay_origin(origin.clone());
                    }
                    request
                });
                if let Some(request) = &federated_request {
                    engine
                        .preflight_federated_search(request.clone())
                        .map_err(|denial| {
                            federated_gate_refusal =
                                Some(WebSearchRefusal::Governance(Box::new(denial)));
                            SkipReason::Unavailable
                        })?;
                }
                if audit.federated.is_some() {
                    self.standing_checks(engine.store(), connection, action, now_ms)?;
                }
                if let (Some(request), Some(authority)) =
                    (&federated_request, audit.federated.as_mut())
                {
                    engine
                        .apply_federated_search(request, authority)
                        .map_err(|denial| {
                            federated_consent_refusal =
                                Some(WebSearchRefusal::Governance(Box::new(denial)));
                            SkipReason::Unavailable
                        })?;
                    if authority.answer.is_some() {
                        // Human approval time is not provider-attempt time.
                        deadline_at_ms = (self.clock)()
                            .saturating_add(WEB_SEARCH_CHAIN_DEADLINE.as_millis() as i64);
                        engine
                            .preflight_federated_search(request.clone())
                            .map_err(|denial| {
                                federated_gate_refusal =
                                    Some(WebSearchRefusal::Governance(Box::new(denial)));
                                SkipReason::Unavailable
                            })?;
                        self.standing_checks(engine.store(), connection, action, now_ms)?;
                    }
                    // Unlike the local cache-first path, a federated cache lookup
                    // follows every backing-connection gate and the search row.
                    let limits = engine
                        .store()
                        .web_search_limits(name)
                        .map_err(|_| SkipReason::Unavailable)?
                        .unwrap_or_else(default_limits);
                    if !ask_again {
                        self.limiter
                            .acquire(name, &caller_key, limits)
                            .map_err(|retry| {
                                retry_after = Some(retry_after.map_or(retry, |old| old.min(retry)));
                                SkipReason::RateLimited
                            })?;
                    }
                    engine
                        .consume_federated_search(authority)
                        .map_err(|denial| {
                            federated_consent_refusal =
                                Some(WebSearchRefusal::Governance(Box::new(denial)));
                            SkipReason::Unavailable
                        })?;
                    if let Some(entry) = self.cache.get_served(&cache_key, now_ms) {
                        if entry.served.provider == *name
                            && instance_digest(name, backend.as_ref(), connection)
                                .is_ok_and(|instance| instance == entry.served.instance_digest)
                        {
                            audit.search.resolved(connection, action);
                            return Ok((
                                WebSearchResponse {
                                    results: entry.results,
                                    backend: name.clone(),
                                    cached: true,
                                },
                                instance_digest(name, backend.as_ref(), connection),
                            ));
                        }
                    }
                    if let Err(reason) =
                        self.chain_checks(engine.store(), connection, action, now_ms)
                    {
                        causes.extend(self.cause_of_pause(name, &connection.connection_id, reason));
                        return Err(reason);
                    }
                }

                let mut waited: Option<spend_wait::WaitedSpend<'_>> = None;
                let (reservation, hold, budget_hold, report_usage) = loop {
                    let second_pass = waited.is_some();
                    if second_pass
                        && audit
                            .cancellation
                            .as_ref()
                            .is_some_and(|token| token.is_cancelled())
                    {
                        terminal_search = Some(Err(WebSearchRefusal::Cancelled));
                        return Err(SkipReason::Unavailable);
                    }
                    // Check after policy/approval and cooldown, immediately before
                    // allowance admission. This budgets attempt starts, not time
                    // queued on the transport's per-connection send lock.
                    if deadline_at_ms.saturating_sub((self.clock)())
                        < WEB_SEARCH_ATTEMPT_BOUND.as_millis() as i64
                        || second_pass && self.card_wait_clock.now() >= audit.deadline
                        || second_pass
                            && audit.wait_for_spending_card
                            && !self.reviewed_dispatch_fits(audit.deadline)
                    {
                        if let Some(waited) = &waited {
                            terminal_search = Some(Err(waited.unavailable.clone()));
                        }
                        return Err(SkipReason::Deadline);
                    }
                    // Check 7. The store decides eligibility and reserves the count
                    // in one transaction, so concurrent searches cannot both take
                    // the last unit. Every provider is counted in the UTC month of
                    // this reservation, even when no allowance is set.
                    let hold = AllowanceHold {
                        store: engine.store(),
                        reservation: match engine.store().reserve_web_search_allowance(
                            name,
                            &connection.principal,
                            (self.clock)(),
                        ) {
                            Ok(WebSearchAllowanceAdmission::Reserved(reservation)) => {
                                Some(reservation)
                            }
                            Ok(WebSearchAllowanceAdmission::Exhausted) => {
                                if second_pass {
                                    terminal_search = Some(Err(self.unavailable_providers(
                                        vec![ProviderSkip {
                                            provider: name.clone(),
                                            reason: SkipReason::Allowance,
                                        }],
                                        Vec::new(),
                                    )));
                                }
                                return Err(SkipReason::Allowance);
                            }
                            Err(error) => {
                                tracing::error!(
                                    target: "search",
                                    provider = %name,
                                    %error,
                                    "web_search allowance unreadable"
                                );
                                if second_pass {
                                    terminal_search =
                                        Some(Err(WebSearchRefusal::BackendUnavailable {
                                            backend: name.clone(),
                                        }));
                                }
                                return Err(SkipReason::Unavailable);
                            }
                        },
                    };
                    // Every return from here until the dispatch outcome drops
                    // `hold` unsent, which releases the count.
                    if !second_pass && !ask_again && audit.federated.is_none() {
                        let limits = engine
                            .store()
                            .web_search_limits(name)
                            .map_err(|_| SkipReason::Unavailable)?
                            .unwrap_or_else(default_limits);
                        self.limiter
                            .acquire(name, &caller_key, limits)
                            .map_err(|retry| {
                                retry_after = Some(retry_after.map_or(retry, |old| old.min(retry)));
                                SkipReason::RateLimited
                            })?;
                    }

                    let mut request = AuthorizationRequest::new(
                        caller,
                        &connection.connection_id,
                        provider.action,
                        prepared.vendor_args.clone(),
                    )
                    .without_per_call_approval();
                    if let Some(agent_id) = &audit.search.agent_id {
                        request = request.with_attributed_agent(agent_id);
                    }
                    if let Some(scope) = &audit.search.scope {
                        request = request.with_scope_attribution_only(scope.clone());
                    }
                    if let Some(origin) = &audit.search.relay_origin {
                        request = request.with_relay_origin(origin.clone());
                    }
                    audit.search.resolved(connection, action);
                    audit.search.new_attempt();
                    audit.chain.as_mut().unwrap().attempted = Some(*identity);
                    // Local searches ask the dispatch guard only here; federated
                    // searches already asked it before rate and cache.
                    let request = if let Some(authority) = &audit.federated {
                        authority.bind(federated_request.clone().unwrap_or(request))
                    } else {
                        request
                    };
                    let request = if second_pass {
                        request.with_schema_hash(&action.schema_hash)
                    } else {
                        request
                    };
                    let reservation = engine.authorize(request).map_err(|denial| {
                        if audit.federated.is_some() {
                            federated_gate_refusal =
                                Some(WebSearchRefusal::Governance(Box::new(denial.clone())));
                        }
                        tracing::warn!(
                            target: "search",
                            connection_id = %connection.connection_id,
                            reason = %denial.reason_code(),
                            "web_search chain authorization refused"
                        );
                        let refusal = Self::refusal_for_denial(name, caller, &denial);
                        let reason = SkipReason::for_refusal(&refusal);
                        if second_pass {
                            audit.search.transmission = Some(TransmissionState::NotSent);
                            terminal_search =
                                Some(Err(federated_gate_refusal.take().unwrap_or(refusal)));
                        }
                        reason
                    })?;
                    audit.search.request_id = Some(reservation.request_id.clone());
                    // Authorization pins the vault reference without reading the key.
                    // Check spending for that reference before dispatch reads it.
                    let report_usage = reports_search_usage(engine.store(), &reservation);
                    let charge_basis = self.charge_basis(&reservation.credential_fingerprint);
                    let key = paying_key(engine.store(), &reservation);
                    let mut wait = None;
                    let checked = selection
                        .estimate_nanos(prepared.query.max_results)
                        .and_then(|estimate| {
                            let needs_verdict = estimate.is_some() || selection.omits_price();
                            let question = |request_id| {
                                let question = budget::SearchVerdictRequest::new(
                                    request_id,
                                    cortexkit_role_budget::Kind::Search,
                                    estimate,
                                    audit.budget_attribution.as_ref(),
                                    key.clone(),
                                );
                                if without_card {
                                    question.without_card()
                                } else {
                                    question
                                }
                            };
                            if let Some(waited) = &mut waited {
                                if audit
                                    .cancellation
                                    .as_ref()
                                    .is_some_and(|token| token.is_cancelled())
                                {
                                    return Err(WebSearchRefusal::Cancelled);
                                }
                                if charge_basis == crate::usage::ChargeBasis::SubscriptionIncluded {
                                    // The key's current plan doesn't need the hold we asked for.
                                    return Ok(budget::Check::Allow(None));
                                }
                                if !needs_verdict
                                    || !report_usage
                                    || question(waited.question.request_id().to_owned())
                                        != waited.question
                                {
                                    return Err(waited.unavailable.clone());
                                }
                                return waited
                                    .answer
                                    .take()
                                    .expect("second pass uses the budget answer once");
                            }
                            let Some(budget) = self.budget_peer.as_ref().filter(|_| {
                                needs_verdict
                                    && report_usage
                                    && charge_basis
                                        != crate::usage::ChargeBasis::SubscriptionIncluded
                            }) else {
                                return Ok(budget::Check::Allow(None));
                            };
                            let question =
                                question(format!("plexus:ws:{}", reservation.request_id));
                            let first_try = self.card_wait_clock.now();
                            let ready_generation = budget.ready_generation(&question);
                            let answer = budget.check(
                                &question,
                                audit.wait_for_spending_card,
                                budget::CheckPhase::First,
                            );
                            if let Ok(budget::Check::Wait(reason)) = &answer {
                                wait = Some((
                                    budget,
                                    spend_wait::SpendWait {
                                        question,
                                        first_try,
                                        observed_at: self.card_wait_clock.now(),
                                        reason: *reason,
                                        ready_generation,
                                    },
                                ));
                            }
                            answer
                        });
                    let budget_hold = match checked {
                        Ok(budget::Check::Allow(hold)) => hold,
                        Ok(budget::Check::Wait(_)) => {
                            let dispatched = engine.refuse_before_transmit(
                            &reservation,
                            "spend_check_unavailable",
                            "the vendor request was not sent while waiting for a spending verdict",
                        );
                            audit.search.transmission = Some(dispatched.transmission);
                            drop(reservation);
                            drop(hold);
                            let (peer, wait) = wait.expect("only the first pass can wait");
                            let clock = &self.card_wait_clock;
                            let mut cutoff = if audit.wait_for_spending_card {
                                card_wait::wait_cutoff(audit.deadline)
                            } else {
                                let remaining = deadline_at_ms.saturating_sub((self.clock)());
                                let chain_end = clock.now()
                                    + Duration::from_millis(
                                        u64::try_from(remaining).unwrap_or_default(),
                                    );
                                chain_end
                                    .checked_sub(WEB_SEARCH_ATTEMPT_BOUND)
                                    .unwrap_or(chain_end)
                                    .min(audit.deadline)
                            };
                            if is_flow {
                                cutoff = cutoff.min(audit.started_at + Duration::from_secs(15));
                            }
                            let token = audit.cancellation.clone().unwrap_or_default();
                            match engine.park_for_consent(|| {
                                wait.answer(
                                    peer,
                                    clock,
                                    &token,
                                    audit.wait_for_spending_card,
                                    cutoff,
                                )
                            }) {
                                Ok(answer) => waited = Some(answer),
                                Err(refusal) => {
                                    terminal_search = Some(Err(refusal));
                                    return Err(SkipReason::Unavailable);
                                }
                            }
                            if audit.wait_for_spending_card {
                                deadline_at_ms = (self.clock)()
                                    .saturating_add(WEB_SEARCH_CHAIN_DEADLINE.as_millis() as i64);
                            }
                            continue;
                        }
                        Ok(budget::Check::Pending(card)) => {
                            let observed = (self.card_wait_clock.now(), self.now_ms());
                            let dispatched = engine.refuse_before_transmit(
                            &reservation,
                            "spend_approval_pending",
                            "the vendor request was not sent while waiting for spending approval",
                        );
                            audit.search.transmission = Some(dispatched.transmission);
                            drop(hold);
                            // The card covers only this provider. Even an approved
                            // search that later fails cannot fall back to another one.
                            terminal_search = Some(self.park_new_search(
                                engine,
                                audit,
                                StoredSearch {
                                    query: query.clone(),
                                    vendor_args: reservation.args,
                                    provider: name.clone(),
                                    connection_id: connection.connection_id.clone(),
                                    connection_owner: connection.principal.clone(),
                                    schema_hash: reservation.schema_hash,
                                    route: selection.route.clone(),
                                    prices_results: selection.prices_results(),
                                    decision_id: selection.decision_id.clone(),
                                    routing_facts: facts,
                                    card: *card,
                                },
                                observed,
                            ));
                            return Err(SkipReason::Unavailable);
                        }
                        Err(refusal) => {
                            let dispatched = engine.refuse_before_transmit(
                                &reservation,
                                refusal.code(),
                                refusal.message(),
                            );
                            audit.search.transmission = Some(dispatched.transmission);
                            if without_card && budget::is_limit_of_the_key(&refusal, key.as_deref())
                            {
                                key_without_room = Some(refusal);
                                return Err(SkipReason::SpendLimit);
                            }
                            terminal_search = Some(Err(
                                if budget::is_limit_of_the_key(&refusal, key.as_deref()) {
                                    let skipped = &audit.chain.as_ref().unwrap().skipped;
                                    unavailable::beside_a_key_without_room(
                                        refusal, name, skipped, &causes,
                                    )
                                } else {
                                    refusal
                                },
                            ));
                            return Err(SkipReason::Unavailable);
                        }
                    };
                    break (reservation, hold, budget_hold, report_usage);
                };
                // Every unused answer gives its hold back before dispatch.
                let second_pass = waited.is_some();
                drop(waited);
                if second_pass
                    && audit
                        .cancellation
                        .as_ref()
                        .is_some_and(|token| token.is_cancelled())
                {
                    let refusal = WebSearchRefusal::Cancelled;
                    let dispatched = engine.refuse_before_transmit(
                        &reservation,
                        refusal.code(),
                        refusal.message(),
                    );
                    audit.search.transmission = Some(dispatched.transmission);
                    if let Some(hold) = budget_hold {
                        hold.finish(dispatched.transmission);
                    }
                    terminal_search = Some(Err(refusal));
                    return Err(SkipReason::Unavailable);
                }
                let used_key = self.used_key(&reservation.credential_fingerprint);
                let dispatched = if report_usage {
                    dispatch_with_usage(
                        engine,
                        &reservation,
                        MeteredSearch {
                            backend: backend.as_ref(),
                            budget: self.budget_peer.as_ref(),
                            route: &selection.route,
                            prices_results: selection.prices_results(),
                            occurred_at_ms: self.now_ms(),
                            attribution: audit.budget_attribution.as_ref(),
                            budget_request_id: budget_hold.as_ref().map(|hold| hold.request_id()),
                        },
                    )
                } else {
                    engine.revalidate_and_dispatch(&reservation)
                };
                if let Some(hold) = budget_hold {
                    hold.finish(dispatched.transmission);
                }
                // Revalidation refusals also report NotSent. Sent and
                // OutcomeUnknown may have reached the vendor, so they keep it.
                let reached_vendor = dispatched.transmission != TransmissionState::NotSent;
                if reached_vendor {
                    hold.keep();
                } else {
                    drop(hold);
                }
                audit.search.transmission = Some(dispatched.transmission);
                let classified = outcome::classify(
                    backend.as_ref(),
                    &dispatched,
                    usize::from(prepared.query.max_results),
                    crate::storage::now_ms(),
                );
                // Routing hears only about attempts that reached, or may have
                // reached, the vendor; one stopped before sending says nothing
                // about the route.
                if reached_vendor {
                    report = Some(outcome::attempt_status(&classified, &dispatched));
                }
                self.note_connection(
                    name,
                    &dispatched,
                    (self.clock)().saturating_add(outcome::UNAVAILABLE_COOLDOWN_MS as i64),
                );
                let results = match classified {
                    outcome::Classified::Serve(results) => results,
                    outcome::Classified::Reject => {
                        tracing::warn!(
                            target: "search",
                            provider = %name,
                            "web_search request rejected"
                        );
                        request_rejected = true;
                        return Err(SkipReason::Unavailable);
                    }
                    outcome::Classified::MoveOn {
                        reason,
                        cooldown_ms,
                    } => {
                        self.pause(&connection.connection_id, reason, cooldown_ms, used_key);
                        return Err(reason);
                    }
                };
                Ok((
                    WebSearchResponse {
                        results,
                        backend: name.clone(),
                        cached: false,
                    },
                    instance_digest(name, backend.as_ref(), connection),
                ))
            })();
            if let Some(outcome) = terminal_search {
                return outcome;
            }
            if let Some(status) = report {
                self.report_attempt(
                    engine.store(),
                    peer,
                    &selection.decision_id,
                    status,
                    facts,
                    route_scope.as_ref(),
                );
            }
            if let Some(refusal) = federated_consent_refusal.take() {
                return Err(refusal);
            }
            if request_rejected {
                return Err(WebSearchRefusal::RequestRejected {
                    backend: name.clone(),
                });
            }
            match attempt {
                Ok((response, instance)) => {
                    audit.chain.as_mut().unwrap().served_by = Some(name.clone());
                    // A search from a paired computer looks into the cache
                    // only after its checks above, so its cache hits end here
                    // too. Storing one again would restart its age, and
                    // repeated hits could keep an old answer alive for ever.
                    //
                    // An instance address that cannot be told apart from
                    // another instance's is served but never cached.
                    if let (false, Ok(instance_digest)) = (response.cached, instance) {
                        self.cache.put_served(
                            cache_key,
                            response.results.clone(),
                            cache::ServedBy {
                                provider: name.clone(),
                                instance_digest,
                            },
                            now_ms,
                        );
                    }
                    return Ok(response);
                }
                Err(reason) => audit.chain.as_mut().unwrap().skipped.push(ProviderSkip {
                    provider: name.clone(),
                    reason,
                }),
            }
            if let (Some(refusal), None) = (key_without_room, &without_room) {
                without_room = Some(WithoutRoom {
                    candidate,
                    selection,
                    facts,
                    refusal,
                });
            }
        }
        // There was no time left to ask about it again.
        if let Some(first) = without_room {
            let skipped = &audit.chain.as_ref().unwrap().skipped;
            return Err(unavailable::beside_a_key_without_room(
                first.refusal,
                &first.candidate.name,
                skipped,
                &causes,
            ));
        }
        let skipped = &audit.chain.as_ref().unwrap().skipped;
        if !skipped.is_empty()
            && skipped
                .iter()
                .all(|skip| skip.reason == SkipReason::RateLimited)
        {
            return Err(WebSearchRefusal::RateLimited {
                retry_after_ms: retry_after.unwrap(),
            });
        }
        if let Some(refusal) = federated_gate_refusal {
            return Err(refusal);
        }
        Err(self.unavailable_providers(skipped.clone(), causes))
    }

    /// Remember why this provider couldn't be reached, or that it was.
    fn note_connection(&self, provider: &str, dispatched: &DispatchOutcome, until: i64) {
        let mut problems = self
            .chain_problems
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match facade::no_connection(dispatched) {
            Some(problem) => {
                problems.insert(provider.to_owned(), (problem, until));
            }
            None => {
                problems.remove(provider);
            }
        }
    }

    /// The refusal when no provider could serve, with the cause that the caller
    /// can pass on to the person, if one of them couldn't be reached. `causes`
    /// says why paused ones are paused.
    fn unavailable_providers(
        &self,
        providers: Vec<ProviderSkip>,
        causes: Vec<ProviderSkip>,
    ) -> WebSearchRefusal {
        let now = self.now_ms();
        let problem = {
            let problems = self
                .chain_problems
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            providers
                .iter()
                .filter(|skip| {
                    matches!(skip.reason, SkipReason::Unavailable | SkipReason::Cooldown)
                })
                .filter_map(|skip| problems.get(&skip.provider))
                .find(|(_, until)| !cooldown_over(*until, now))
                .map(|(problem, _)| *problem)
        };
        match problem {
            Some(problem) => WebSearchRefusal::NoConnection { problem, providers },
            None if causes.is_empty() => WebSearchRefusal::WebSearchUnavailable { providers },
            None => WebSearchRefusal::StillPaused { providers, causes },
        }
    }

    /// Run the approved request without routing or a cache read. Distinguish
    /// expiry from a short deadline so the caller can withdraw an expired card.
    pub(super) fn dispatch_reviewed_search<C: CredentialSource + ?Sized, T: Transport + ?Sized>(
        &self,
        engine: &GovernanceEngine<C, T>,
        audit: &mut CallAudit,
        stored: &StoredSearch,
        budget_hold: Option<budget::Hold<'_>>,
        resume: bool,
        expires_at_ms: i64,
    ) -> Result<ReviewedDispatch, WebSearchRefusal> {
        let store = engine.store();
        let name = &stored.provider;
        let caller = &audit.search.caller.clone();
        let unavailable = || WebSearchRefusal::BackendUnavailable {
            backend: name.clone(),
        };
        let skipped = |reason| {
            // A pause never ends an approved search: its reply says that the
            // approval is kept, so the pause's cause isn't needed here.
            self.unavailable_providers(
                vec![ProviderSkip {
                    provider: name.clone(),
                    reason,
                }],
                Vec::new(),
            )
        };
        let try_later = |refusal, retry_after_ms| {
            Ok(ReviewedDispatch::TryLater {
                refusal,
                retry_after_ms,
            })
        };
        let governance = |denial| WebSearchRefusal::Governance(Box::new(denial));
        let mut transmission = TransmissionState::NotSent;
        let result = (|| {
            let now = self.now_ms();
            if route_of(name).as_ref() != Some(&stored.route) {
                return Err(unavailable());
            }
            let provider = providers::provider_named(name).ok_or_else(unavailable)?;
            let backend = self
                .chain_backends
                .get(provider.name)
                .ok_or_else(unavailable)?;
            let is_flow = audit
                .search
                .scope
                .as_ref()
                .is_some_and(|scope| scope.flow_id.is_some());
            let resolved = self.resolve_provider(
                store,
                caller,
                now,
                is_flow,
                audit.federated.is_some(),
                provider,
            );
            let (connection, action) = match resolved {
                Err(refusal @ WebSearchRefusal::BackendUnavailable { .. }) => {
                    return try_later(refusal, None);
                }
                resolved => resolved?,
            };
            if connection.connection_id != stored.connection_id
                || connection.principal != stored.connection_owner
                || action.schema_hash != stored.schema_hash
            {
                return Err(unavailable());
            }
            match self.chain_checks(store, &connection, &action, now) {
                Ok(()) => {}
                Err(SkipReason::Cooldown) => {
                    return try_later(
                        skipped(SkipReason::Cooldown),
                        Some(self.cooldown_remaining_ms(&connection.connection_id)),
                    );
                }
                Err(SkipReason::Unavailable) => {
                    return try_later(skipped(SkipReason::Unavailable), None);
                }
                Err(reason) => return Err(skipped(reason)),
            }
            let mut request = AuthorizationRequest::new(
                caller,
                &stored.connection_id,
                provider.action,
                stored.vendor_args.clone(),
            )
            .without_per_call_approval()
            .with_schema_hash(&stored.schema_hash);
            if let Some(agent_id) = &audit.search.agent_id {
                request = request.with_attributed_agent(agent_id);
            }
            if let Some(scope) = &audit.search.scope {
                request = request.with_scope_attribution_only(scope.clone());
            }
            if let Some(origin) = &audit.search.relay_origin {
                request = request.with_relay_origin(origin.clone());
            }
            if let Some(authority) = &mut audit.federated {
                if resume {
                    // A persisted search grants no federated authority. Rebuild
                    // consent from the admitted route and the reviewed arguments.
                    let mut args = stored.query.audited_filters();
                    args.insert("query".into(), json!(stored.query.query));
                    let mut fresh = federated::SearchAuthorization::new(
                        &authority.caller,
                        facade::SearchTool::Web,
                        &args,
                    )
                    .map_err(governance)?;
                    fresh.wait = authority.wait;
                    *authority = fresh;
                }
                let preflight = authority.bind(request.clone());
                engine
                    .preflight_federated_search(preflight.clone())
                    .map_err(governance)?;
                engine
                    .apply_federated_search(&preflight, authority)
                    .map_err(governance)?;
            }
            if resume {
                let Ok(limits) = store.web_search_limits(name) else {
                    return try_later(unavailable(), None);
                };
                let limits = limits.unwrap_or_else(default_limits);
                let caller_key = if let Some(authority) = &audit.federated {
                    authority.caller_key().map_err(governance)?
                } else {
                    CallerKey {
                        principal: caller.clone(),
                        agent_id: audit.search.agent_id.clone(),
                    }
                };
                if let Err(retry_after_ms) = self.limiter.acquire(name, &caller_key, limits) {
                    return try_later(
                        WebSearchRefusal::RateLimited { retry_after_ms },
                        Some(retry_after_ms),
                    );
                }
            }
            if let Some(authority) = &mut audit.federated {
                engine
                    .consume_federated_search(authority)
                    .map_err(governance)?;
                request = authority.bind(request);
            }
            if !self.reviewed_dispatch_fits(audit.deadline) {
                return Ok(ReviewedDispatch::NotEnoughTime);
            }
            if self.now_ms() >= expires_at_ms {
                return Ok(ReviewedDispatch::Expired);
            }
            audit.search.resolved(&connection, &action);
            audit.search.new_attempt();
            audit
                .chain
                .get_or_insert_with(ChainAudit::default)
                .attempted = Some(BackendIdentity {
                app_key: provider.app_key,
                action: provider.action,
            });
            let reservation = engine.authorize(request).map_err(|denial| {
                if audit.federated.is_some() {
                    governance(denial)
                } else {
                    Self::refusal_for_denial(name, caller, &denial)
                }
            })?;
            audit.search.request_id = Some(reservation.request_id.clone());
            let allowance = match store.reserve_web_search_allowance(
                name,
                &connection.principal,
                self.now_ms(),
            ) {
                Ok(WebSearchAllowanceAdmission::Reserved(reservation)) => AllowanceHold {
                    store,
                    reservation: Some(reservation),
                },
                admission => {
                    let reason = match admission {
                        Ok(WebSearchAllowanceAdmission::Exhausted) => SkipReason::Allowance,
                        _ => SkipReason::Unavailable,
                    };
                    engine.refuse_before_transmit(
                        &reservation,
                        "web_search_unavailable",
                        "cannot reserve the approved search's monthly allowance",
                    );
                    return if reason == SkipReason::Unavailable {
                        try_later(skipped(reason), None)
                    } else {
                        Err(skipped(reason))
                    };
                }
            };
            if !self.reviewed_dispatch_fits(audit.deadline) {
                engine.refuse_before_transmit(
                    &reservation,
                    "spend_approval_pending",
                    "not enough time remains to send the approved search",
                );
                return Ok(ReviewedDispatch::NotEnoughTime);
            }
            let budget_request = &stored.card.request;
            if self.now_ms() >= expires_at_ms {
                engine.refuse_before_transmit(
                    &reservation,
                    "spend_limit_reached",
                    "the reviewed search expired before dispatch",
                );
                return Ok(ReviewedDispatch::Expired);
            }
            let attribution = budget_request.attribution();
            let used_key = self.used_key(&reservation.credential_fingerprint);
            let dispatched = if reports_search_usage(engine.store(), &reservation) {
                dispatch_with_usage(
                    engine,
                    &reservation,
                    MeteredSearch {
                        backend: backend.as_ref(),
                        budget: self.budget_peer.as_ref(),
                        route: &stored.route,
                        prices_results: stored.prices_results,
                        occurred_at_ms: self.now_ms(),
                        attribution: Some(&attribution),
                        budget_request_id: Some(budget_request.request_id()),
                    },
                )
            } else {
                engine.revalidate_and_dispatch(&reservation)
            };
            transmission = dispatched.transmission;
            audit.search.transmission = Some(transmission);
            let classified = outcome::classify(
                backend.as_ref(),
                &dispatched,
                usize::from(stored.query.max_results),
                crate::storage::now_ms(),
            );
            if transmission != TransmissionState::NotSent {
                allowance.keep();
                if let Some(peer) = &self.router {
                    self.report_attempt(
                        store,
                        peer.as_ref(),
                        &stored.decision_id,
                        outcome::attempt_status(&classified, &dispatched),
                        stored.routing_facts,
                        if audit.federated.is_some() {
                            None
                        } else {
                            audit.search.scope.as_ref()
                        },
                    );
                }
            }
            self.note_connection(
                name,
                &dispatched,
                self.now_ms()
                    .saturating_add(outcome::UNAVAILABLE_COOLDOWN_MS as i64),
            );
            match classified {
                outcome::Classified::Serve(results) => {
                    audit.chain.as_mut().unwrap().served_by = Some(name.clone());
                    if let Ok(instance_digest) =
                        instance_digest(name, backend.as_ref(), &connection)
                    {
                        self.cache.put_served(
                            CacheKey::new(cache::CHAIN_CACHE_BACKEND, &stored.query),
                            results.clone(),
                            cache::ServedBy {
                                provider: name.clone(),
                                instance_digest,
                            },
                            self.now_ms(),
                        );
                    }
                    Ok(ReviewedDispatch::Served(WebSearchResponse {
                        results,
                        backend: name.clone(),
                        cached: false,
                    }))
                }
                outcome::Classified::Reject => Err(WebSearchRefusal::RequestRejected {
                    backend: name.clone(),
                }),
                outcome::Classified::MoveOn {
                    reason,
                    cooldown_ms,
                } => {
                    self.pause(&connection.connection_id, reason, cooldown_ms, used_key);
                    if transmission == TransmissionState::NotSent
                        && matches!(reason, SkipReason::Unavailable | SkipReason::Throttled)
                    {
                        return try_later(skipped(reason), Some(cooldown_ms));
                    }
                    Err(skipped(reason))
                }
            }
        })();
        if let Some(hold) = budget_hold {
            hold.finish(transmission);
        }
        result
    }

    /// The one connection that would serve `provider` for `caller`, with its
    /// search action: the caller's granted connection for a local search, the
    /// directly owned one for a federated search. Searches, cache hits and
    /// [`WebSearchService::would_ask`] all resolve through here.
    pub(super) fn resolve_provider(
        &self,
        store: &PlexusStore,
        caller: &str,
        now_ms: i64,
        is_flow: bool,
        federated: bool,
        provider: &providers::ProviderName,
    ) -> Result<(ConnectionRecord, CatalogAction), WebSearchRefusal> {
        let target = facade::SearchTarget {
            tool: facade::SearchTool::Web,
            app_key: provider.app_key,
            action: provider.action,
        };
        let resolved = if federated {
            facade::resolve_federated_connection(store, now_ms, target)
        } else {
            facade::resolve_connection(
                store,
                caller,
                now_ms,
                is_flow,
                target,
                crate::grant_refusal::GrantTarget::new(
                    crate::grant_refusal::Layer::Module,
                    caller,
                    "web_search",
                    Some(provider.name),
                    provider.action,
                ),
            )
        };
        resolved.map_err(|denial| Self::refusal_from(provider.name, denial))
    }

    /// A refusal for a caller no provider is granted to. Web search is
    /// granted per module, not per provider, so a grant refusal names the
    /// module-wide web search target; `grants.would_ask` reads that same
    /// target back.
    pub(super) fn module_grant_refusal(
        refusal: WebSearchRefusal,
        caller: &str,
    ) -> WebSearchRefusal {
        match refusal {
            WebSearchRefusal::Grant(refusal) => {
                WebSearchRefusal::Grant(crate::grant_refusal::GrantRefusal::new(
                    Self::grant_target(caller),
                    refusal.detail().cause,
                ))
            }
            other => other,
        }
    }

    /// Name the real cause when a refused grant hides that no usable provider is
    /// connected. A store that can't say keeps the refusal as it is.
    fn without_provider(
        &self,
        store: &PlexusStore,
        refusal: WebSearchRefusal,
        caller: Option<&str>,
        now_ms: i64,
    ) -> WebSearchRefusal {
        let flow = match &refusal {
            WebSearchRefusal::NotGranted => None,
            WebSearchRefusal::Grant(refusal) => Some(Box::new(refusal.clone())),
            _ => return refusal,
        };
        match store.web_search_without_provider(&self.search_candidates(), caller, now_ms) {
            Ok(Some(unusable)) => WebSearchRefusal::NoProvider { unusable, flow },
            Ok(None) => refusal,
            Err(error) => {
                tracing::warn!(
                    target: "search",
                    %error,
                    "web_search could not read which providers are connected"
                );
                refusal
            }
        }
    }

    /// The providers a search may use, in the order their skips are recorded:
    /// every provider with a routing route and a registered backend.
    pub(super) fn search_candidates(&self) -> Vec<&'static providers::ProviderName> {
        providers::SEARCH_ROUTES
            .iter()
            .filter(|(name, _, _)| self.chain_backends.contains_key(name))
            .filter_map(|(name, _, _)| providers::provider_named(name))
            .collect()
    }
}

/// The routing route that names provider `name`.
fn route_of(name: &str) -> Option<RouteRef> {
    providers::search_route(name).map(|(provider, model)| RouteRef::new(provider, model))
}

impl WebSearchService {
    fn routes_with_tracker_credits(
        &self,
        store: &PlexusStore,
        eligible: &[Candidate],
    ) -> BTreeSet<RouteRef> {
        let Some(peer) = &self.budget_peer else {
            return BTreeSet::new();
        };
        let candidates: Vec<_> = {
            let metadata = self
                .vault_charge_metadata
                .read()
                .unwrap_or_else(|error| error.into_inner());
            if !metadata.values().any(|entry| entry.has_monthly_allowance) {
                return BTreeSet::new();
            }
            eligible
                .iter()
                .filter_map(|candidate| {
                    let connection = &candidate.connection;
                    let binding = store
                        .connection_credential_binding(
                            &connection.principal,
                            &connection.connection_id,
                        )
                        .ok()??;
                    if !metadata.get(&binding.fingerprint())?.has_monthly_allowance {
                        return None;
                    }
                    let ConnectionCredentialBinding::Reference(id) = binding;
                    Some((&candidate.route, id))
                })
                .collect()
        };
        let credits = peer.credits_left(candidates.iter().map(|(_, id)| id.as_str()).collect());
        candidates
            .into_iter()
            .filter(|(_, id)| credits.contains(id))
            .map(|(route, _)| route.clone())
            .collect()
    }
}

/// One provider that passed every check that contacts nobody, with what its
/// attempt will need if routing chooses it.
struct Candidate {
    name: String,
    provider: &'static providers::ProviderName,
    identity: BackendIdentity,
    route: RouteRef,
    backend: Arc<dyn WebSearchBackend>,
    connection: ConnectionRecord,
    action: CatalogAction,
    prepared: capability::PreparedSearch,
}

/// The provider that a search would have used if its key had room left.
struct WithoutRoom {
    candidate: Candidate,
    selection: routing::Selection,
    facts: routing::DescribeFacts,
    refusal: WebSearchRefusal,
}

#[cfg(test)]
mod tests;
