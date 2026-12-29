//! Provider choice through the routing role (`routing/v1`, search selection).
//!
//! Plexus keeps dispatch, credentials, audit, capability checks and allowance
//! metering. Before contacting a vendor it works out which providers could
//! serve this search right now (the eligible routes) and asks the one routing
//! provider in the daemon catalog to choose among them with `route.select`
//! (`kind: "search"`). It dispatches the provider the answer names and reports
//! the attempt's outcome on that decision with `route.report`. A failed attempt
//! is followed by a new select with the failed route removed.
//!
//! Every wire body this module builds or reads is defined by the routing role
//! contract (`cortexkit-role-routing` 0.7.32, CONTRACT.md §16.4, §16.4.2 and
//! §16.6); the request builder is checked byte for byte against reply pairs
//! recorded from the routing provider's real handler.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use subc_client_rs::CatalogEntry;

use crate::scope::CallScope;

/// The capability a routing provider lists in its catalog entry.
pub const ROUTING_CAPABILITY: &str = "routing/v1";
/// The role-declaration slot that tells routing which search routes plexus serves.
pub const SEARCH_PROVIDER_SLOT: &str = "search-provider/v1";
/// The consumer name plexus selects web searches under. Routing admits it
/// because plexus declares it in its own `routing/v1` slot.
pub const CONSUMER: &str = "plexus.web_search";
/// The module allowed to select for [`CONSUMER`]: plexus itself.
pub const SELECTOR: &str = "plexus";
/// The demand level sent as `requirements.iq` on every search select. Routing
/// maps it onto the search rows' catalog quality grades, and only routes at or
/// above it are adequate (CONTRACT.md §16.4.1 `select_media.demand`). The
/// contract defines no default level for a search consumer, so plexus states
/// one: 75, the level routing's recorded search pairs use.
pub const SEARCH_DEMAND_IQ: u8 = 75;
/// The longest plexus waits for one catalog read, `role.describe` or
/// `route.select`. Every call is also cut to what is left of the search's
/// overall admission deadline, so a slow router never holds a search past it.
pub const ROUTING_CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest plexus waits for routing to accept one attempt report.
pub const ROUTING_REPORT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a `role.describe` answer that serves search is trusted before it
/// is read again.
pub const DESCRIBE_TTL_MS: i64 = 60_000;
/// How long after plexus adds a route to its declaration a `no_route` answer
/// is read as "routing has not seen the new declaration yet" rather than "no
/// provider can serve". Routing normally sees a declaration change within
/// seconds through the daemon's catalog push, but while that push is down it
/// falls back to rereading the catalog about every 30 seconds, so the window
/// stays sized for the fallback; the extra 5 seconds cover one reread taking a
/// while. Only a just-added route is affected, and the refusal inside the
/// window is retryable, so the long window costs little.
pub const DECLARATION_GRACE_MS: i64 = 35_000;

/// The optional routing groups a search select needs (§16.4.2: `select_search`
/// requires `select_kind` and `select_media`; `eligible_routes` is its own group).
const REQUIRED_GROUPS: [&str; 4] = [
    "select_kind",
    "select_media",
    "select_search",
    "select_eligible_routes",
];
const ATTEMPT_OUTCOMES_GROUP: &str = "report_attempt_outcomes";
const REPORT_OUTCOMES_GROUP: &str = "report_outcomes";

/// One search route, identified by provider and model: the key of the search
/// row in the model catalog module (Fusiform) that routing prices it from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize)]
pub struct RouteRef {
    pub provider: String,
    pub model: String,
}

impl RouteRef {
    pub fn new(provider: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
        }
    }

    fn to_json(&self) -> Value {
        json!({"model": self.model, "provider": self.provider})
    }
}

/// How one call to routing failed.
#[derive(Debug, Clone, PartialEq)]
pub enum RoutingCallError {
    /// Nothing usable came back: no routing provider in the catalog, more
    /// than one, a route that would not open, a timeout or an unreadable
    /// reply. The text is for the operator log only.
    Unreachable(String),
    /// Routing answered with a refusal (an `ERROR` frame body, §2).
    Refused {
        code: String,
        message: String,
        detail: Value,
    },
}

/// The route plexus sends routing ops over. A call sends the op `method` with
/// `params` in the `{method, params}` envelope and returns the whole reply
/// body, `{"result": answer}` (§2).
///
/// `scope` is the scope stamp of the search the call is for: routing applies
/// the stamp of the route a select arrives on (§3), so a search made inside an
/// agent's session is selected, and its cost attributed, inside that session.
pub trait RoutingPeer: Send + Sync {
    fn call(
        &self,
        method: &str,
        params: Value,
        scope: Option<&CallScope>,
        timeout: Duration,
    ) -> Result<Value, RoutingCallError>;

    /// What this route's last look for a routing provider found, for the
    /// health report; `None` when it has not looked yet or never looks.
    fn last_discovery(&self) -> Option<Discovery> {
        None
    }
}

/// What a look in the daemon catalog for the routing provider found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryOutcome {
    /// Exactly one verified routing provider.
    Found,
    /// No verified routing provider.
    None,
    /// More than one, so plexus used none of them.
    Several,
    /// The catalog itself could not be read.
    Unreachable,
}

impl DiscoveryOutcome {
    pub fn name(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::None => "none",
            Self::Several => "several",
            Self::Unreachable => "unreachable",
        }
    }
}

/// One look for the routing provider: what it found, the provider's module
/// id when there was exactly one, and when it looked (Unix milliseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub outcome: DiscoveryOutcome,
    pub provider: Option<String>,
    pub at_ms: i64,
}

impl Discovery {
    /// Classify one catalog read: `None` when the catalog could not be read.
    pub fn of(catalog: Option<&Value>, at_ms: i64) -> Self {
        let (outcome, provider) = match catalog.map(routing_provider) {
            None => (DiscoveryOutcome::Unreachable, None),
            Some(Ok(module)) => (DiscoveryOutcome::Found, Some(module)),
            Some(Err(DiscoveryFailure::None)) => (DiscoveryOutcome::None, None),
            Some(Err(DiscoveryFailure::Ambiguous)) => (DiscoveryOutcome::Several, None),
        };
        Self {
            outcome,
            provider,
            at_ms,
        }
    }
}

/// The `route.select` body plexus sends for one search, envelope included.
/// Routes are sent sorted, so equal inputs always give the same bytes.
pub fn select_request(eligible: &[RouteRef], allowance_left: &[RouteRef]) -> Value {
    json!({"method": "route.select", "params": select_params(eligible, allowance_left)})
}

/// The `params` of [`select_request`]. Routing prices eligible routes listed in
/// `allowance_left` at zero. The list is always sent, empty when there are none.
pub fn select_params(eligible: &[RouteRef], allowance_left: &[RouteRef]) -> Value {
    let sorted = |routes: &[RouteRef]| {
        let mut routes = routes.to_vec();
        routes.sort();
        routes.dedup();
        routes.iter().map(RouteRef::to_json).collect::<Vec<_>>()
    };
    json!({
        "allowance_left": sorted(allowance_left),
        "consumer": CONSUMER,
        "eligible_routes": sorted(eligible),
        "kind": "search",
        "privacy": "remote_allowed",
        "requirements": {"iq": SEARCH_DEMAND_IQ},
    })
}

/// What routing chose for one select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub decision_id: String,
    pub route: RouteRef,
    price: Option<SearchPrice>,
    has_price_member: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchPrice {
    per_request: serde_json::Number,
    per_result: Option<serde_json::Number>,
}

impl Selection {
    pub(super) fn omits_price(&self) -> bool {
        !self.has_price_member
    }

    pub(super) fn prices_results(&self) -> bool {
        self.price
            .as_ref()
            .is_some_and(|price| price.per_result.is_some())
    }

    pub(super) fn estimate_nanos(
        &self,
        max_results: u8,
    ) -> Result<Option<u64>, super::WebSearchRefusal> {
        // Routing returns list prices even when the Tracker says a key has
        // credits left. Only the Tracker decides whether credits cover the cost.
        let Some(price) = self.price.as_ref() else {
            return Ok(None);
        };
        let per_request = price.per_request.as_f64().unwrap_or_default();
        let per_result = price
            .per_result
            .as_ref()
            .and_then(serde_json::Number::as_f64)
            .unwrap_or_default();
        let nanos = ((per_request + per_result * f64::from(max_results)) * 1_000_000_000.0).ceil();
        if nanos > cortexkit_role_budget::MAX_NANOS as f64 {
            return Err(super::WebSearchRefusal::RoutingUnavailable);
        }
        Ok((nanos > 0.0).then_some(nanos as u64))
    }
}

fn search_price(answer: &Value) -> Option<SearchPrice> {
    let price = answer.get("price")?;
    if price.get("basis").and_then(Value::as_str) != Some("metered") {
        return None;
    }
    let rate = |key| {
        price
            .get("rates")?
            .get(key)?
            .get("rate")?
            .as_number()
            .filter(|number| number.as_f64().is_some_and(|rate| rate >= 0.0))
            .cloned()
    };
    Some(SearchPrice {
        per_request: rate("request.per_request").unwrap_or_else(|| 0.into()),
        per_result: rate("output.per_result"),
    })
}

/// How one select ended.
#[derive(Debug, Clone, PartialEq)]
pub enum SelectOutcome {
    Selected(Selection),
    /// Routing found no adequate route among the eligible ones (`no_route`).
    NoRoute {
        reason: Option<String>,
    },
    /// Routing could not be reached or refused for another reason. The text
    /// is for the operator log only.
    Unavailable(String),
}

/// Read a `route.select` reply for a search (§16.4.2 `select_search.answer`).
pub fn read_select_reply(reply: Result<Value, RoutingCallError>) -> SelectOutcome {
    let body = match reply {
        Ok(body) => body,
        Err(RoutingCallError::Refused { code, detail, .. }) if code == "no_route" => {
            return SelectOutcome::NoRoute {
                reason: detail
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            }
        }
        Err(RoutingCallError::Refused { code, .. }) => {
            return SelectOutcome::Unavailable(format!("route.select refused: {code}"))
        }
        Err(RoutingCallError::Unreachable(why)) => return SelectOutcome::Unavailable(why),
    };
    let Some(answer) = result_of(&body) else {
        return SelectOutcome::Unavailable("route.select reply has no result".into());
    };
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_owned);
    let engine = answer.get("engine");
    match (
        text(answer.get("decision_id")),
        text(engine.and_then(|engine| engine.get("provider"))),
        text(engine.and_then(|engine| engine.get("model"))),
    ) {
        (Some(decision_id), Some(provider), Some(model)) if !decision_id.is_empty() => {
            SelectOutcome::Selected(Selection {
                decision_id,
                route: RouteRef { provider, model },
                price: search_price(answer),
                has_price_member: answer.get("price").is_some(),
            })
        }
        _ => SelectOutcome::Unavailable("route.select answer is malformed".into()),
    }
}

/// A routing reply's answer: the reply body must be exactly `{"result": ...}`.
fn result_of(body: &Value) -> Option<&Value> {
    let object = body.as_object()?;
    (object.len() == 1).then(|| object.get("result"))?
}

/// What plexus learned from `role.describe` about a router that serves search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct DescribeFacts {
    /// The router reads `attempt_outcome` on reports (§16.6).
    pub attempt_outcomes: bool,
    pub report_outcomes: bool,
    /// The router durably consumes body-bearing route facts from the bus.
    pub route_fact_stream: bool,
}

/// Read only routing's describe capability, never its catalog declaration.
pub fn routing_advertises_route_fact_stream(facts: DescribeFacts) -> bool {
    facts.route_fact_stream
}

pub type RouteFactPublish<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;

/// A body-capable publisher for `plexus.route_fact.v1`, without a reader token.
/// Success means durable acceptance with `Nats-Msg-Id` equal to `msg_id`.
pub trait RouteFactPublisher: Send + Sync {
    fn publish_event<'a>(
        &'a self,
        event: &'a str,
        version: u32,
        reader: Option<&'a str>,
        msg_id: &'a str,
        body: &'a [u8],
    ) -> RouteFactPublish<'a>;
}

/// Outcome and usage reports for one decision must not share a deduplication id.
/// Only the outcome form is sent here; other forms use direct `route.report` calls.
pub fn route_report_message_id(params: &Value) -> Option<String> {
    let decision = params.get("decision_id")?.as_str()?;
    if decision.is_empty() || !params.get("outcome").is_some_and(Value::is_string) {
        return None;
    }
    Some(format!("{decision}:outcome"))
}

/// Drain outside the search path; a failed publish leaves its row and the ones
/// after it for retry.
///
/// Accepted rows are deleted together at the end, also after a failed publish.
/// A stop before that publishes them once more, with the same message ids, and
/// the bus drops the repeats.
pub async fn drain_route_facts(
    store: &Arc<crate::PlexusStore>,
    publisher: &dyn RouteFactPublisher,
    limit: usize,
) -> Result<usize, String> {
    // Store calls wait for the disk and other writers, which must not hold up
    // the other tasks of an async worker.
    let db = Arc::clone(store);
    let rows = tokio::task::spawn_blocking(move || db.pending_route_facts(limit))
        .await
        .map_err(|_| "route_fact_read_join_failed")?
        .map_err(|error| error.to_string())?;
    let mut accepted = Vec::new();
    let mut failure = None;
    for row in rows {
        if let Err(error) = publisher
            .publish_event("route_fact", 1, None, &row.msg_id, row.body.as_bytes())
            .await
        {
            failure = Some(error);
            break;
        }
        accepted.push(row.msg_id);
    }
    let published = accepted.len();
    if published > 0 {
        let db = Arc::clone(store);
        tokio::task::spawn_blocking(move || db.delete_published_route_facts(&accepted))
            .await
            .map_err(|_| "route_fact_delete_join_failed")?
            .map_err(|error| error.to_string())?;
    }
    failure.map_or(Ok(published), Err)
}

/// Check a `role.describe` reply: the router must be a version 1 routing
/// provider that serves search selection over an eligible route subset.
pub fn read_describe_reply(
    reply: Result<Value, RoutingCallError>,
) -> Result<DescribeFacts, String> {
    let body = match reply {
        Ok(body) => body,
        Err(RoutingCallError::Refused { code, .. }) => {
            return Err(format!("role.describe refused: {code}"))
        }
        Err(RoutingCallError::Unreachable(why)) => return Err(why),
    };
    let answer = result_of(&body).ok_or("role.describe reply has no result")?;
    if answer.get("role").and_then(Value::as_str) != Some("routing")
        || answer.get("version").and_then(Value::as_u64) != Some(1)
    {
        return Err("role.describe does not describe routing version 1".into());
    }
    let listed = |member: &str, name: &str| {
        answer
            .get(member)
            .and_then(Value::as_array)
            .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(name)))
    };
    if !listed("kinds", "search") {
        return Err("routing does not list search in its kinds".into());
    }
    if let Some(missing) = REQUIRED_GROUPS
        .iter()
        .find(|group| !listed("capabilities", group))
    {
        return Err(format!("routing does not serve {missing}"));
    }
    Ok(DescribeFacts {
        attempt_outcomes: listed("capabilities", ATTEMPT_OUTCOMES_GROUP),
        report_outcomes: listed("capabilities", REPORT_OUTCOMES_GROUP),
        route_fact_stream: listed("capabilities", "route_fact_stream"),
    })
}

/// One attempt's outcome as reported to routing (§16.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptStatus {
    Served,
    /// The provider answered with no results. It still served the search.
    ServedEmpty,
    /// `retry_after_ms` is set only when the provider itself named the wait.
    Throttled {
        retry_after_ms: Option<u64>,
    },
    Unavailable,
    /// The provider refused the request itself (400 or 422); never counted
    /// against the route.
    Rejected,
    /// The provider refused the key.
    KeyRefused,
    /// The key's plan is used up.
    KeyUsedUp,
}

impl AttemptStatus {
    pub fn status(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::ServedEmpty => "served_empty",
            Self::Throttled { .. } => "throttled",
            Self::Unavailable => "unavailable",
            Self::Rejected | Self::KeyRefused | Self::KeyUsedUp => "rejected",
        }
    }

    /// The legacy `outcome` the contract pairs with each status.
    fn companion(self) -> &'static str {
        match self {
            Self::Served | Self::ServedEmpty => "completed",
            Self::Rejected | Self::KeyRefused | Self::KeyUsedUp => "cancelled",
            _ => "failed",
        }
    }
}

/// The `route.report` params for one attempt. A router that does not read
/// `attempt_outcome` is sent only the legacy `outcome`, since it would refuse
/// a member it does not read (§2).
///
/// A refused key and a used-up plan are facts about one key, and this module
/// pauses that key itself. Routing knows only the provider's route and must go
/// on offering it, for the key that the person puts in its place. So it hears
/// them in the form that it only writes down (`select_search.key_reports`), or
/// as a rejected request where it doesn't read that form.
pub fn report_params(decision_id: &str, status: AttemptStatus, facts: DescribeFacts) -> Value {
    match status {
        AttemptStatus::KeyRefused if facts.report_outcomes => {
            return json!({"decision_id": decision_id, "outcome": "refused",
                "refusal_class": "credential_refused"});
        }
        AttemptStatus::KeyUsedUp if facts.report_outcomes => {
            return json!({"decision_id": decision_id, "outcome": "failed",
                "runner_code": "quota_exhausted"});
        }
        _ => {}
    }
    let mut params = json!({"decision_id": decision_id, "outcome": status.companion()});
    if facts.attempt_outcomes {
        let mut outcome = json!({"status": status.status()});
        if let AttemptStatus::Throttled {
            retry_after_ms: Some(wait),
        } = status
        {
            outcome["retry_after_ms"] = json!(wait);
        }
        params["attempt_outcome"] = outcome;
    }
    params
}

/// Why the catalog named no single routing provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryFailure {
    None,
    Ambiguous,
}

/// The one routing provider in a catalog projected for discovery: a present,
/// nonce-verified entry whose capabilities provide `routing/v1`.
/// None or several is a failure; plexus never picks one of several.
pub fn routing_provider(modules: &Value) -> Result<String, DiscoveryFailure> {
    catalog_owner(modules, ROUTING_CAPABILITY)
}

pub(crate) fn catalog_owner(modules: &Value, capability: &str) -> Result<String, DiscoveryFailure> {
    catalog_owner_entry(modules, capability).map(|(module, _)| module.to_owned())
}

pub(crate) fn catalog_owner_entry<'a>(
    modules: &'a Value,
    capability: &str,
) -> Result<(&'a str, &'a Value), DiscoveryFailure> {
    let mut found = modules
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| CatalogEntry::deserialize(*entry).is_ok_and(|entry| entry.is_present()))
        .filter(|entry| entry.get("nonce_verified").and_then(Value::as_bool) == Some(true))
        .filter(|entry| {
            entry
                .pointer("/capabilities/provides")
                .and_then(Value::as_array)
                .is_some_and(|provides| {
                    provides
                        .iter()
                        .any(|value| value.as_str() == Some(capability))
                })
        })
        .filter_map(|entry| Some((entry.get("module_id")?.as_str()?, entry)))
        .filter(|(module, _)| !module.is_empty());
    match (found.next(), found.next()) {
        (Some(owner), None) => Ok(owner),
        (None, _) => Err(DiscoveryFailure::None),
        (Some(_), Some(_)) => Err(DiscoveryFailure::Ambiguous),
    }
}

/// Plexus's complete role-declaration map: its search consumer in the
/// `routing/v1` slot and the search routes it serves in the
/// `search-provider/v1` slot. Both the HELLO manifest and every later
/// redeclaration are built here, so the two can never disagree in shape.
pub fn role_declarations(routes: &[RouteRef]) -> BTreeMap<String, Map<String, Value>> {
    let mut routes = routes.to_vec();
    routes.sort();
    routes.dedup();
    let object = |value: Value| match value {
        Value::Object(map) => map,
        _ => unreachable!("built from an object literal"),
    };
    BTreeMap::from([
        (
            ROUTING_CAPABILITY.to_owned(),
            object(json!({"consumers": [
                {"name": CONSUMER, "kind": "search", "selectors": [SELECTOR]}
            ]})),
        ),
        (
            SEARCH_PROVIDER_SLOT.to_owned(),
            object(json!({"routes": routes.iter().map(RouteRef::to_json).collect::<Vec<_>>()})),
        ),
    ])
}

/// Every route in the provider table, in table order.
pub fn table_routes() -> Vec<RouteRef> {
    super::providers::SEARCH_ROUTES
        .iter()
        .map(|(_, provider, model)| RouteRef::new(*provider, *model))
        .collect()
}

/// The routes plexus can serve now: one per provider that has a routing
/// catalog row and a connection, owned by one of `principals`, whose status
/// can serve a search. Also returns, by name, the connected providers that
/// have no catalog row and so are not declared.
pub fn live_routes(
    store: &crate::storage::PlexusStore,
    principals: &[String],
) -> Result<(Vec<RouteRef>, Vec<&'static str>), cortexkit_store::StoreError> {
    let mut routes = std::collections::BTreeSet::new();
    let mut unrouted = std::collections::BTreeSet::new();
    for principal in principals {
        for summary in store.list_connections(principal)? {
            if !super::connection_status_can_search(&summary.status) {
                continue;
            }
            let Some(provider) = super::providers::PROVIDER_NAMES
                .iter()
                .find(|provider| provider.app_key == summary.app_key)
            else {
                continue;
            };
            match super::providers::search_route(provider.name) {
                Some((route_provider, model)) => {
                    routes.insert(RouteRef::new(route_provider, model));
                }
                None => {
                    unrouted.insert(provider.name);
                }
            }
        }
    }
    Ok((routes.into_iter().collect(), unrouted.into_iter().collect()))
}

/// The routing provider found in the daemon catalog, reached over this
/// module's own subc connection. The provider's module id is found once and
/// kept; a route that no longer opens (the module went away or was replaced)
/// forgets it, so the next call looks again.
pub struct CatalogRoutingPeer {
    route: std::sync::Arc<crate::github_identity::SubcPrefrontalRoutePeer>,
    provider: std::sync::Mutex<Option<String>>,
    /// The last look's result, kept apart from `provider` so a health report
    /// never waits behind a catalog read in progress.
    discovery: std::sync::Mutex<Option<Discovery>>,
}

impl CatalogRoutingPeer {
    pub fn new(
        route: impl Into<std::sync::Arc<crate::github_identity::SubcPrefrontalRoutePeer>>,
    ) -> Self {
        Self {
            route: route.into(),
            provider: std::sync::Mutex::new(None),
            discovery: std::sync::Mutex::new(None),
        }
    }

    fn provider(&self, timeout: Duration) -> Result<String, RoutingCallError> {
        let mut cached = self
            .provider
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(module) = cached.as_ref() {
            return Ok(module.clone());
        }
        let modules = self.route.catalog_modules(timeout).ok();
        let discovery = Discovery::of(modules.as_ref(), crate::storage::now_ms());
        *self
            .discovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(discovery.clone());
        let module = match discovery.outcome {
            DiscoveryOutcome::Found => discovery.provider.unwrap_or_default(),
            DiscoveryOutcome::Unreachable => {
                return Err(RoutingCallError::Unreachable(
                    "the daemon catalog could not be read".into(),
                ))
            }
            DiscoveryOutcome::None => {
                return Err(RoutingCallError::Unreachable(
                    "the daemon catalog lists no routing provider".into(),
                ))
            }
            DiscoveryOutcome::Several => {
                return Err(RoutingCallError::Unreachable(
                    "the daemon catalog lists more than one routing provider".into(),
                ))
            }
        };
        *cached = Some(module.clone());
        Ok(module)
    }
}

impl RoutingPeer for CatalogRoutingPeer {
    fn last_discovery(&self) -> Option<Discovery> {
        self.discovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn call(
        &self,
        method: &str,
        params: Value,
        scope: Option<&CallScope>,
        timeout: Duration,
    ) -> Result<Value, RoutingCallError> {
        let started = std::time::Instant::now();
        let module = self.provider(timeout)?;
        let remaining = timeout.saturating_sub(started.elapsed());
        match self
            .route
            .call_module(&module, method, params, scope, remaining)
        {
            Ok(reply) => Ok(reply),
            Err(crate::github_identity::ModuleCallError::Refused { code, .. })
                if matches!(code.as_str(), "unknown_module" | "target_unavailable") =>
            {
                *self
                    .provider
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                Err(RoutingCallError::Unreachable(format!(
                    "the route to routing provider {module} did not open ({code})"
                )))
            }
            Err(crate::github_identity::ModuleCallError::Refused {
                code,
                message,
                detail,
            }) => Err(RoutingCallError::Refused {
                code,
                message,
                detail: detail.unwrap_or_else(|| json!({})),
            }),
            Err(crate::github_identity::ModuleCallError::NoAnswer) => {
                Err(RoutingCallError::Unreachable(format!(
                    "routing provider {module} did not answer {method}"
                )))
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod fake;

#[cfg(test)]
mod tests;
