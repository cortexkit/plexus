//! Spending Tracker checks for paid web-search attempts.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cortexkit_role_budget as contract;
use serde::Deserialize;

use super::WebSearchRefusal;
use crate::github_identity::SubcPrefrontalRoutePeer;
use crate::transport::TransmissionState;

const TIMEOUT: Duration = Duration::from_millis(300);
const ALLOWANCE_LEFT: &str = "allowance.left";

mod credits;
mod route;
#[cfg(test)]
mod tests;
use credits::{Answered, Credits};
use route::{Discovery, VerdictFailure, WarmRoute};

pub use crate::usage::Attribution;

pub struct CatalogBudgetPeer {
    endpoint: Endpoint,
    outage: AtomicBool,
    credits: Arc<Credits>,
    unknown_limits: Mutex<HashSet<(&'static str, String)>>,
    /// Whose last answer was a limit or a card, for which key, and when that
    /// limit starts anew. Without an answer a search goes on, but not after a
    /// "no" or a "wait".
    stopped: Mutex<HashMap<Payer, i64>>,
}

/// The Fonso, the project and the key that a limit can count for.
type Payer = (Option<String>, Option<String>, Option<String>);

enum Endpoint {
    Catalog {
        warm: WarmRoute,
        route: Arc<SubcPrefrontalRoutePeer>,
    },
    #[cfg(any(test, feature = "test-support"))]
    StandIn {
        card_wait: bool,
        unpriced: bool,
        respond: BudgetStandIn,
    },
    /// A catalog route's cache with no connection behind it, so tests can
    /// drive catalog changes and count the spend checks that reach the route.
    #[cfg(test)]
    Cached {
        cache: Mutex<route::RouteCache>,
        calls: std::sync::atomic::AtomicUsize,
    },
}

/// A test-only Tracker that speaks raw budget/v1 frames.
#[cfg(any(test, feature = "test-support"))]
pub type BudgetStandIn = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

impl CatalogBudgetPeer {
    pub fn new(route: Arc<SubcPrefrontalRoutePeer>) -> Self {
        Self {
            endpoint: Endpoint::Catalog {
                warm: WarmRoute::start(&route),
                route,
            },
            outage: AtomicBool::new(false),
            credits: Credits::new(credits::FRESH_FOR),
            unknown_limits: Mutex::default(),
            stopped: Mutex::default(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn stand_in_for_test(card_wait: bool, respond: BudgetStandIn) -> Self {
        Self::stand_in_with_unpriced_for_test(card_wait, false, respond)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn stand_in_with_unpriced_for_test(
        card_wait: bool,
        unpriced: bool,
        respond: BudgetStandIn,
    ) -> Self {
        Self {
            endpoint: Endpoint::StandIn {
                card_wait,
                unpriced,
                respond,
            },
            outage: AtomicBool::default(),
            // A stand-in is asked for every search, so that a test can change
            // its answer between two of them.
            credits: Credits::new(Duration::ZERO),
            unknown_limits: Mutex::default(),
            stopped: Mutex::default(),
        }
    }

    pub(super) fn tracker_absent(&self) -> bool {
        match &self.endpoint {
            Endpoint::Catalog { warm, .. } => warm.tracker_absent(),
            #[cfg(any(test, feature = "test-support"))]
            Endpoint::StandIn { .. } => false,
            #[cfg(test)]
            Endpoint::Cached { cache, .. } => cache.lock().unwrap().tracker_absent(),
        }
    }

    fn tracker_last_read_absent(&self) -> bool {
        match &self.endpoint {
            Endpoint::Catalog { warm, .. } => warm.tracker_last_read_absent(),
            #[cfg(any(test, feature = "test-support"))]
            Endpoint::StandIn { .. } => false,
            #[cfg(test)]
            Endpoint::Cached { cache, .. } => cache.lock().unwrap().tracker_last_read_absent(),
        }
    }

    /// Which of `credentials` have free searches left this month.
    pub(super) fn credits_left(&self, credentials: BTreeSet<&str>) -> HashSet<String> {
        if credentials.is_empty() {
            return HashSet::new();
        }
        let credentials: Vec<String> = credentials
            .into_iter()
            .take(64)
            .map(str::to_owned)
            .collect();
        let request = route::request_body(
            ALLOWANCE_LEFT,
            &serde_json::json!({"credentials": credentials}),
        );
        self.credits
            .left(credentials, |answered| self.ask(request, answered))
    }

    /// Send a question whose answer nothing waits for here.
    fn ask(&self, body: Vec<u8>, answered: Answered) {
        match &self.endpoint {
            Endpoint::Catalog { warm, .. } => warm.ask(body, credits::ASK_TIMEOUT, answered),
            #[cfg(any(test, feature = "test-support"))]
            Endpoint::StandIn { respond, .. } => answered(respond(&body)),
            #[cfg(test)]
            Endpoint::Cached { .. } => answered(None),
        }
    }

    pub(super) fn check(
        &self,
        attempt_id: &str,
        est_cost_nanos: Option<u64>,
        attribution: Option<&Attribution>,
        credential_id: Option<String>,
        wait_for_spending_card: bool,
        charge_basis: crate::usage::ChargeBasis,
    ) -> Result<Check<'_>, WebSearchRefusal> {
        if self.tracker_absent() || charge_basis == crate::usage::ChargeBasis::SubscriptionIncluded
        {
            return Ok(Check::Allow(None));
        }
        let request = SearchVerdictRequest::new(
            format!("plexus:ws:{attempt_id}"),
            contract::Kind::Search,
            est_cost_nanos,
            attribution,
            credential_id,
        );
        let (owner, decision) = match self.call_verdict(&request, None, wait_for_spending_card) {
            Ok(verdict) => verdict,
            Err(VerdictFailure::UnpricedUnsupported) => return Ok(Check::Allow(None)),
            Err(why) => {
                // While a new catalog generation is being read, the route still
                // holds the owner lookup from the previous read. If that read
                // found no Tracker, a missing owner is expected and is not an
                // outage worth a warning.
                let expected =
                    matches!(why, VerdictFailure::OwnerAbsent) && self.tracker_last_read_absent();
                if !expected && !self.outage.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        target: "search",
                        error = %why,
                        "Spending Tracker unavailable; paid web searches are proceeding without a spend verdict"
                    );
                }
                let stopped = self.stopped().get(&request.payer()).copied();
                if !expected && stopped.is_some_and(|until| crate::storage::now_ms() < until) {
                    return Err(WebSearchRefusal::SpendLimitUnconfirmed);
                }
                return Ok(Check::Allow(None));
            }
        };
        if self.outage.swap(false, Ordering::Relaxed) {
            tracing::info!(
                target: "search",
                "Spending Tracker recovered; paid web searches are receiving spend verdicts again"
            );
        }
        match decision {
            Decision::Allow(hold_id) => Ok(Check::Allow(self.hold(
                owner.module,
                request.request_id(),
                hold_id,
            ))),
            Decision::Refuse(detail) => Err(WebSearchRefusal::SpendLimitReached { detail }),
            Decision::Pending { limit, card_id } => Ok(Check::Pending(Box::new(SpendingCard {
                owner: owner.module,
                request,
                limit,
                card_id,
            }))),
        }
    }

    fn stopped(&self) -> std::sync::MutexGuard<'_, HashMap<Payer, i64>> {
        self.stopped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn recheck(&self, card: &SpendingCard) -> Result<Check<'_>, RecheckFailure> {
        let (owner, decision) = self.call_verdict(&card.request, Some(&card.owner), true)?;
        match decision {
            Decision::Allow(hold_id) => Ok(Check::Allow(self.hold(
                owner.module,
                card.request.request_id(),
                hold_id,
            ))),
            Decision::Refuse(detail) => Err(RecheckFailure::Refused(detail)),
            // A newly filed card cannot substitute for the one the caller reviewed.
            Decision::Pending { card_id, .. } if card_id != card.card_id => {
                Err(RecheckFailure::Refused(None))
            }
            Decision::Pending { limit, card_id } => Ok(Check::Pending(Box::new(SpendingCard {
                limit,
                card_id,
                ..card.clone()
            }))),
        }
    }

    pub(super) fn withdraw(&self, owner: &str, request_id: &str) -> bool {
        let body = route::request_body(
            contract::WITHDRAW,
            &contract::WithdrawRequest::new(request_id),
        );
        self.call(body, Some(owner), false)
            .is_ok_and(|(_, reply)| contract::decode_withdraw_reply(&reply).is_ok())
    }

    fn call(
        &self,
        body: Vec<u8>,
        card_owner: Option<&str>,
        unpriced: bool,
    ) -> Result<(Discovery, Vec<u8>), VerdictFailure> {
        match &self.endpoint {
            Endpoint::Catalog { warm, .. } => warm.call(body, card_owner, unpriced),
            #[cfg(any(test, feature = "test-support"))]
            Endpoint::StandIn {
                card_wait,
                unpriced: supported,
                respond,
            } => {
                if unpriced && !supported {
                    return Err(VerdictFailure::UnpricedUnsupported);
                }
                if card_owner.is_some() && !*card_wait {
                    return Err(VerdictFailure::CardWaitUnsupported);
                }
                let reply = respond(&body).ok_or(VerdictFailure::Transport)?;
                Ok((
                    Discovery {
                        module: "tracker".into(),
                        card_wait: *card_wait,
                        unpriced: *supported,
                    },
                    reply,
                ))
            }
            #[cfg(test)]
            Endpoint::Cached { cache, calls } => {
                calls.fetch_add(1, Ordering::Relaxed);
                cache.lock().unwrap().owner_for_call(unpriced)?;
                // This test endpoint has no connection, so even a cached owner
                // cannot answer.
                Err(VerdictFailure::Transport)
            }
        }
    }

    fn hold(&self, owner: String, request_id: &str, hold_id: Option<String>) -> Option<Hold<'_>> {
        hold_id.map(|hold_id| Hold {
            peer: self,
            owner,
            request_id: request_id.to_owned(),
            hold_id,
        })
    }

    fn call_verdict(
        &self,
        request: &SearchVerdictRequest,
        card_owner: Option<&str>,
        read_pending: bool,
    ) -> Result<(Discovery, Decision), VerdictFailure> {
        let (owner, reply) = self.call(
            route::request_body(contract::VERDICT, request),
            card_owner,
            matches!(request, SearchVerdictRequest::Unpriced(_)),
        )?;
        let verdict = contract::decode_verdict_reply(&reply).map_err(|_| VerdictFailure::Decode)?;
        let decision = decision_from_verdict(
            verdict,
            owner.card_wait && read_pending,
            card_owner.is_some(),
            |field, value| {
                let first = self
                    .unknown_limits
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert((field, value.to_owned()));
                if first {
                    tracing::warn!(
                        target: "search",
                        limit = field,
                        %value,
                        "Spending Tracker returned an unrecognized limit; paid web search refused"
                    );
                }
            },
        )
        .ok_or(VerdictFailure::Decode)?;
        let limit = match &decision {
            Decision::Allow(_) => {
                self.stopped().remove(&request.payer());
                return Ok((owner, decision));
            }
            Decision::Refuse(detail) => detail.as_ref().map(|detail| &detail.limit),
            Decision::Pending { limit, .. } => Some(limit),
        };
        let until = limit.map_or(i64::MAX, |limit| {
            i64::try_from(limit.resets_at_ms).unwrap_or(i64::MAX)
        });
        self.stopped().insert(request.payer(), until);
        Ok((owner, decision))
    }
}

#[derive(Deserialize)]
struct AllowanceBalances {
    #[serde(rename = "month")]
    _month: String,
    #[serde(rename = "time_zone")]
    _time_zone: String,
    keys: Vec<KeyBalance>,
}

#[derive(Deserialize)]
struct KeyBalance {
    credential: String,
    status: String,
    left: Option<String>,
}

fn decode_allowance_left_reply(body: &[u8]) -> Option<HashSet<String>> {
    // The pinned budget crate exposes decoders for its own methods only.
    // An allowance reply uses the same bare object with a sole `result` member.
    let reply: serde_json::Value = serde_json::from_slice(body).ok()?;
    let envelope = reply.as_object().filter(|envelope| envelope.len() == 1)?;
    let result = envelope.get("result")?;
    result.as_object()?;
    let balances = AllowanceBalances::deserialize(result).ok()?;
    Some(
        balances
            .keys
            .into_iter()
            .filter(|key| {
                key.status == "active"
                    && key
                        .left
                        .as_deref()
                        .and_then(|left| left.parse::<f64>().ok())
                        .is_some_and(|left| left.is_finite() && left > 0.0)
            })
            .map(|key| key.credential)
            .collect(),
    )
}

pub(super) enum Check<'a> {
    Allow(Option<Hold<'a>>),
    Pending(Box<SpendingCard>),
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub(super) struct SpendingCard {
    pub(super) owner: String,
    pub(super) request: SearchVerdictRequest,
    pub(super) limit: contract::SpendLimit,
    pub(super) card_id: String,
}

/// Store the same params we send to the Tracker. Parked searches from before
/// unpriced checks already store a plain verdict request object here.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(untagged)]
pub(super) enum SearchVerdictRequest {
    Priced(contract::VerdictRequest),
    Unpriced(contract::UnpricedVerdictRequest),
}

impl SearchVerdictRequest {
    /// `credential_id` is the vault's name of the key that will pay, as the
    /// usage report names it. The Tracker checks a key's own limit, and takes
    /// off its free amount, only for a question that names the key.
    fn new(
        request_id: String,
        kind: contract::Kind,
        est_cost_nanos: Option<u64>,
        attribution: Option<&Attribution>,
        credential_id: Option<String>,
    ) -> Self {
        let Attribution {
            agent_id,
            project_id,
        } = attribution.cloned().unwrap_or_default();
        if let Some(nanos) = est_cost_nanos {
            let mut request = contract::VerdictRequest::new(request_id, kind, nanos);
            request.agent_id = agent_id;
            request.project_id = project_id;
            request.credential_id = credential_id;
            Self::Priced(request)
        } else {
            let mut request = contract::UnpricedVerdictRequest::new(request_id, kind);
            request.agent_id = agent_id;
            request.project_id = project_id;
            request.credential_id = credential_id;
            Self::Unpriced(request)
        }
    }

    pub(super) fn request_id(&self) -> &str {
        match self {
            Self::Priced(request) => &request.request_id,
            Self::Unpriced(request) => &request.request_id,
        }
    }

    fn payer(&self) -> Payer {
        let Attribution {
            agent_id,
            project_id,
        } = self.attribution();
        let credential_id = match self {
            Self::Priced(request) => &request.credential_id,
            Self::Unpriced(request) => &request.credential_id,
        };
        (agent_id, project_id, credential_id.clone())
    }

    pub(super) fn attribution(&self) -> Attribution {
        let (agent_id, project_id) = match self {
            Self::Priced(request) => (&request.agent_id, &request.project_id),
            Self::Unpriced(request) => (&request.agent_id, &request.project_id),
        };
        Attribution {
            agent_id: agent_id.clone(),
            project_id: project_id.clone(),
        }
    }
}

impl<'de> Deserialize<'de> for SearchVerdictRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let params = serde_json::Value::deserialize(deserializer)?;
        match contract::decode_verdict_ask(&params).map_err(|error| {
            serde::de::Error::custom(format!("invalid budget field {}", error.field))
        })? {
            contract::VerdictAsk::Priced(request) => Ok(Self::Priced(request)),
            contract::VerdictAsk::Unpriced(request) => Ok(Self::Unpriced(request)),
            _ => Err(serde::de::Error::custom("unsupported budget request")),
        }
    }
}

pub(super) enum RecheckFailure {
    Unavailable,
    Unsupported,
    Refused(Option<Box<contract::SpendLimitReached>>),
}

impl From<VerdictFailure> for RecheckFailure {
    fn from(error: VerdictFailure) -> Self {
        if matches!(error, VerdictFailure::CardWaitUnsupported) {
            Self::Unsupported
        } else {
            Self::Unavailable
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Allow(Option<String>),
    Refuse(Option<Box<contract::SpendLimitReached>>),
    Pending {
        limit: contract::SpendLimit,
        card_id: String,
    },
}

fn decision_from_verdict(
    verdict: contract::Verdict,
    card_wait: bool,
    continuing: bool,
    mut unknown: impl FnMut(&'static str, &str),
) -> Option<Decision> {
    let (limit, card_id) = match verdict {
        contract::Verdict::Allow { hold_id, .. } => return Some(Decision::Allow(hold_id)),
        contract::Verdict::Refuse { limit, .. } => (limit, None),
        contract::Verdict::Pending {
            mut limit, card_id, ..
        } => {
            // The reason describes a final refusal, not a pending verdict.
            limit.reason = None;
            if card_wait {
                return Some(Decision::Pending { limit, card_id });
            }
            (limit, Some(card_id))
        }
        _ => return None,
    };

    // An unrecognized scope or period is still a spending limit, even if
    // Plexus cannot relay its detail to the search caller.
    let mut unknown_limit = false;
    if let contract::Scope::Other(scope) = &limit.scope {
        unknown("scope", scope);
        unknown_limit = true;
    }
    if let contract::Period::Other(period) = &limit.period {
        unknown("period", period);
        unknown_limit = true;
    }
    if unknown_limit && !continuing {
        return Some(Decision::Refuse(None));
    }

    let mut detail = contract::SpendLimitReached::new(limit);
    detail.card_id = card_id;
    Some(Decision::Refuse(Some(Box::new(detail))))
}

pub(super) struct Hold<'a> {
    peer: &'a CatalogBudgetPeer,
    owner: String,
    request_id: String,
    hold_id: String,
}

impl Hold<'_> {
    pub(super) fn request_id(&self) -> &str {
        &self.request_id
    }

    pub(super) fn finish(self, transmission: TransmissionState) {
        // An unknown outcome might have spent the hold, just like a sent call.
        if transmission == TransmissionState::NotSent {
            let request = contract::ReleaseRequest::new(self.hold_id);
            let reply = match &self.peer.endpoint {
                Endpoint::Catalog { route, .. } => route
                    .call_module_raw(
                        &self.owner,
                        contract::RELEASE,
                        serde_json::to_value(&request).expect("a hold id is a JSON string"),
                        None,
                        TIMEOUT,
                    )
                    .ok(),
                #[cfg(any(test, feature = "test-support"))]
                Endpoint::StandIn { respond, .. } => {
                    respond(&route::request_body(contract::RELEASE, &request))
                }
                #[cfg(test)]
                Endpoint::Cached { .. } => None,
            };
            if let Some(reply) = reply {
                let _ = contract::decode_release_reply(&reply);
            }
        }
    }
}
