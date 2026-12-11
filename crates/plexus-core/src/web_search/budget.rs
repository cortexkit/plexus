//! Spending Tracker checks for paid web-search attempts.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cortexkit_role_budget as contract;
use serde_json::Value;
use subc_protocol::scope::{ScopeKind, ScopeStamp};

use super::{routing, WebSearchRefusal};
use crate::github_identity::SubcPrefrontalRoutePeer;
use crate::transport::TransmissionState;

const TIMEOUT: Duration = Duration::from_millis(300);

/// Attribution only. Budget checks do not borrow the caller's authority.
#[derive(Clone)]
pub struct Attribution {
    agent_id: Option<String>,
    project_id: Option<String>,
}

impl Attribution {
    pub fn from_stamp(stamp: &ScopeStamp) -> Self {
        Self {
            agent_id: if stamp.kind == ScopeKind::Worker {
                stamp.attributes.on_behalf_of_agent.clone()
            } else {
                stamp.attributes.agent_id.clone()
            },
            project_id: stamp.project_id.clone(),
        }
    }
}

pub struct CatalogBudgetPeer {
    route: Arc<SubcPrefrontalRoutePeer>,
    outage: AtomicBool,
    unknown_limits: Mutex<HashSet<(&'static str, String)>>,
}

impl CatalogBudgetPeer {
    pub fn new(route: Arc<SubcPrefrontalRoutePeer>) -> Self {
        Self {
            route,
            outage: AtomicBool::new(false),
            unknown_limits: Mutex::default(),
        }
    }

    pub(super) fn check(
        &self,
        attempt_id: &str,
        est_cost_nanos: u64,
        attribution: Option<&Attribution>,
    ) -> Result<Option<Hold<'_>>, WebSearchRefusal> {
        let mut request = contract::VerdictRequest::new(
            format!("plexus:ws:{attempt_id}"),
            contract::Kind::Search,
            est_cost_nanos,
        );
        if let Some(attribution) = attribution {
            request.agent_id.clone_from(&attribution.agent_id);
            request.project_id.clone_from(&attribution.project_id);
        }
        let Some((owner, decision)) = self.call_verdict(&request) else {
            if !self.outage.swap(true, Ordering::Relaxed) {
                diag!(warn web_search: "Spending Tracker unavailable; paid web searches are proceeding without a spend verdict");
            }
            return Ok(None);
        };
        self.outage.store(false, Ordering::Relaxed);
        match decision {
            Decision::Allow(hold_id) => Ok(hold_id.map(|hold_id| Hold {
                peer: self,
                owner,
                request_id: request.request_id,
                hold_id,
            })),
            Decision::Refuse(detail) => Err(WebSearchRefusal::SpendLimitReached { detail }),
        }
    }

    fn call_verdict(&self, request: &contract::VerdictRequest) -> Option<(String, Decision)> {
        let params = serde_json::to_value(request).ok()?;
        let started = Instant::now();
        let modules = self.route.catalog_modules(TIMEOUT).ok()?;
        let owner = routing::catalog_owner(&modules, contract::CONTRACT).ok()?;
        let remaining = TIMEOUT.checked_sub(started.elapsed())?;
        let body = self
            .route
            .call_module(&owner, contract::VERDICT, params, None, remaining)
            .ok()?;
        let decision = read_verdict(body, |field, value| {
            let first = self
                .unknown_limits
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert((field, value.to_owned()));
            if first {
                diag!(warn web_search: "Spending Tracker returned unrecognized limit {field} {value:?}; paid web search refused");
            }
        })?;
        Some((owner, decision))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Allow(Option<String>),
    Refuse(Option<contract::SpendLimitReached>),
}

fn read_verdict(body: Value, mut unknown: impl FnMut(&'static str, &str)) -> Option<Decision> {
    if matches!(
        body.get("decision").and_then(Value::as_str),
        Some("refuse" | "pending")
    ) {
        // The published wire types have closed enums. A new limit kind is
        // still a delivered refusal, not a reason to run the search unchecked.
        let mut unreadable_limit = false;
        for (field, known) in [
            ("scope", &["alfonso", "project", "overall", "sign_in"][..]),
            ("period", &["day", "month"][..]),
        ] {
            if let Some(value) = body
                .get("limit")
                .and_then(|limit| limit.get(field))
                .and_then(Value::as_str)
            {
                if !known.contains(&value) {
                    unknown(field, value);
                    unreadable_limit = true;
                }
            }
        }
        if unreadable_limit {
            return Some(Decision::Refuse(None));
        }
    }
    match serde_json::from_value(body).ok()? {
        contract::Verdict::Allow { hold_id, .. } => Some(Decision::Allow(hold_id)),
        contract::Verdict::Refuse { limit, .. } => Some(Decision::Refuse(Some(
            contract::SpendLimitReached::new(limit),
        ))),
        contract::Verdict::Pending { limit, card_id, .. } => Some(Decision::Refuse(Some(
            contract::SpendLimitReached::new(limit).with_card_id(card_id),
        ))),
        _ => None,
    }
}

pub(super) struct Hold<'a> {
    peer: &'a CatalogBudgetPeer,
    owner: String,
    request_id: String,
    hold_id: String,
}

impl Hold<'_> {
    pub(super) fn finish(self, transmission: TransmissionState) {
        if transmission == TransmissionState::NotSent {
            let params = serde_json::to_value(contract::ReleaseRequest::new(self.hold_id))
                .expect("a hold id is a JSON string");
            let _ =
                self.peer
                    .route
                    .call_module(&self.owner, contract::RELEASE, params, None, TIMEOUT);
        } else {
            // Usage reporting belongs here. The owner matches spend by the
            // verdict's request id, not by the hold id. OutcomeUnknown may
            // have spent, so it must not release the hold.
            let _usage_match = (self.request_id, self.hold_id);
        }
    }
}
