//! Spending Tracker checks for paid web-search attempts.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cortexkit_role_budget as contract;

use super::WebSearchRefusal;
use crate::github_identity::SubcPrefrontalRoutePeer;
use crate::transport::TransmissionState;

const TIMEOUT: Duration = Duration::from_millis(300);

mod route;
#[cfg(test)]
mod tests;
use route::{VerdictFailure, WarmRoute};

pub use crate::usage::Attribution;

pub struct CatalogBudgetPeer {
    warm: WarmRoute,
    route: Arc<SubcPrefrontalRoutePeer>,
    outage: AtomicBool,
    unknown_limits: Mutex<HashSet<(&'static str, String)>>,
}

impl CatalogBudgetPeer {
    pub fn new(route: Arc<SubcPrefrontalRoutePeer>) -> Self {
        Self {
            warm: WarmRoute::start(&route),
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
        let (owner, decision) = match self.call_verdict(&request) {
            Ok(verdict) => verdict,
            Err(why) => {
                if !self.outage.swap(true, Ordering::Relaxed) {
                    diag!(warn web_search: "Spending Tracker unavailable; paid web searches are proceeding without a spend verdict ({why})");
                }
                return Ok(None);
            }
        };
        if self.outage.swap(false, Ordering::Relaxed) {
            diag!(info web_search: "Spending Tracker recovered; paid web searches are receiving spend verdicts again");
        }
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

    fn call_verdict(
        &self,
        request: &contract::VerdictRequest,
    ) -> Result<(String, Decision), VerdictFailure> {
        let (owner, verdict) = self.warm.verdict(request)?;
        let decision = decision_from_verdict(verdict, |field, value| {
            let first = self
                .unknown_limits
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert((field, value.to_owned()));
            if first {
                diag!(warn web_search: "Spending Tracker returned unrecognized limit {field} {value:?}; paid web search refused");
            }
        })
        .ok_or(VerdictFailure::Decode)?;
        Ok((owner, decision))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Allow(Option<String>),
    Refuse(Option<Box<contract::SpendLimitReached>>),
}

fn decision_from_verdict(
    verdict: contract::Verdict,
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
    if unknown_limit {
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
            let params = serde_json::to_value(contract::ReleaseRequest::new(self.hold_id))
                .expect("a hold id is a JSON string");
            if let Ok(reply) = self.peer.route.call_module_raw(
                &self.owner,
                contract::RELEASE,
                params,
                None,
                TIMEOUT,
            ) {
                let _ = contract::decode_release_reply(&reply);
            }
        }
    }
}
