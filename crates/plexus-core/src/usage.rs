//! Usage sent to the Spending Tracker. Plexus reports measurements, not prices.

use serde::Serialize;
use subc_protocol::scope::{ScopeKind, ScopeStamp};

mod drain;
pub use drain::UsageDrain;

pub const INGEST: &str = "spend.event.ingest";

// Match the Spending Tracker's billed keys: request.per_request and output.per_result.
const MEASUREMENT_KEYS: [(&str, &str); 2] = [("request", "request"), ("output", "result")];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargeBasis {
    #[default]
    MeteredApi,
    SubscriptionIncluded,
}

/// Attribution only; not authority to borrow the caller's route scope.
#[derive(Clone, Debug, Default, serde::Deserialize, PartialEq, Eq, Serialize)]
pub struct Attribution {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) project_id: Option<String>,
}

impl Attribution {
    /// A worker's spending is its Fonso's. So is that of a side chat, whatever
    /// its kind, if the service bills it to the Fonso's session.
    pub fn from_stamp(stamp: &ScopeStamp) -> Self {
        Self {
            agent_id: if stamp.kind == ScopeKind::Worker || stamp.billed_to_parent {
                stamp.attributes.on_behalf_of_agent.clone()
            } else {
                stamp.attributes.agent_id.clone()
            },
            project_id: stamp.project_id.clone(),
        }
    }

    fn known(&self) -> bool {
        self.agent_id.is_some() || self.project_id.is_some()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum MeasurementKind {
    Billed,
    Observed,
}

#[derive(Serialize)]
struct Measurement {
    kind: MeasurementKind,
    quantity_exponent: i64,
    quantity_units: usize,
    role: &'static str,
    source: &'static str,
    unit: &'static str,
}

impl Measurement {
    fn new(
        (role, unit): (&'static str, &'static str),
        quantity_units: usize,
        kind: MeasurementKind,
    ) -> Self {
        Self {
            kind,
            quantity_exponent: 0,
            quantity_units,
            role,
            source: "plexus",
            unit,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Report<'a> {
    // The vault credential id the vendor key was resolved from. The Tracker
    // reads the sign-in method from its prefix (the part before the first
    // `:`) to decide whether the call is billed per use. Absent when the call
    // used no stored credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_selection: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    budget_request_id: Option<&'a str>,
    measurements: Vec<Measurement>,
    model: &'a str,
    occurred_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<&'a Attribution>,
    producer: &'static str,
    pub(crate) producer_ref: &'a str,
    provider: &'a str,
}

impl<'a> Report<'a> {
    pub(crate) fn request(
        producer_ref: &'a str,
        provider: &'a str,
        model: &'a str,
        occurred_at_ms: i64,
        owner: Option<&'a Attribution>,
    ) -> Self {
        Self {
            auth_selection: None,
            budget_request_id: None,
            measurements: vec![Measurement::new(
                MEASUREMENT_KEYS[0],
                1,
                MeasurementKind::Billed,
            )],
            model,
            occurred_at_ms,
            owner: owner.filter(|owner| owner.known()),
            producer: "plexus",
            producer_ref,
            provider,
        }
    }

    /// Name the vault credential the call was sent with, as dispatch resolved it.
    pub(crate) fn with_auth_selection(mut self, credential_id: Option<&'a str>) -> Self {
        self.auth_selection = credential_id;
        self
    }

    /// Link the budget request that allowed this use, never its hold ID.
    pub(crate) fn with_budget_request(mut self, budget_request_id: Option<&'a str>) -> Self {
        self.budget_request_id = budget_request_id;
        self
    }

    /// A missing result count is not zero: the vendor might have processed the call.
    pub(crate) fn with_result_count(
        mut self,
        results: Option<usize>,
        results_priced: bool,
    ) -> Self {
        if let Some(results) = results {
            // An unpriced billed measurement would keep the search hold open.
            // Observed measurements retain the count without requesting a charge.
            let kind = if results_priced {
                MeasurementKind::Billed
            } else {
                MeasurementKind::Observed
            };
            self.measurements
                .push(Measurement::new(MEASUREMENT_KEYS[1], results, kind));
        }
        self
    }
}
