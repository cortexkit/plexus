//! Answering a vendor's in-call approval request (MCP 2026-07-28 Multi
//! Round-Trip Requests with a form elicitation) once, for a call the person
//! already approved.
//!
//! The person sees one consent surface: Service Connections' own card, filed
//! before anything reaches the vendor. When the vendor then pauses that same
//! call to ask for approval, asking the person a second time would only repeat
//! the question, so the transport answers "allow once" for them. It does so
//! only when governance says the person consented to this exact dispatch, and
//! only for the one request shape the connector's reviewed manifest declared.
//! Every other request ends the call: nothing has run on the vendor side yet.
//!
//! A call that ran without a card has no consent to answer with. If the
//! vendor's request is the declared one, the transport reports that only the
//! consent is missing, and governance may file a card and send the call again.

use serde_json::{json, Value};

use crate::manifest::ApprovalChallenge;
use crate::transport::{DispatchConsent, VendorApprovalRecord};

/// What governance established about the call, and where the transport
/// reports what it did with an approval request.
pub(crate) struct CallApproval<'a> {
    pub(crate) consent: DispatchConsent,
    pub(crate) record: &'a VendorApprovalRecord,
}

/// Why an approval request was not answered. Each spelling is a fixed code
/// for the operator log; none carries the vendor's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unanswerable {
    /// The connector's manifest declares no approval request it may answer.
    Undeclared,
    /// The person did not consent to this exact call.
    NoConsent,
    NotOneRequest,
    NotFormElicitation,
    SchemaMismatch,
    NoAllowOnce,
    InvalidRequestState,
    /// The vendor asked again after the one answer; answering is never looped.
    SecondChallenge,
}

impl Unanswerable {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Undeclared => "undeclared",
            Self::NoConsent => "no_consent",
            Self::NotOneRequest => "not_one_request",
            Self::NotFormElicitation => "not_form_elicitation",
            Self::SchemaMismatch => "schema_mismatch",
            Self::NoAllowOnce => "no_allow_once",
            Self::InvalidRequestState => "invalid_request_state",
            Self::SecondChallenge => "second_challenge",
        }
    }
}

/// The key of the single approval request in an `input_required` result, if
/// it is exactly the declared form: one request, a form elicitation, whose
/// schema asks for only the declared property as a string choice that
/// offers the declared allow-once value.
pub(super) fn answerable_key<'a>(
    result: &'a Value,
    challenge: &ApprovalChallenge,
) -> Result<&'a str, Unanswerable> {
    let requests = result
        .get("inputRequests")
        .and_then(Value::as_object)
        .filter(|requests| requests.len() == 1)
        .ok_or(Unanswerable::NotOneRequest)?;
    let (key, request) = requests.iter().next().ok_or(Unanswerable::NotOneRequest)?;
    let params = &request["params"];
    // Form is the elicitation default when `mode` is omitted.
    let form_mode = params.get("mode").is_none_or(|mode| mode == "form");
    if request["method"] != "elicitation/create" || !form_mode {
        return Err(Unanswerable::NotFormElicitation);
    }
    let schema = &params["requestedSchema"];
    let properties = schema["properties"]
        .as_object()
        .filter(|properties| properties.len() == 1)
        .ok_or(Unanswerable::SchemaMismatch)?;
    let property = properties
        .get(&challenge.property)
        .ok_or(Unanswerable::SchemaMismatch)?;
    let required_ok = schema.get("required").is_none_or(|required| {
        required
            .as_array()
            .is_some_and(|names| names.iter().all(|name| *name == *challenge.property))
    });
    if schema["type"] != "object" || !required_ok || property["type"] != "string" {
        return Err(Unanswerable::SchemaMismatch);
    }
    let choices = property["enum"]
        .as_array()
        .filter(|choices| choices.iter().all(Value::is_string))
        .ok_or(Unanswerable::SchemaMismatch)?;
    if !choices
        .iter()
        .any(|choice| *choice == *challenge.allow_once)
    {
        return Err(Unanswerable::NoAllowOnce);
    }
    if result
        .get("requestState")
        .is_some_and(|state| !state.is_string())
    {
        return Err(Unanswerable::InvalidRequestState);
    }
    Ok(key)
}

/// The answering `tools/call`: a new request id, the original tool name and
/// arguments unchanged, the allow-once choice under the request's key, and the
/// server's `requestState` echoed exactly when it sent one. The per-request
/// `_meta` is added when the request is sent, like any other call.
pub(super) fn answer_body(
    original: &Value,
    id: u64,
    key: &str,
    challenge: &ApprovalChallenge,
    result: &Value,
) -> Value {
    let mut params = json!({
        "name": original["params"]["name"],
        "arguments": original["params"]["arguments"],
        "inputResponses": {
            key: {
                "action": "accept",
                "content": {challenge.property.as_str(): challenge.allow_once},
            },
        },
    });
    if let Some(state) = result.get("requestState") {
        params["requestState"] = state.clone();
    }
    crate::mcp_payload::json_rpc_request(id, "tools/call", params)
}

/// A vendor-chosen key, shortened and quoted for the operator log.
pub(super) fn key_for_log(key: &str) -> String {
    format!("{:?}", key.chars().take(64).collect::<String>())
}
