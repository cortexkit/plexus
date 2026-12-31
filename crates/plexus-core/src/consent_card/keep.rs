//! "Keep these permissions?": one card on which a person signs permissions of this computer for
//! all of their computers.
//!
//! It's an ordinary permission card (`kind: "grant"`), so Approvals makes its words from the
//! records and always asks for "Verify it's you". Plexus files it on its own route.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

use super::{
    ConsentCards, ElicitationCallError, CONSENT_GET, CONSENT_REQUEST, CONSENT_WITHDRAW,
    CONTROL_RPC_TIMEOUT, GET_BY_KEY_CAPABILITY, MAX_EXPIRES_IN_MS, OPTION_APPROVE,
};
use crate::storage::fleet_guard::{KeepAnswer, KeepDraft};

/// What Approvals has to declare. The last two say that Plexus can ask which cards the person's
/// apps can show, and can find a card again whose filing got no answer.
const CAPABILITIES: [&str; 5] = [
    "grant-payload-v2/v1",
    "grant-card-alternatives/v1",
    "grant-card-batch/v1",
    "consent-app-features/v1",
    GET_BY_KEY_CAPABILITY,
];
const NAMES_CAPABILITY: &str = "grant-subject-names/v1";
const APP_FEATURES: &str = "consent.app_features";
/// What an app has to know to show a card with one permission, and one with several.
const FEATURES: [&str; 2] = ["grant-card", "grant-card-batch"];
/// What both have to know for a card with more than [`KEEP_CARD_RECORDS`] permissions. Without
/// it Approvals refuses such a card, and on an app a person could only say no.
const LONG_CARD_CAPABILITY: &str = "grant-card-batch-64/v1";
const LONG_CARD_FEATURE: &str = "grant-card-batch-64";
/// How many permissions every version can ask about on one card.
pub const KEEP_CARD_RECORDS: usize = 32;
/// How many a card can have where Approvals and all apps know the longer one.
pub const LONG_KEEP_CARD_RECORDS: usize = 64;
const DECLINE: &str = "decline";

/// A card as Approvals has it.
#[derive(Debug, PartialEq, Eq)]
pub enum KeepCardState {
    Open,
    Settled(KeepAnswer),
}

/// One card for each computer and group, so that a later filing takes the place of the open one.
pub fn dedup_key(fleet_id: &str, machine_id: &str) -> String {
    let id = crate::jcs::sha256_hex(format!("{fleet_id}\n{machine_id}").as_bytes());
    format!("keep-permissions:{}", &id[..32])
}

fn request_body(dedup_key: &str, draft: &KeepDraft, with_names: bool) -> Value {
    let mut records: Vec<_> = draft
        .records
        .iter()
        .map(|(record, payload)| {
            json!({"record_b64url": URL_SAFE_NO_PAD.encode(record),
                   "payload_b64url": URL_SAFE_NO_PAD.encode(payload)})
        })
        .collect();
    // A list has two at least.
    let mut grant = if records.len() == 1 {
        records.remove(0)
    } else {
        json!({"records": records})
    };
    if with_names && !draft.subject_names.is_empty() {
        grant["subject_names"] = json!(draft.subject_names);
    }
    json!({
        "kind": "grant",
        "grant": grant,
        "dedup_key": dedup_key,
        "expires_in_ms": draft.expires_in_ms.clamp(1, MAX_EXPIRES_IN_MS),
    })
}

fn is_unknown(error: &ElicitationCallError) -> bool {
    matches!(
        error.code(),
        "elicitation_not_found" | "elicitation_not_owner"
    )
}

/// The signed container of each record. An approval without all of them can't be read.
fn containers(record: &Value, grants: &[String]) -> Option<Vec<(String, Vec<u8>)>> {
    let decode = |text: &Value| URL_SAFE_NO_PAD.decode(text.as_str()?).ok();
    let signed = match record["grant_containers"].as_array() {
        Some(containers) => containers
            .iter()
            .map(|entry| {
                let grant_id = entry["grant_id"].as_str()?.to_owned();
                Some((grant_id, decode(&entry["container_b64url"])?))
            })
            .collect::<Option<Vec<_>>>()?,
        None => {
            let [grant_id] = grants else {
                return None;
            };
            vec![(grant_id.clone(), decode(&record["grant_container_b64url"])?)]
        }
    };
    let has_all = grants
        .iter()
        .all(|grant| signed.iter().any(|(id, _)| id == grant));
    has_all.then_some(signed)
}

fn state(record: &Value, grants: &[String]) -> Result<KeepCardState, ElicitationCallError> {
    let settled = match (
        record["state"].as_str(),
        record["answered_choice_id"].as_str(),
    ) {
        (Some("pending"), None) => return Ok(KeepCardState::Open),
        (Some("answered"), Some(OPTION_APPROVE)) => {
            KeepAnswer::Approved(containers(record, grants).ok_or(ElicitationCallError::Transport)?)
        }
        (Some("answered"), Some(DECLINE)) => KeepAnswer::Declined,
        (Some("expired" | "withdrawn"), None) => KeepAnswer::Ended,
        _ => return Err(ElicitationCallError::Transport),
    };
    Ok(KeepCardState::Settled(settled))
}

/// The ids of the records on a card, in their order.
fn grants_on(record: &Value) -> Option<Vec<String>> {
    let grant = &record["grant"];
    let of = |entry: &Value| {
        let record = URL_SAFE_NO_PAD
            .decode(entry["record_b64url"].as_str()?)
            .ok()?;
        let record: Value = serde_json::from_slice(&record).ok()?;
        Some(record["id"].as_str()?.to_owned())
    };
    match grant["records"].as_array() {
        Some(records) => records.iter().map(of).collect(),
        None => Some(vec![of(grant)?]),
    }
}

impl ConsentCards {
    /// Whether Approvals takes such a card at all.
    pub fn takes_keep_cards(&self) -> bool {
        let approvals = self.approvals_now();
        CAPABILITIES
            .iter()
            .all(|capability| approvals.provides(capability))
    }

    /// Whether every app of the person that looked lately can show such a card. Without an app
    /// that looked, nobody would see it.
    pub fn apps_show_keep_cards(&self) -> Result<bool, ElicitationCallError> {
        self.apps_know(&FEATURES)
    }

    /// The same for a card with up to [`LONG_KEEP_CARD_RECORDS`] permissions, for Approvals and
    /// the apps.
    pub fn takes_long_keep_cards(&self) -> Result<bool, ElicitationCallError> {
        Ok(self.approvals_now().provides(LONG_CARD_CAPABILITY)
            && self.apps_know(&[LONG_CARD_FEATURE])?)
    }

    fn apps_know(&self, features: &[&str]) -> Result<bool, ElicitationCallError> {
        let reply = self.route.call_unscoped(
            APP_FEATURES,
            json!({"features": features}),
            CONTROL_RPC_TIMEOUT,
        )?;
        let apps = reply["apps"]
            .as_array()
            .ok_or(ElicitationCallError::Transport)?;
        let shows = |app: &Value| app["lacks"].as_array().is_some_and(Vec::is_empty);
        Ok(!apps.is_empty() && apps.iter().all(shows))
    }

    /// File the card. It takes the place of the open one with the same key.
    pub fn file_keep_card(
        &self,
        dedup_key: &str,
        draft: &KeepDraft,
    ) -> Result<String, ElicitationCallError> {
        let with_names = self.route.module_provides("cingulate", NAMES_CAPABILITY);
        let reply = self.route.call_unscoped(
            CONSENT_REQUEST,
            request_body(dedup_key, draft, with_names),
            CONTROL_RPC_TIMEOUT,
        )?;
        reply["elicitation_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .ok_or(ElicitationCallError::Transport)
    }

    /// The id of the newest card under this key, if it's the one with exactly these records.
    pub fn find_keep_card(
        &self,
        dedup_key: &str,
        grants: &[String],
    ) -> Result<Option<String>, ElicitationCallError> {
        let params = json!({"dedup_key": dedup_key});
        match self
            .route
            .call_unscoped(CONSENT_GET, params, CONTROL_RPC_TIMEOUT)
        {
            Ok(record) if grants_on(&record).as_deref() == Some(grants) => {
                let id = record["elicitation_id"].as_str().map(str::to_owned);
                id.ok_or(ElicitationCallError::Transport).map(Some)
            }
            Ok(_) => Ok(None),
            Err(error) if is_unknown(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// `grants` are the ids of the records on the card.
    pub fn keep_card(
        &self,
        card_id: &str,
        grants: &[String],
    ) -> Result<KeepCardState, ElicitationCallError> {
        let params = json!({"elicitation_id": card_id});
        match self
            .route
            .call_unscoped(CONSENT_GET, params, CONTROL_RPC_TIMEOUT)
        {
            Ok(record) => state(&record, grants),
            Err(error) if is_unknown(&error) => Ok(KeepCardState::Settled(KeepAnswer::Ended)),
            Err(error) => Err(error),
        }
    }

    /// Close the card. When the person was faster, their answer comes back in the place of
    /// [`KeepAnswer::Closed`].
    pub fn close_keep_card(
        &self,
        card_id: &str,
        grants: &[String],
    ) -> Result<KeepAnswer, ElicitationCallError> {
        let params = json!({"elicitation_id": card_id});
        let reply = self
            .route
            .call_unscoped(CONSENT_WITHDRAW, params, CONTROL_RPC_TIMEOUT);
        match reply {
            Ok(record) if record["state"] == "answered" => {
                // This reply never carries what was signed.
                match self.keep_card(card_id, grants)? {
                    KeepCardState::Settled(answer) => Ok(answer),
                    KeepCardState::Open => Err(ElicitationCallError::Transport),
                }
            }
            Ok(record) if record["state"] == "pending" => Err(ElicitationCallError::Transport),
            Ok(_) => Ok(KeepAnswer::Closed),
            Err(error) if is_unknown(&error) => Ok(KeepAnswer::Closed),
            Err(error) => Err(error),
        }
    }
}
