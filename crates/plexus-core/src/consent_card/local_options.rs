use super::*;
use crate::storage::target_rules::{
    RuleOffer, RuleTarget, SignableChoice, ALWAYS_ACTION, ALWAYS_EXACT, ALWAYS_SCOPE,
};
use crate::text::{bounded_label, shorten_label};

/// The longest option label a card carries, in characters.
pub(super) const LABEL_CHARS: usize = 200;

/// What the label of a lasting choice ends with when it counts here only, although the person
/// has other computers.
pub(super) const HERE_ONLY: &str = " on this computer";

fn option(id: &str, label: &str) -> Value {
    json!({"id":id, "label":label, "effect":if id == OPTION_DENY { "decline" } else { "grant" }})
}

pub(super) fn once_options() -> Value {
    json!([
        option(OPTION_APPROVE, "Allow once"),
        option(OPTION_DENY, "Don't allow")
    ])
}

fn use_connection(service: &str, action: &str) -> String {
    let service = bounded_label(service, 90).unwrap_or_else(|| "connection".into());
    let service = service.replace('“', "‘").replace('”', "’");
    let action = bounded_label(action, 90).unwrap_or_else(|| "the action".into());
    format!("use “{service}” for {action}")
}

pub(super) fn offered_request_body(
    parked: &ParkedApproval<'_>,
    offer: &RuleOffer,
    labels: Option<&BTreeMap<String, String>>,
) -> Value {
    let mut body = offered_choices_body(parked, offer, labels);
    if offer.service_asked {
        add_service_question(&mut body, parked.service_label);
    }
    body
}

fn offered_choices_body(
    parked: &ParkedApproval<'_>,
    offer: &RuleOffer,
    labels: Option<&BTreeMap<String, String>>,
) -> Value {
    let Some(agent) = offer.holder.agent_id() else {
        return consent_request_body(parked);
    };
    // The card stands beside the call that this Fonso makes, so without a name
    // "this" says who is meant. An id would tell the person nothing.
    let holder = labels
        .and_then(|labels| labels.get(agent))
        .and_then(|label| bounded_label(label, LABEL_CHARS))
        .unwrap_or_else(|| "this Fonso".into());
    let fallback = use_connection(parked.service_label, parked.action_label);
    let mut options = vec![option(OPTION_APPROVE, "Allow once")];
    options.extend(standing_rule_options(offer, &holder, &fallback));
    options.push(option(OPTION_DENY, "Don't allow"));
    let mut body = local_request_body(
        parked,
        json!(options),
        offer.words.is_none().then_some(fallback),
    );
    // An email card replaces the options above with its own.
    if parked.email {
        if let Some(always) = offer.email_rule().and_then(|(_, _, address)| {
            super::email::always_option(address, Place::of(offer, ALWAYS_EXACT))
        }) {
            body["options"]
                .as_array_mut()
                .expect("card options array")
                .insert(1, always);
        }
    }
    body
}

/// Where a choice counts, as far as its label has to say it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// The person has no other computer for it.
    Unsaid,
    Here,
    /// On all of them, if the app can sign. Another app shows the label for here.
    Everywhere,
}

impl Place {
    fn of<H: Clone + PartialEq>(offer: &RuleOffer<H>, choice: &str) -> Self {
        match (&offer.reach, offer.signable(choice)) {
            (None, _) => Self::Unsaid,
            (Some(_), None) => Self::Here,
            (Some(_), Some(_)) => Self::Everywhere,
        }
    }

    /// Put the label on an option. `label` makes one of at most this many characters.
    pub(super) fn say(self, option: &mut Value, label: impl Fn(usize) -> String) {
        let here = || format!("{}{HERE_ONLY}", label(LABEL_CHARS - HERE_ONLY.len()));
        match self {
            Self::Unsaid => option["label"] = json!(label(LABEL_CHARS)),
            Self::Here => option["label"] = json!(here()),
            Self::Everywhere => {
                option["label"] = json!(label(LABEL_CHARS));
                option["local_label"] = json!(here());
            }
        }
    }
}

/// Give the choice that can be signed its record. Not part of the body before it was searched
/// for names of credentials: a record is Plexus's own, and its names of plugins can sound like one.
pub(super) fn add_record(body: &mut Value, offer: &RuleOffer) {
    let options = body["options"].as_array_mut().into_iter().flatten();
    for option in options {
        let signed = option["id"].as_str().and_then(|id| offer.signable(id));
        if let Some(signed) = signed {
            option["grant"] = record_member(signed);
        }
    }
}

fn record_member(signed: &SignableChoice) -> Value {
    json!({
        "record_b64url": signed.record_b64url,
        "payload_b64url": signed.payload_b64url,
        "subject_names": signed.subject_names,
    })
}

pub(crate) fn standing_rule_options<H: Clone + PartialEq>(
    offer: &RuleOffer<H>,
    holder: &str,
    fallback: &str,
) -> Vec<Value> {
    // Leave room for both the action phrase and destination in the label.
    let holder = bounded_label(holder, 64).unwrap_or_else(|| "a paired computer".into());
    let verb = offer
        .words
        .as_ref()
        .and_then(|words| bounded_label(&words.to, 60))
        .unwrap_or_else(|| shorten_label(fallback, 60));
    let prefix = format!("Always allow {holder} to {verb} ");
    let mut options = Vec::new();
    for choice in [ALWAYS_EXACT, ALWAYS_SCOPE, ALWAYS_ACTION] {
        let Some(rules) = offer.choices.get(choice) else {
            continue;
        };
        let label = |chars: usize| {
            let room = chars - prefix.chars().count();
            let label = match rules.first().map(|rule| &rule.target) {
                Some(RuleTarget::Target { kind, scope, value }) if rules.len() == 1 => {
                    let fixed = kind.format_rule_value(*scope, "").chars().count();
                    let value =
                        bounded_label(value, room - fixed).unwrap_or_else(|| "destination".into());
                    format!("{prefix}{}", kind.format_rule_value(*scope, &value))
                }
                Some(RuleTarget::Target { kind, .. }) => {
                    let same_kind = rules.iter().all(|rule| matches!(rule.target, RuleTarget::Target { kind: other, .. } if other == *kind));
                    let noun = if same_kind {
                        kind.nouns().1
                    } else {
                        "destinations"
                    };
                    format!("{prefix}these {} {noun}", rules.len())
                }
                _ => format!("Always allow {holder} to do this"),
            };
            shorten_label(&label, chars)
        };
        let mut option = option(choice, "");
        Place::of(offer, choice).say(&mut option, label);
        options.push(option);
    }
    options
}

pub(crate) fn local_request_wire_bound(parked: &ParkedApproval<'_>, offer: &RuleOffer) -> usize {
    let mut body = consent_request_body(parked);
    if offer.holder.agent_id().is_some() {
        // A refresh may use a wider stored offer than the current coverage
        // suggests. Measure the largest option list without calling the fleet.
        let longest = "\u{10000}".repeat(LABEL_CHARS);
        for choice in [ALWAYS_EXACT, ALWAYS_SCOPE] {
            body["options"]
                .as_array_mut()
                .expect("card options array")
                .push(option(choice, &longest));
        }
    }
    if let Some(signed) = offer.reach.as_ref().and_then(|reach| reach.signed.as_ref()) {
        let mut option = option(&signed.choice, "");
        option["local_label"] = json!("\u{10000}".repeat(LABEL_CHARS));
        option["grant"] = record_member(signed);
        body["options"]
            .as_array_mut()
            .expect("card options array")
            .push(option);
    }
    if offer.service_asked {
        add_service_question(&mut body, parked.service_label);
    }
    // The fallback member takes more bytes than `"everyday":true`.
    body["require_presence"] = Value::Bool(true);
    body["target"]["id"] = Value::String("x".repeat(TARGET_ID_BYTES));
    serde_json::to_vec(&json!({"method": CONSENT_REQUEST, "params": body}))
        .expect("consent body is serializable JSON")
        .len()
}
