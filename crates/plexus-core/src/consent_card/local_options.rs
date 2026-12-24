use super::*;
use crate::storage::target_rules::{
    RuleOffer, RuleTarget, ALWAYS_ACTION, ALWAYS_EXACT, ALWAYS_SCOPE,
};
use crate::text::{bounded_label, shorten_label};

/// The longest option label a card carries, in characters.
pub(super) const LABEL_CHARS: usize = 200;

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
        if let Some(always) = offer
            .email_rule()
            .and_then(|(_, _, address)| super::email::always_option(address))
        {
            body["options"]
                .as_array_mut()
                .expect("card options array")
                .insert(1, always);
        }
    }
    body
}

pub(crate) fn standing_rule_options<H>(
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
    let room = LABEL_CHARS - prefix.chars().count();
    let mut options = Vec::new();
    for choice in [ALWAYS_EXACT, ALWAYS_SCOPE, ALWAYS_ACTION] {
        let Some(rules) = offer.choices.get(choice) else {
            continue;
        };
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
        options.push(option(choice, &shorten_label(&label, LABEL_CHARS)));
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
