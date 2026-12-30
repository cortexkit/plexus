//! Compare the rules in force at receipt and now, without inferring missing history.

use serde::{Deserialize, Serialize};

use crate::{compare, google::Message};

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Rule(RuleInput);

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuleInput {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "non_null"
    )]
    all_new: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "non_null"
    )]
    from: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "non_null"
    )]
    subject_contains: Option<String>,
}

fn non_null<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let input = RuleInput::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("invalid mail rule"))?;
        Self::validate(input).ok_or_else(|| serde::de::Error::custom("invalid mail rule"))
    }
}

impl Rule {
    pub fn all_new() -> Self {
        Self(RuleInput {
            all_new: Some(true),
            from: None,
            subject_contains: None,
        })
    }

    pub fn filtered(from: Option<Vec<String>>, subject_contains: Option<String>) -> Option<Self> {
        Self::validate(RuleInput {
            all_new: None,
            from,
            subject_contains,
        })
    }

    fn validate(input: RuleInput) -> Option<Self> {
        match (&input.all_new, &input.from, &input.subject_contains) {
            (Some(true), None, None) => {}
            (None, from, subject) if from.is_some() || subject.is_some() => {
                if let Some(addresses) = from
                    && (addresses.is_empty()
                        || addresses.len() > 32
                        || addresses.iter().enumerate().any(|(i, address)| {
                            !bare_address(address)
                                || addresses[..i]
                                    .iter()
                                    .any(|other| compare::address_eq(address, other))
                        }))
                {
                    return None;
                }
                if let Some(subject) = subject
                    && (subject.trim().is_empty()
                        || subject.chars().count() > 256
                        || subject.chars().any(char::is_control))
                {
                    return None;
                }
            }
            _ => return None,
        }
        Some(Self(input))
    }

    fn matches(&self, message: &Message) -> bool {
        self.0.from.as_ref().is_none_or(|allowed| {
            message
                .sender_address()
                .is_some_and(|sender| allowed.iter().any(|a| compare::address_eq(a, sender)))
        }) && self.0.subject_contains.as_ref().is_none_or(|filter| {
            message
                .subject()
                .is_some_and(|subject| compare::subject_contains(subject, filter))
        })
    }
}

/// Accept parsed bare addresses only. This is not a raw RFC 5322 header parser.
pub(crate) fn bare_address(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    value.len() <= 100
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'+-/=?^_`{|}~".contains(&c))
        })
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub revision: String,
    pub effective_ms: i64,
    /// An absent end is allowed only on the current rule.
    pub until_ms: Option<i64>,
    pub rule: Rule,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct History {
    recipient: String,
    start_ms: i64,
    versions: Vec<Version>,
}

impl<'de> Deserialize<'de> for History {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            recipient: String,
            start_ms: i64,
            versions: Vec<Version>,
        }
        let input = Input::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("invalid mail rule history"))?;
        Self::new(input.recipient, input.start_ms, input.versions)
            .ok_or_else(|| serde::de::Error::custom("invalid mail rule history"))
    }
}

impl History {
    /// Gaps are permitted in an otherwise valid history, but can never match.
    pub fn new(recipient: String, start_ms: i64, versions: Vec<Version>) -> Option<Self> {
        if !bare_address(&recipient) || start_ms < 0 || versions.is_empty() {
            return None;
        }
        for (i, version) in versions.iter().enumerate() {
            if version.effective_ms < start_ms
                || !decimal(&version.revision)
                || versions[..i]
                    .iter()
                    .any(|other| other.revision == version.revision)
                || match versions.get(i + 1) {
                    Some(next) => !version.until_ms.is_some_and(|until| {
                        version.effective_ms < until && until <= next.effective_ms
                    }),
                    None => version.until_ms.is_some(),
                }
            {
                return None;
            }
        }
        Some(Self {
            recipient,
            start_ms,
            versions,
        })
    }

    pub fn start_ms(&self) -> i64 {
        self.start_ms
    }
    pub fn revision(&self) -> &str {
        &self.current().revision
    }
    pub(crate) fn same_route(&self, other: &Self) -> bool {
        self.start_ms == other.start_ms && compare::address_eq(&self.recipient, &other.recipient)
    }

    fn current(&self) -> &Version {
        self.versions.last().expect("validated mail rule history")
    }

    /// The complete clock-uncertainty interval must fit one rule version.
    pub fn fits(&self, message: &Message, now_ms: i64, allowance_ms: u32) -> bool {
        let Some(received) = message.received_at_ms() else {
            return false;
        };
        let low = received.saturating_sub(i64::from(allowance_ms));
        let high = received.saturating_add(i64::from(allowance_ms));
        let current = self.current();
        low > self.start_ms
            && current.effective_ms <= now_ms
            && message.id().is_some()
            && message.subject().is_some()
            && message.in_inbox()
            && message.has_recipient(&self.recipient)
            && self
                .versions
                .iter()
                .rev()
                .find(|version| version.effective_ms < low)
                .is_some_and(|version| {
                    version.until_ms.is_none_or(|until| high < until)
                        && version.rule.matches(message)
                })
            && current.rule.matches(message)
    }
}

fn decimal(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|parsed| parsed.to_string() == value)
}
