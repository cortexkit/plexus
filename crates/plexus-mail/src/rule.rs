//! Compare the rules in force at receipt and now, without inferring missing history.

pub use cortexkit_mail_source::Rule;
use cortexkit_mail_source::{Address, Message as Facts, Sender, matches};
use serde::{Deserialize, Serialize, Serializer};

use crate::google::Message;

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
    #[serde(serialize_with = "spelling")]
    recipient: Address,
    start_ms: i64,
    versions: Vec<Version>,
}

fn spelling<S: Serializer>(address: &Address, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(address.as_str())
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
        let recipient = Address::parse(&recipient).ok()?;
        if start_ms < 0 || versions.is_empty() {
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
        self.start_ms == other.start_ms && self.recipient == other.recipient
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
        let facts = Facts {
            recipients: message.recipients(),
            from: message.sender().map_or(Sender::Unusable, Sender::One),
            subject: message.subject(),
            // The versions below decide about the time, because only they know the gaps.
            received: None,
        };
        low > self.start_ms
            && current.effective_ms <= now_ms
            && message.id().is_some()
            && message.in_inbox()
            && self
                .versions
                .iter()
                .rev()
                .find(|version| version.effective_ms < low)
                .is_some_and(|version| {
                    version.until_ms.is_none_or(|until| high < until)
                        && matches(&version.rule, &self.recipient, facts)
                })
            && matches(&current.rule, &self.recipient, facts)
    }
}

fn decimal(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|parsed| parsed.to_string() == value)
}
