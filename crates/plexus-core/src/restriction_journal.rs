//! What a person forbade, recorded beside the replaceable database.
//!
//! The other journals hold what a person took away, so that restoring an older
//! database can't give it back. This one holds what a person added to forbid
//! something: blocking and ask-first policies, deny rules, switched-off tools
//! and stricter tool labels. Each line gives one subject's new state, either
//! its restriction or `null` once the restriction was lifted, and only the
//! last line for a subject counts.
//!
//! This is a file of its own because the readers of the other journals refuse
//! a kind of line they don't know. A program version from before this file
//! ignores it, so rolling back the program still starts.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};

pub(crate) const NAME: &str = "restrictions.jsonl";

/// Accept `null` but not a missing field. Serde reads a missing `Option` as
/// `None`, and a line without its restriction must not count as a lift.
pub(crate) fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

/// `connection_created_at_ms` in each subject tells one connection from a later
/// one made under the same id, so that an old restriction never applies to the
/// new connection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicySubject {
    pub principal: String,
    pub connection_id: String,
    /// `null` for a policy set before its connection existed.
    #[serde(deserialize_with = "required")]
    pub connection_created_at_ms: Option<i64>,
    pub action_selector: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyRestriction {
    pub effect: String,
    #[serde(deserialize_with = "required")]
    pub expires_at: Option<i64>,
}

/// The fields that make two target rules the same rule, whatever their ids.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TargetSubject {
    pub owner: String,
    pub connection_id: String,
    pub connection_created_at_ms: i64,
    pub action: String,
    pub holder_kind: String,
    #[serde(deserialize_with = "required")]
    pub holder_id: Option<String>,
    #[serde(deserialize_with = "required")]
    pub kind: Option<String>,
    #[serde(deserialize_with = "required")]
    pub scope: Option<String>,
    #[serde(deserialize_with = "required")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TargetRestriction {
    pub rule_id: String,
    pub made_by: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmailSubject {
    pub owner: String,
    pub connection_id: String,
    pub connection_created_at_ms: i64,
    pub agent_id: String,
    pub credential_id: String,
    pub account_id: String,
    pub address: String,
    pub actions: Vec<String>,
    pub recipient_kind: String,
    #[serde(deserialize_with = "required")]
    pub recipient_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmailRestriction {
    pub rule_id: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolSubject {
    pub principal: String,
    pub connection_id: String,
    pub connection_created_at_ms: i64,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolOff {
    pub set_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolLabel {
    pub label: String,
    pub set_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Entry {
    Policy {
        subject: PolicySubject,
        #[serde(deserialize_with = "required")]
        restriction: Option<PolicyRestriction>,
        at_ms: i64,
    },
    DenyRule {
        subject: TargetSubject,
        #[serde(deserialize_with = "required")]
        restriction: Option<TargetRestriction>,
        at_ms: i64,
    },
    EmailBlock {
        subject: EmailSubject,
        #[serde(deserialize_with = "required")]
        restriction: Option<EmailRestriction>,
        at_ms: i64,
    },
    ToolOff {
        subject: ToolSubject,
        #[serde(deserialize_with = "required")]
        restriction: Option<ToolOff>,
        at_ms: i64,
    },
    ToolLabel {
        subject: ToolSubject,
        #[serde(deserialize_with = "required")]
        restriction: Option<ToolLabel>,
        at_ms: i64,
    },
}

/// Refuse a line the store couldn't hold. Replaying it would otherwise fail in
/// the middle of startup, after the check that names the malformed line.
pub(crate) fn valid(entry: &Entry) -> bool {
    let filled = |values: &[&str]| values.iter().all(|value| !value.is_empty());
    match entry {
        Entry::Policy {
            subject,
            restriction,
            ..
        } => {
            filled(&[
                &subject.principal,
                &subject.connection_id,
                &subject.action_selector,
            ]) && restriction
                .as_ref()
                .is_none_or(|set| matches!(set.effect.as_str(), "ask_first" | "block"))
        }
        Entry::DenyRule {
            subject,
            restriction,
            ..
        } => {
            let holder = match subject.holder_kind.as_str() {
                "agent" | "paired" => subject.holder_id.as_deref().is_some_and(|id| filled(&[id])),
                "module" | "any_local" => subject.holder_id.is_none(),
                _ => false,
            };
            let target = match (
                subject.kind.as_deref(),
                subject.scope.as_deref(),
                subject.value.as_deref(),
            ) {
                (None, None, None) => subject.holder_kind != "paired",
                (Some("email" | "web.host"), Some("exact" | "domain"), Some(value)) => {
                    filled(&[value])
                }
                _ => false,
            };
            holder
                && target
                && filled(&[&subject.owner, &subject.connection_id, &subject.action])
                && restriction.as_ref().is_none_or(|rule| {
                    filled(&[&rule.rule_id])
                        && (matches!(rule.made_by.as_str(), "app" | "migration")
                            || rule
                                .made_by
                                .strip_prefix("card:")
                                .is_some_and(|card| filled(&[card])))
                })
        }
        Entry::EmailBlock {
            subject,
            restriction,
            ..
        } => {
            let recipient = match subject.recipient_kind.as_str() {
                "anyone" => subject.recipient_value.is_none(),
                "exact" | "domain" => subject.recipient_value.is_some(),
                _ => false,
            };
            recipient
                && filled(&[&subject.owner, &subject.connection_id, &subject.agent_id])
                && restriction
                    .as_ref()
                    .is_none_or(|rule| filled(&[&rule.rule_id]))
        }
        Entry::ToolOff { subject, .. } => valid_tool(subject),
        Entry::ToolLabel {
            subject,
            restriction,
            ..
        } => {
            valid_tool(subject)
                && restriction
                    .as_ref()
                    .is_none_or(|set| matches!(set.label.as_str(), "write" | "destructive"))
        }
    }
}

fn valid_tool(subject: &ToolSubject) -> bool {
    ![&subject.principal, &subject.connection_id, &subject.action]
        .into_iter()
        .any(String::is_empty)
}

pub(crate) fn parse(line: &[u8]) -> Result<Entry, String> {
    let entry = serde_json::from_slice(line).map_err(|error| error.to_string())?;
    if !valid(&entry) {
        return Err("invalid restriction".into());
    }
    Ok(entry)
}

pub(crate) fn scan(
    path: &Path,
    visit: impl FnMut(Entry) -> Result<(), String>,
) -> Result<usize, String> {
    crate::grant_journal::scan_records(path, parse, visit).map_err(|error| error.message)
}

pub(crate) fn append(path: &Path, entries: &[Entry]) -> rusqlite::Result<()> {
    // The next start refuses a whole line it can't read, so such a change has
    // to fail here instead.
    if !entries.iter().all(valid) {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            "this restriction can't be recorded".into(),
        ));
    }
    crate::grant_journal::append_records(path, entries, |line| parse(line).is_ok())
}

/// The last recorded state of every subject; `None` marks a lifted one.
#[derive(Debug, Default)]
pub(crate) struct LastWords {
    pub policies: BTreeMap<PolicySubject, Option<PolicyRestriction>>,
    pub deny_rules: BTreeMap<TargetSubject, Option<TargetRestriction>>,
    pub email_blocks: BTreeMap<EmailSubject, Option<EmailRestriction>>,
    pub tools_off: BTreeMap<ToolSubject, Option<ToolOff>>,
    pub tool_labels: BTreeMap<ToolSubject, Option<ToolLabel>>,
}

impl LastWords {
    pub(crate) fn read(path: &Path) -> Result<Self, crate::grant_journal::ScanError> {
        let mut last = Self::default();
        crate::grant_journal::scan_records(path, parse, |entry| {
            last.add(entry);
            Ok(())
        })?;
        Ok(last)
    }

    pub(crate) fn add(&mut self, entry: Entry) {
        match entry {
            Entry::Policy {
                subject,
                restriction,
                ..
            } => {
                // A policy set before its connection existed governs the
                // connection made afterwards. From then on the entries that
                // name that connection decide.
                if subject.connection_created_at_ms.is_some() {
                    self.policies.remove(&PolicySubject {
                        connection_created_at_ms: None,
                        ..subject.clone()
                    });
                }
                self.policies.insert(subject, restriction);
            }
            Entry::DenyRule {
                subject,
                restriction,
                ..
            } => {
                self.deny_rules.insert(subject, restriction);
            }
            Entry::EmailBlock {
                subject,
                restriction,
                ..
            } => {
                self.email_blocks.insert(subject, restriction);
            }
            Entry::ToolOff {
                subject,
                restriction,
                ..
            } => {
                self.tools_off.insert(subject, restriction);
            }
            Entry::ToolLabel {
                subject,
                restriction,
                ..
            } => {
                self.tool_labels.insert(subject, restriction);
            }
        }
    }
}
