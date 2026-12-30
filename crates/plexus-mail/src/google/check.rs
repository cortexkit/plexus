//! The operator's one-page check. The report can hold counts and member names,
//! but not provider values. Neither the report nor its inputs go to the mail store.

use super::{Address, Value, object, parse_message, search_parts, thread_parts};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CONVERSATIONS: usize = 20;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Member {
    Reply,
    Threads,
    NextPageToken,
    OmittedContent,
    ResultCountEstimate,
    Thread,
    Id,
    MessageCount,
    Messages,
    InternalDate,
    Date,
    Sender,
    ToRecipients,
    CcRecipients,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub messages: usize,
    pub with_receipt_time: usize,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub largest_receipt_date_difference_seconds: Option<u64>,
    pub with_one_sender: usize,
    pub with_to_or_cc: usize,
    pub addresses_with_uppercase: usize,
    pub truncated_search_conversations: usize,
    pub truncated_get_thread_conversations: usize,
    pub unclear_replies: usize,
    pub unclear_members: BTreeMap<Member, usize>,
}

struct Conversation {
    id: String,
    cut: bool,
    counts: Report,
}

impl Report {
    fn add_messages(&mut self, other: Self) {
        self.messages += other.messages;
        self.with_receipt_time += other.with_receipt_time;
        self.with_one_sender += other.with_one_sender;
        self.with_to_or_cc += other.with_to_or_cc;
        self.addresses_with_uppercase += other.addresses_with_uppercase;
        self.largest_receipt_date_difference_seconds = self
            .largest_receipt_date_difference_seconds
            .max(other.largest_receipt_date_difference_seconds);
    }

    fn note_reply(&mut self, members: BTreeSet<Member>) {
        if !members.is_empty() {
            self.unclear_replies += 1;
            for member in members {
                *self.unclear_members.entry(member).or_default() += 1;
            }
        }
    }
}

/// A separate fetch for a cut conversation replaces, rather than adds to,
/// the search projection. Never paginate into older conversations.
pub fn inspect<E>(
    search: Value,
    mut get_thread: impl FnMut(&str) -> Result<Value, E>,
) -> Result<Report, E> {
    let mut report = Report::default();
    let (threads, _) = match search_parts(search) {
        Ok(parts) => parts,
        Err(member) => {
            report.note_reply(BTreeSet::from([member]));
            return Ok(report);
        }
    };
    let mut search_unclear = BTreeSet::new();
    if threads.len() > CONVERSATIONS {
        search_unclear.insert(Member::Threads);
    }
    let mut seen = BTreeSet::new();
    for thread in threads.into_iter().take(CONVERSATIONS) {
        let Some(first) = conversation(thread, &mut search_unclear) else {
            continue;
        };
        if !seen.insert(first.id.clone()) {
            search_unclear.insert(Member::Id);
            continue;
        }
        if !first.cut {
            report.add_messages(first.counts);
            continue;
        }

        report.truncated_search_conversations += 1;
        let mut unclear = BTreeSet::new();
        let followup = conversation(get_thread(&first.id)?, &mut unclear).filter(|thread| {
            if thread.id != first.id {
                unclear.insert(Member::Id);
                return false;
            }
            true
        });
        if let Some(full) = followup {
            report.truncated_get_thread_conversations += usize::from(full.cut);
            report.add_messages(full.counts);
        } else {
            report.add_messages(first.counts);
        }
        report.note_reply(unclear);
    }
    report.note_reply(search_unclear);
    Ok(report)
}

fn conversation(reply: Value, unclear: &mut BTreeSet<Member>) -> Option<Conversation> {
    let (id, count, messages) = match thread_parts(reply) {
        Ok(parts) => parts,
        Err(member) => {
            unclear.insert(member);
            return None;
        }
    };
    if count.is_none() {
        unclear.insert(Member::MessageCount);
    }
    let cut = count.is_some_and(|count| count > messages.len());
    let mut counts = Report::default();
    for value in messages {
        counts.messages += 1;
        let Ok(fields) = object(value) else {
            unclear.insert(Member::Messages);
            continue;
        };
        let date = fields
            .get("date")
            .and_then(Value::as_str)
            .and_then(|text| chrono::DateTime::parse_from_rfc3339(text).ok());
        if date.is_none() {
            unclear.insert(Member::Date);
        }
        for (name, member) in [
            ("toRecipients", Member::ToRecipients),
            ("ccRecipients", Member::CcRecipients),
        ] {
            if fields.get(name).is_some_and(|value| {
                value.as_array().is_none_or(|entries| {
                    entries.iter().any(|entry| {
                        !entry
                            .as_str()
                            .is_some_and(|text| Address::parse(text).is_ok())
                    })
                })
            }) {
                unclear.insert(member);
            }
        }
        let message = parse_message(fields, false);
        if message.id().is_none() {
            unclear.insert(Member::Id);
        }
        if let Some(received) = message.received_at_ms() {
            counts.with_receipt_time += 1;
            if let Some(date) = date {
                let difference = received.abs_diff(date.timestamp_millis()) / 1000;
                counts.largest_receipt_date_difference_seconds = counts
                    .largest_receipt_date_difference_seconds
                    .max(Some(difference));
            }
        } else {
            unclear.insert(Member::InternalDate);
        }
        let sender = message.sender_address();
        if sender.is_some() {
            counts.with_one_sender += 1;
        } else {
            unclear.insert(Member::Sender);
        }
        counts.with_to_or_cc += usize::from(!message.recipients.is_empty());
        counts.addresses_with_uppercase += message
            .recipients
            .iter()
            .map(Address::as_str)
            .chain(sender)
            .filter(|address| address.bytes().any(|byte| byte.is_ascii_uppercase()))
            .count();
    }
    Some(Conversation { id, cut, counts })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mail_check_replaces_cut_projections_and_keeps_only_counts() {
        let search = json!({"nextPageToken":"later", "threads":[{"id":"thread-a", "messageCount":3,
            "messages":[{"id":"search-only", "subject":"Example restricted invoice"}]}]});
        let mut calls = Vec::new();
        let report = inspect(search, |thread| {
            calls.push(thread.to_owned());
            Ok::<_, ()>(json!({"id":"thread-a","messageCount":3,"messages":[
                {"id":"one","internalDate":"12000","date":"1970-01-01T00:00:02Z",
                 "sender":"Ada@example.org","toRecipients":["Reader@example.com"],"subject":"Example restricted invoice"},
                {"id":"two","internalDate":"9000","date":"1970-01-01T00:00:20Z",
                 "sender":"not one sender, contains private text","ccRecipients":"private, malformed"}
            ]}))
        }).unwrap();
        assert_eq!(calls, ["thread-a"]);
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(
            report,
            json!({
                "messages":2, "with_receipt_time":2, "largest_receipt_date_difference_seconds":11,
                "with_one_sender":1, "with_to_or_cc":1, "addresses_with_uppercase":2,
                "truncated_search_conversations":1, "truncated_get_thread_conversations":1,
                "unclear_replies":2,
                "unclear_members":{"internalDate":1,"date":1,"sender":2,"ccRecipients":1},
            })
        );
    }

    #[test]
    fn mail_check_never_follows_a_page_or_a_conversation_beyond_twenty() {
        let threads = (0..21)
            .map(|i| json!({"id":format!("thread-{i}"),"messageCount":1}))
            .collect::<Vec<_>>();
        let mut calls = Vec::new();
        let report = inspect(
            json!({"threads":threads,"nextPageToken":"next"}),
            |thread| {
                calls.push(thread.to_owned());
                Ok::<_, ()>(json!({"id":thread,"messageCount":0}))
            },
        )
        .unwrap();
        assert_eq!(calls.len(), CONVERSATIONS);
        assert_eq!(calls.last().map(String::as_str), Some("thread-19"));
        assert_eq!(report.unclear_members.get(&Member::Threads), Some(&1));
    }
}
