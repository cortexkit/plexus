//! Read only the fields needed to decide on one message. In particular, a
//! thread's preview, date, and labels cannot stand in for its messages' facts.

use std::fmt;

use serde_json::{Map, Value};

use crate::{compare::address_eq, rule::bare_address};

pub mod check;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreadableReply;

type Object = Map<String, Value>;

pub struct SearchPage {
    pub(crate) threads: Vec<Thread>,
    pub(crate) next_token: Option<String>,
}

pub struct Thread {
    pub(crate) id: String,
    /// None when Google doesn't say how many messages the conversation has.
    pub(crate) message_count: Option<usize>,
    pub(crate) messages: Vec<Message>,
}

pub struct Message {
    id: Option<String>,
    received_at_ms: Option<i64>,
    mailbox: Mailbox,
    recipients: Vec<String>,
    sender: Option<String>,
    sender_name: Option<String>,
    subject: Option<String>,
    text: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mailbox {
    Inbox,
    Other,
    Gone,
    Unclear,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Even an apparent ID is untrusted until the live reply is checked.
        f.write_str("Message([redacted])")
    }
}

impl Message {
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }
    pub fn received_at_ms(&self) -> Option<i64> {
        self.received_at_ms
    }
    pub fn in_inbox(&self) -> bool {
        self.mailbox == Mailbox::Inbox
    }
    pub fn in_trash_or_spam(&self) -> bool {
        self.mailbox == Mailbox::Gone
    }
    pub fn sender_address(&self) -> Option<&str> {
        self.sender.as_deref()
    }
    pub fn sender_name(&self) -> Option<&str> {
        self.sender_name.as_deref()
    }
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    pub(crate) fn has_recipient(&self, address: &str) -> bool {
        self.recipients.iter().any(|a| address_eq(a, address))
    }
}

/// A wrong response envelope fails the scan; malformed facts inside a message
/// cannot prove eligibility but do not invalidate other messages in the page.
pub fn search_page(reply: Value) -> Result<SearchPage, UnreadableReply> {
    let (threads, next_token) = search_parts(reply).map_err(|_| UnreadableReply)?;
    let threads = threads.into_iter().map(thread).collect::<Result<_, _>>()?;
    Ok(SearchPage {
        threads,
        next_token,
    })
}

fn search_parts(reply: Value) -> Result<(Vec<Value>, Option<String>), check::Member> {
    use check::Member;

    let mut reply = object(reply).map_err(|_| Member::Reply)?;
    if !reply.is_empty()
        && ![
            "threads",
            "nextPageToken",
            "omittedContent",
            "resultCountEstimate",
        ]
        .iter()
        .any(|key| reply.contains_key(*key))
    {
        return Err(Member::Threads);
    }
    let next_token = match reply.remove("nextPageToken") {
        None => None,
        Some(Value::String(token)) if !token.is_empty() => Some(token),
        _ => return Err(Member::NextPageToken),
    };
    if reply.get("omittedContent").is_some_and(|v| !v.is_object()) {
        return Err(Member::OmittedContent);
    }
    if reply
        .get("resultCountEstimate")
        .is_some_and(|v| !v.is_string())
    {
        return Err(Member::ResultCountEstimate);
    }
    let threads = array(reply.remove("threads")).map_err(|_| Member::Threads)?;
    Ok((threads, next_token))
}

pub fn get_thread(reply: Value) -> Result<Option<Thread>, UnreadableReply> {
    if reply.as_object().is_some_and(Map::is_empty) {
        return Ok(None);
    }
    thread(reply).map(Some)
}

fn thread(reply: Value) -> Result<Thread, UnreadableReply> {
    let (id, message_count, messages) = thread_parts(reply).map_err(|_| UnreadableReply)?;
    let messages = messages
        .into_iter()
        .map(|message| {
            // A bad entry counts toward the number returned but cannot be admitted.
            parse_message(object(message).unwrap_or_default(), false)
        })
        .collect();
    Ok(Thread {
        id,
        message_count,
        messages,
    })
}

type ThreadParts = (String, Option<usize>, Vec<Value>);

fn thread_parts(reply: Value) -> Result<ThreadParts, check::Member> {
    use check::Member;

    let mut reply = object(reply).map_err(|_| Member::Thread)?;
    let id = string(&mut reply, "id")
        .filter(|id| valid_id(id))
        .ok_or(Member::Id)?;
    let message_count = match reply.get("messageCount") {
        None => None,
        Some(count) => {
            let count = count.as_u64().and_then(|count| usize::try_from(count).ok());
            Some(count.ok_or(Member::MessageCount)?)
        }
    };
    let messages = array(reply.remove("messages")).map_err(|_| Member::Messages)?;
    if message_count.is_some_and(|count| messages.len() > count) {
        return Err(Member::MessageCount);
    }
    Ok((id, message_count, messages))
}

pub fn get_message(reply: Value, keep_text: bool) -> Result<Option<Message>, UnreadableReply> {
    let fields = object(reply)?;
    if fields.is_empty() {
        return Ok(None);
    }
    if ![
        "id",
        "internalDate",
        "labelIds",
        "sender",
        "subject",
        "toRecipients",
        "ccRecipients",
        "bccRecipients",
        "addressDisplayNames",
        "date",
        "snippet",
        "plaintextBody",
        "htmlBody",
        "attachmentIds",
        "attachments",
        "historyId",
        "originalMessageId",
        "raw",
        "sizeEstimate",
        "threadId",
        "viewUrl",
    ]
    .iter()
    .any(|key| fields.contains_key(*key))
    {
        return Err(UnreadableReply);
    }
    Ok(Some(parse_message(fields, keep_text)))
}

fn parse_message(mut fields: Object, keep_text: bool) -> Message {
    let id = string(&mut fields, "id").filter(|id| valid_id(id));
    let received_at_ms = string(&mut fields, "internalDate").and_then(|time| {
        (!time.is_empty() && time.bytes().all(|c| c.is_ascii_digit()))
            .then(|| time.parse().ok())
            .flatten()
    });
    let mailbox = match fields.remove("labelIds") {
        Some(Value::Array(labels))
            if labels
                .iter()
                .all(|label| label.as_str().is_some_and(valid_id)) =>
        {
            let has = |needle| labels.iter().any(|label| label.as_str() == Some(needle));
            if has("TRASH") || has("SPAM") {
                Mailbox::Gone
            } else if has("INBOX") && !has("DRAFT") && !has("SENT") {
                Mailbox::Inbox
            } else {
                Mailbox::Other
            }
        }
        _ => Mailbox::Unclear,
    };
    // Another recipient whose address can't be read, such as one in another script, doesn't
    // change that the mail is also to the assigned address.
    let recipients = ["toRecipients", "ccRecipients"]
        .into_iter()
        .filter_map(|field| array(fields.remove(field)).ok())
        .flatten()
        .filter_map(|value| match value {
            Value::String(address) if bare_address(&address) => Some(address),
            _ => None,
        })
        .collect();
    let sender = string(&mut fields, "sender").filter(|address| bare_address(address));
    // Display names are never authority. Take only the one belonging to the
    // parsed sender, if Google supplied an unambiguous name for that address.
    let sender_name = sender.as_ref().and_then(|sender| {
        let names = fields.get("addressDisplayNames")?.as_array()?;
        let mut entries = names.iter().filter(|entry| {
            entry
                .get("emailAddress")
                .and_then(Value::as_str)
                .is_some_and(|a| address_eq(sender, a))
        });
        let name = entries.next()?.get("displayName")?.as_str()?;
        (entries.next().is_none() && !name.chars().any(char::is_control)).then(|| name.to_owned())
    });
    // Google gives an extracted header, not RFC 5322 bytes. If it leaves an
    // encoded word or a line break in place, don't guess what it meant.
    let subject = match fields.remove("subject") {
        None => Some(String::new()),
        Some(Value::String(value))
            if !has_encoded_word(&value) && !value.chars().any(|c| c.is_control() && c != '\t') =>
        {
            Some(value)
        }
        _ => None,
    };
    let text = if keep_text {
        match fields.remove("plaintextBody") {
            None => Some(String::new()),
            Some(Value::String(value)) => Some(value),
            _ => None,
        }
    } else {
        None
    };
    Message {
        id,
        received_at_ms,
        mailbox,
        recipients,
        sender,
        sender_name,
        subject,
        text,
    }
}

fn has_encoded_word(value: &str) -> bool {
    value.split("=?").skip(1).any(|word| {
        let mut parts = word.splitn(3, '?');
        let charset = parts.next().unwrap_or_default();
        !charset.is_empty()
            && charset.bytes().all(|c| c.is_ascii_graphic())
            && parts
                .next()
                .is_some_and(|encoding| matches!(encoding, "B" | "b" | "Q" | "q"))
            && parts.next().is_some_and(|text| text.contains("?="))
    })
}

fn object(value: Value) -> Result<Object, UnreadableReply> {
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(UnreadableReply),
    }
}

fn array(value: Option<Value>) -> Result<Vec<Value>, UnreadableReply> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(array)) => Ok(array),
        _ => Err(UnreadableReply),
    }
}

fn string(object: &mut Object, key: &str) -> Option<String> {
    match object.remove(key) {
        Some(Value::String(string)) => Some(string),
        _ => None,
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|c| c.is_ascii_graphic() && c != b'@')
}
