//! Offline Gmail transport that produces the recorded JSON shapes, so later
//! integration tests can exercise the same parser as the real adapter.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use chrono::{FixedOffset, NaiveDate, Offset, TimeZone, Utc};
use serde_json::{Value, json};

use crate::look::{CallError, Clock, Gmail, MessageFormat, Reply, SearchRequest};

#[derive(Clone)]
pub struct TestClock(Arc<AtomicI64>);

impl TestClock {
    pub fn new(now_ms: i64) -> Self {
        Self(Arc::new(AtomicI64::new(now_ms)))
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub struct Mailbox {
    clock: TestClock,
    account: String,
    mails: BTreeMap<String, Value>,
    next_id: u64,
    calls: Vec<Call>,
    faults: BTreeMap<usize, Fault>,
    server_offset_ms: i64,
    mailbox_timezone: FixedOffset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Search,
    Thread,
    Minimal,
    PlainText,
}

enum Fault {
    Failure(CallError),
    Reply(Value),
}

impl Mailbox {
    pub fn new(account: &str, clock: TestClock) -> Self {
        Self {
            clock,
            account: account.into(),
            mails: BTreeMap::new(),
            next_id: 0,
            calls: Vec::new(),
            faults: BTreeMap::new(),
            server_offset_ms: 0,
            mailbox_timezone: Utc.fix(),
        }
    }

    pub fn set_server_offset(&mut self, ms: i64) {
        self.server_offset_ms = ms;
    }
    pub fn set_mailbox_offset(&mut self, seconds: i32) {
        self.mailbox_timezone = FixedOffset::east_opt(seconds).expect("fixed mailbox timezone");
    }
    pub fn switch_account(&mut self, account: &str) {
        self.account = account.into();
        self.mails.clear();
    }
    pub fn calls(&self) -> &[Call] {
        &self.calls
    }
    pub fn fail_call(&mut self, nth_from_now: usize, failure: CallError) {
        self.faults
            .insert(self.calls.len() + nth_from_now, Fault::Failure(failure));
    }
    pub fn replace_reply(&mut self, nth_from_now: usize, body: Value) {
        self.faults
            .insert(self.calls.len() + nth_from_now, Fault::Reply(body));
    }

    /// Add a synthetic message in the documented format, with a default ID,
    /// receipt time and Inbox label. Tests can overlay deliberately bad facts.
    pub fn put(&mut self, thread: &str, fields: Value) -> String {
        let id = format!("m{:08}", self.next_id);
        self.next_id += 1;
        let mut message = json!({
            "id":id,"threadId":thread,"internalDate":(self.clock.now_ms() + self.server_offset_ms).to_string(),
            "labelIds":["INBOX","UNREAD"],"sender":"ada@example.org","toRecipients":["billing@example.com"],
            "subject":"Invoice", "snippet":"Preview never retained", "plaintextBody":"Example body",
        });
        message
            .as_object_mut()
            .expect("message object")
            .extend(fields.as_object().expect("message overlay").clone());
        self.mails.insert(id.clone(), message);
        id
    }

    pub fn set_labels(&mut self, id: &str, labels: &[&str]) {
        self.message_mut(id)["labelIds"] = json!(labels);
    }
    pub fn message_mut(&mut self, id: &str) -> &mut Value {
        self.mails.get_mut(id).expect("known message")
    }
    pub fn remove(&mut self, id: &str) {
        self.mails.remove(id);
    }

    fn before(&mut self, account: &str, call: Call) -> Result<Option<Reply>, CallError> {
        if self.account != account {
            return Err(CallError::AccountGone);
        }
        let nth = self.calls.len();
        self.calls.push(call);
        match self.faults.remove(&nth) {
            Some(Fault::Failure(error)) => Err(error),
            Some(Fault::Reply(body)) => Ok(Some(self.reply(body))),
            None => Ok(None),
        }
    }

    fn reply(&self, body: Value) -> Reply {
        let ms = (self.clock.now_ms() + self.server_offset_ms)
            .try_into()
            .expect("post-epoch clock");
        Reply::new(
            body,
            Some(httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_millis(ms),
            )),
        )
    }
}

impl Gmail for Mailbox {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError> {
        if let Some(reply) = self.before(account, Call::Search)? {
            return Ok(reply);
        }
        let args = request.arguments();
        let query = args["query"]
            .as_str()
            .and_then(|query| query.strip_prefix("in:inbox after:"))
            .ok_or(CallError::Unreadable)?;
        let after = NaiveDate::parse_from_str(query, "%Y/%m/%d")
            .ok()
            .and_then(|date| date.and_hms_opt(0, 0, 0))
            .and_then(|date| self.mailbox_timezone.from_local_datetime(&date).single())
            .ok_or(CallError::Unreadable)?
            .timestamp_millis();
        let size = args["pageSize"].as_u64().unwrap_or(20);
        let size = match size {
            0 => 20,
            1..=50 => size as usize,
            _ => return Err(CallError::Unreadable),
        };
        let offset = match args["pageToken"].as_str() {
            Some(token) => token
                .strip_prefix("page-")
                .and_then(|offset| offset.parse::<usize>().ok())
                .ok_or(CallError::Unreadable)?,
            None => 0,
        };
        let mut threads: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
        for mail in self.mails.values().filter(|mail| !excluded(mail)) {
            threads
                .entry(mail["threadId"].as_str().expect("synthetic thread ID"))
                .or_default()
                .push(mail);
        }
        let mut hits: Vec<_> = threads
            .into_iter()
            .filter(|(_, mails)| {
                mails
                    .iter()
                    .any(|mail| has_label(mail, "INBOX") && time(mail) >= after)
            })
            .collect();
        for (_, mails) in &mut hits {
            mails.sort_by_key(|mail| std::cmp::Reverse(time(mail)));
        }
        hits.sort_by_key(|(_, mails)| std::cmp::Reverse(time(mails[0])));
        if offset >= hits.len() {
            return Ok(self.reply(json!({})));
        }
        let threads: Vec<_> = hits
            .iter()
            .skip(offset)
            .take(size)
            .map(|(id, mails)| {
                let shown: Vec<_> = mails
                    .iter()
                    .take(5)
                    .rev()
                    .map(|mail| projection(mail, false))
                    .collect();
                json!({"id":id,"messageCount":mails.len(),"messages":shown})
            })
            .collect();
        let mut result = json!({"threads":threads});
        if offset.saturating_add(size) < hits.len() {
            result["nextPageToken"] = json!(format!("page-{}", offset + size));
        }
        Ok(self.reply(result))
    }

    fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError> {
        if let Some(reply) = self.before(account, Call::Thread)? {
            return Ok(reply);
        }
        let mut messages: Vec<_> = self
            .mails
            .values()
            .filter(|mail| mail["threadId"] == thread && !excluded(mail))
            .collect();
        if messages.is_empty() {
            return Ok(self.reply(json!({})));
        }
        messages.sort_by_key(|mail| time(mail));
        let messages: Vec<_> = messages
            .into_iter()
            .map(|mail| projection(mail, false))
            .collect();
        Ok(self.reply(json!({"id":thread,"messageCount":messages.len(),"messages":messages})))
    }

    fn get_message(
        &mut self,
        account: &str,
        message: &str,
        format: MessageFormat,
    ) -> Result<Reply, CallError> {
        let keep = format == MessageFormat::PlainText;
        let call = if keep { Call::PlainText } else { Call::Minimal };
        if let Some(reply) = self.before(account, call)? {
            return Ok(reply);
        }
        let mail = self.mails.get(message).ok_or(CallError::NotFound)?;
        Ok(self.reply(projection(mail, keep)))
    }
}

fn time(mail: &Value) -> i64 {
    mail["internalDate"]
        .as_str()
        .and_then(|value| value.parse().ok())
        .unwrap_or(i64::MIN)
}

fn has_label(mail: &Value, label: &str) -> bool {
    mail["labelIds"]
        .as_array()
        .is_some_and(|labels| labels.iter().any(|l| l == label))
}

fn excluded(mail: &Value) -> bool {
    ["TRASH", "SPAM", "DRAFT"]
        .into_iter()
        .any(|label| has_label(mail, label))
}

fn projection(mail: &Value, keep_text: bool) -> Value {
    let mut mail = mail.clone();
    let fields = mail.as_object_mut().expect("message object");
    if !keep_text {
        fields.remove("plaintextBody");
    }
    fields.remove("htmlBody");
    mail
}
