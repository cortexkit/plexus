#![cfg(feature = "test-support")]

mod delivery;
mod headers;
mod scans;

use plexus_mail::{
    look::{self, Clock, LookResult},
    rule::{History, Rule, Version},
    store::{ListScope, Store},
    test_support::{Mailbox, TestClock},
};
use serde_json::json;

const START: i64 = 1_800_000_000_000;
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const ACCOUNT: &str = "test-account";
const ASSIGNMENT: &str = "test-assignment";
const ADDRESS: &str = "billing@example.com";
const ADA: &str = "ada@example.org";
const BO: &str = "bo@example.org";

struct Setup {
    db: Store,
    scratch: tempfile::TempDir,
    clock: TestClock,
    gmail: Mailbox,
}

impl Setup {
    fn new() -> Self {
        Self::at(START, history(rule(&[ADA], Some("Invoice"))))
    }

    fn at(now: i64, history: History) -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let db = Store::open(scratch.path()).unwrap();
        let clock = TestClock::new(now);
        let gmail = Mailbox::new(ACCOUNT, clock.clone());
        db.apply_assignment(ACCOUNT, ASSIGNMENT, None, &history, now)
            .unwrap();
        Self {
            db,
            scratch,
            clock,
            gmail,
        }
    }

    fn scan(&mut self) {
        assert!(matches!(
            look::run(&self.db, &mut self.gmail, &self.clock, ACCOUNT, true),
            Ok(LookResult::Finished { .. })
        ));
    }

    fn put(&mut self, thread: &str) -> String {
        self.gmail.put(thread, json!({}))
    }

    fn listed(&mut self, revision: &str) -> Vec<i64> {
        let mut cursor = None;
        let mut receipts = Vec::new();
        loop {
            let page = look::list(
                &self.db,
                &mut self.gmail,
                &self.clock,
                ListScope {
                    assignment_id: ASSIGNMENT,
                    revision,
                    batch_ref: None,
                    cursor: cursor.as_deref(),
                },
            )
            .unwrap();
            receipts.extend(
                page.messages
                    .into_iter()
                    .map(|message| message.received_at_ms),
            );
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        receipts.sort_unstable();
        receipts
    }
}

fn rule(from: &[&str], subject: Option<&str>) -> Rule {
    let mut rule = json!({});
    if !from.is_empty() {
        rule["from"] = json!(from);
    }
    if let Some(subject) = subject {
        rule["subject_contains"] = json!(subject);
    }
    serde_json::from_value(rule).unwrap()
}

fn version(revision: &str, effective_ms: i64, until_ms: Option<i64>, rule: Rule) -> Version {
    Version {
        revision: revision.into(),
        effective_ms,
        until_ms,
        rule,
    }
}

fn history(rule: Rule) -> History {
    History::new(ADDRESS.into(), START, vec![version("1", START, None, rule)]).unwrap()
}
