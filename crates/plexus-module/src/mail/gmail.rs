use std::sync::{Arc, Condvar, Mutex};

use plexus_core::governance::assigned_mail::{AssignedMailCall, AssignedMailRefusal, MailAction};
use plexus_mail::look::{self, CallError, Gmail, MessageFormat, Reply, SearchRequest};
use serde_json::Value;

use crate::composition::FacadeEngine;

pub(super) type Factory = Arc<dyn Fn(&str) -> Box<dyn Gmail> + Send + Sync>;

pub(super) fn governed(engine: FacadeEngine) -> Factory {
    Arc::new(move |assignment_id| {
        Box::new(Governed {
            engine: engine.clone(),
            assignment_id: assignment_id.into(),
        })
    })
}

struct Governed {
    engine: FacadeEngine,
    assignment_id: String,
}

impl Governed {
    fn call(
        &self,
        account_id: &str,
        action: MailAction,
        arguments: Value,
    ) -> Result<Reply, CallError> {
        let reply = self
            .engine
            .call_assigned_mail(AssignedMailCall {
                assignment_id: &self.assignment_id,
                account_id,
                action,
                arguments,
            })
            .map_err(|refusal| match refusal {
                AssignedMailRefusal::Quota => CallError::Quota,
                AssignedMailRefusal::Temporary => CallError::Temporary,
                AssignedMailRefusal::PermissionMissing => CallError::PermissionMissing,
                AssignedMailRefusal::SignInNeeded => CallError::SignInNeeded,
                AssignedMailRefusal::AccountGone => CallError::AccountGone,
                AssignedMailRefusal::NotFound => CallError::NotFound,
                AssignedMailRefusal::Unreadable => CallError::Unreadable,
            })?;
        Ok(Reply::new(reply.body, reply.http_date))
    }
}

impl Gmail for Governed {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError> {
        self.call(account, MailAction::SearchThreads, request.arguments())
    }

    fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError> {
        self.call(
            account,
            MailAction::GetThread,
            look::thread_arguments(thread),
        )
    }

    fn get_message(
        &mut self,
        account: &str,
        message: &str,
        format: MessageFormat,
    ) -> Result<Reply, CallError> {
        self.call(account, MailAction::GetMessage, format.arguments(message))
    }
}

#[derive(Default)]
pub(super) struct Lane {
    state: Mutex<LaneState>,
    wake: Condvar,
}

#[derive(Default)]
struct LaneState {
    active: bool,
    foreground_waiting: usize,
}

struct Turn<'a>(&'a Lane);

impl Lane {
    fn enter(&self, foreground: bool) -> Result<Turn<'_>, CallError> {
        let mut state = self.state.lock().map_err(|_| CallError::Temporary)?;
        if foreground {
            state.foreground_waiting += 1;
            #[cfg(test)]
            self.wake.notify_all();
        }
        state = self
            .wake
            .wait_while(state, |state| {
                state.active || !foreground && state.foreground_waiting != 0
            })
            .map_err(|_| CallError::Temporary)?;
        if foreground {
            state.foreground_waiting -= 1;
        }
        state.active = true;
        Ok(Turn(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plexus_mail::{
        look::Clock,
        rule::{History, Rule, Version},
        store::Store,
        test_support::{Mailbox, TestClock},
    };
    use serde_json::json;
    use std::{sync::mpsc, time::Duration};

    struct Peer {
        mailbox: Arc<Mutex<Mailbox>>,
        order: mpsc::Sender<&'static str>,
        hold: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    }

    impl Gmail for Peer {
        fn search_threads(
            &mut self,
            account: &str,
            request: SearchRequest<'_>,
        ) -> Result<Reply, CallError> {
            self.order.send("look").unwrap();
            let reply = self
                .mailbox
                .lock()
                .unwrap()
                .search_threads(account, request);
            if let Some((started, go)) = self.hold.take() {
                started.send(()).unwrap();
                go.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            reply
        }

        fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError> {
            self.mailbox.lock().unwrap().get_thread(account, thread)
        }

        fn get_message(
            &mut self,
            account: &str,
            message: &str,
            format: MessageFormat,
        ) -> Result<Reply, CallError> {
            self.order.send("mail_gmail").unwrap();
            self.mailbox
                .lock()
                .unwrap()
                .get_message(account, message, format)
        }
    }

    #[test]
    fn a_foreground_mail_read_takes_the_next_gmail_turn_between_pages() {
        let scratch = plexus_core::test_scratch::Scratch::directory("assigned-mail-priority");
        let store = Store::open(scratch.path()).unwrap();
        let start = 1_798_586_100_000;
        let clock = TestClock::new(start);
        let history = History::new(
            "billing@example.com".into(),
            start,
            vec![Version {
                revision: "1".into(),
                effective_ms: start,
                until_ms: None,
                rule: Rule::all_new(),
            }],
        )
        .unwrap();
        store
            .apply_assignment("account", "assignment", None, &history, clock.now_ms())
            .unwrap();
        clock.advance(60_000);
        let mut mailbox = Mailbox::new("account", clock.clone());
        let message = mailbox.put("first-thread", json!({}));
        for i in 0..50 {
            mailbox.put(&format!("thread-{i}"), json!({}));
        }
        let mailbox = Arc::new(Mutex::new(mailbox));
        let lane = &Lane::default();
        let (order, seen) = mpsc::channel();
        let (started, looking) = mpsc::channel();
        let (resume, go) = mpsc::channel();
        let scanning = Peer {
            mailbox: mailbox.clone(),
            order: order.clone(),
            hold: Some((started, go)),
        };
        let reading = Peer {
            mailbox,
            order,
            hold: None,
        };
        std::thread::scope(|threads| {
            threads.spawn(|| {
                let mut client = Client {
                    gmail: Box::new(scanning),
                    lane,
                    foreground: false,
                    contacted: false,
                    allowed: None,
                };
                assert!(matches!(
                    look::run(&store, &mut client, &clock, "account", false),
                    Ok(look::LookResult::Finished { .. })
                ));
            });
            looking.recv_timeout(Duration::from_secs(5)).unwrap();
            threads.spawn(|| {
                let mut client = Client {
                    gmail: Box::new(reading),
                    lane,
                    foreground: true,
                    contacted: false,
                    allowed: None,
                };
                assert!(client
                    .get_message("account", &message, MessageFormat::PlainText)
                    .is_ok());
            });
            let (queued, timeout) = lane
                .wake
                .wait_timeout_while(
                    lane.state.lock().unwrap(),
                    Duration::from_secs(5),
                    |state| state.foreground_waiting == 0,
                )
                .unwrap();
            assert!(!timeout.timed_out());
            drop(queued);
            resume.send(()).unwrap();
        });
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            ["look", "mail_gmail", "look"]
        );
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.active = false;
            self.0.wake.notify_all();
        }
    }
}

pub(super) struct Client<'a> {
    pub gmail: Box<dyn Gmail>,
    pub lane: &'a Lane,
    pub foreground: bool,
    pub contacted: bool,
    pub allowed: Option<&'a dyn Fn() -> bool>,
}

impl Gmail for Client<'_> {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError> {
        let _turn = self.lane.enter(self.foreground)?;
        if self.allowed.is_some_and(|allowed| !allowed()) {
            return Err(CallError::Temporary);
        }
        self.contacted = true;
        self.gmail.search_threads(account, request)
    }

    fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError> {
        let _turn = self.lane.enter(self.foreground)?;
        if self.allowed.is_some_and(|allowed| !allowed()) {
            return Err(CallError::Temporary);
        }
        self.contacted = true;
        self.gmail.get_thread(account, thread)
    }

    fn get_message(
        &mut self,
        account: &str,
        message: &str,
        format: MessageFormat,
    ) -> Result<Reply, CallError> {
        let _turn = self.lane.enter(self.foreground)?;
        if self.allowed.is_some_and(|allowed| !allowed()) {
            return Err(CallError::Temporary);
        }
        self.contacted = true;
        self.gmail.get_message(account, message, format)
    }
}
