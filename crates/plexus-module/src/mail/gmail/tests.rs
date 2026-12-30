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
