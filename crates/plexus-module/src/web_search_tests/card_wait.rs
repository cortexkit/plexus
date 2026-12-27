use super::*;
use crate::tool_display::WEB_SEARCH_PIN;
use plexus_core::web_search::budget::CatalogBudgetPeer;
use plexus_core::web_search::routing::{fake::FakeRouter, RouteRef, RoutingCallError, RoutingPeer};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const CHANNEL: u16 = 61;
const OTHER_CHANNEL: u16 = 62;
const EPOCH: u32 = 3;
/// The channel that `call_mode_tests::bind_route` binds, at [`EPOCH`].
const BOUND_CHANNEL: u16 = 17;
const QUERY: &str = "recent public library opening times";

const PENDING: &[u8] = include_bytes!("../../../plexus-core/tests/fixtures/cortexkit-role-budget-0.1.7/budget-v1/verdict-pending-before-filing.json");
const REFUSE: &[u8] = include_bytes!("../../../plexus-core/tests/fixtures/cortexkit-role-budget-0.1.7/budget-v1/verdict-refuse-totals-unsynced.json");
const WITHDRAW: &[u8] = include_bytes!("../../../plexus-core/tests/fixtures/cortexkit-role-budget-0.1.7/budget-v1/withdraw-unknown.json");
const ALLOW: &[u8] = include_bytes!("../../../plexus-core/tests/fixtures/cortexkit-role-budget-0.1.7/budget-v1/verdict-allow-with-hold.json");
const UNSETTLED: &[u8] = br#"{"decision":"wait","retry_after_ms":5000}"#;

fn envelope(body: &[u8]) -> Vec<u8> {
    let result: Value = serde_json::from_slice(body).unwrap();
    serde_json::to_vec(&json!({"result": result})).unwrap()
}

struct PricedRouter(FakeRouter);

impl RoutingPeer for PricedRouter {
    fn call(
        &self,
        method: &str,
        params: Value,
        scope: Option<&plexus_core::scope::CallScope>,
        timeout: Duration,
    ) -> Result<Value, RoutingCallError> {
        let mut reply = self.0.call(method, params, scope, timeout)?;
        if method == "route.select" {
            reply["result"]["price"] =
                json!({"basis":"metered","rates":{"request.per_request":{"rate":0.01}}});
        }
        Ok(reply)
    }
}

#[derive(Default)]
struct Gate {
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    wake: Condvar,
}

impl Gate {
    fn pause(&self) {
        self.entered.notify_one();
        let (released, _) = self
            .wake
            .wait_timeout_while(
                self.released.lock().unwrap(),
                crate::bounded::HANG_GUARD,
                |released| !*released,
            )
            .unwrap();
        assert!(*released, "test did not release its Tracker reply");
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_one();
    }
}

enum Answer {
    Reply(&'static [u8]),
    Down,
    Elapse(u64, &'static [u8]),
    Park(Arc<Gate>, &'static [u8]),
}

#[derive(Default)]
struct Tracker {
    time: Arc<AtomicU64>,
    verdict_changed: tokio::sync::Notify,
    withdrawal_changed: tokio::sync::Notify,
    calls: Mutex<Vec<(u64, Value)>>,
    answers: Mutex<VecDeque<Answer>>,
    withdrawal_down: AtomicBool,
}

impl Tracker {
    fn reply(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let frame: Value = serde_json::from_slice(bytes).unwrap();
        let method = frame["method"].as_str().unwrap().to_owned();
        self.calls
            .lock()
            .unwrap()
            .push((self.time.load(SeqCst), frame));
        match method.as_str() {
            "budget.verdict" => {
                self.verdict_changed.notify_one();
                let answer = self.answers.lock().unwrap().pop_front();
                match answer.unwrap_or(Answer::Reply(PENDING)) {
                    Answer::Reply(bytes) => Some(envelope(bytes)),
                    Answer::Down => None,
                    Answer::Elapse(ms, bytes) => {
                        self.time.fetch_add(ms, SeqCst);
                        Some(envelope(bytes))
                    }
                    Answer::Park(gate, bytes) => {
                        gate.pause();
                        Some(envelope(bytes))
                    }
                }
            }
            "budget.withdraw" => {
                self.withdrawal_changed.notify_one();
                (!self.withdrawal_down.load(SeqCst)).then(|| envelope(WITHDRAW))
            }
            "budget.release" => Some(br#"{"result":{"released":true}}"#.to_vec()),
            method => panic!("unexpected Tracker method {method}"),
        }
    }

    fn verdicts(&self) -> Vec<(u64, Value)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, frame)| frame["method"] == "budget.verdict")
            .map(|(at, frame)| (*at, frame["params"].clone()))
            .collect()
    }

    fn assert_same_request_and_paced(&self) {
        let verdicts = self.verdicts();
        assert!(verdicts.len() > 1, "the priced request was never re-asked");
        assert_eq!(verdicts[0].1["est_cost_nanos"], 10_000_000);
        for pair in verdicts.windows(2) {
            assert!(pair[1].0 - pair[0].0 >= 2000, "{pair:?}");
            assert_eq!(
                pair[1].1, pair[0].1,
                "the complete priced request must be identical"
            );
        }
    }

    fn calls_to(&self, method: &str) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, frame)| frame["method"] == method)
            .map(|(_, frame)| frame["params"].clone())
            .collect()
    }
}

struct Harness {
    fixture: Fixture,
    tracker: Arc<Tracker>,
    state: Arc<ModuleState>,
    routes: Arc<RouteBindings>,
    correlation: AtomicU64,
}

impl Harness {
    fn new(capability: bool, answers: impl IntoIterator<Item = Answer>) -> Self {
        Self::with_clock(capability, answers, true)
    }

    fn with_clock(
        capability: bool,
        answers: impl IntoIterator<Item = Answer>,
        simulated: bool,
    ) -> Self {
        Self::with_limits(capability, answers, simulated, false)
    }

    fn with_limits(
        capability: bool,
        answers: impl IntoIterator<Item = Answer>,
        simulated: bool,
        limits_known: bool,
    ) -> Self {
        let mut fixture = Fixture::new("card-wait");
        let tracker = Arc::new(Tracker {
            answers: Mutex::new(answers.into_iter().collect()),
            ..Default::default()
        });
        let source = tracker.clone();
        let wall = tracker.time.clone();
        let mut service = WebSearchService::with_clock(
            Arc::new(ExaRestBackend),
            Arc::new(move || NOW_MS + wall.load(SeqCst) as i64),
        )
        .with_router(Arc::new(PricedRouter(FakeRouter::ranked(vec![
            RouteRef::new("exa", "search"),
        ]))))
        .with_budget_peer(CatalogBudgetPeer::stand_in_with_limits_for_test(
            capability,
            false,
            limits_known,
            Arc::new(move |bytes| source.reply(bytes)),
        ));
        if simulated {
            let elapsed = tracker.time.clone();
            let move_time = tracker.time.clone();
            let start = Instant::now();
            service = service.with_card_wait_clock_for_test(
                Arc::new(move || start + Duration::from_millis(elapsed.load(SeqCst))),
                Arc::new(move |duration| {
                    move_time.fetch_add(duration.as_nanos().div_ceil(1_000_000) as u64, SeqCst);
                }),
            );
        }
        fixture.web_search = Arc::new(service);
        let mut runtime = fixture.runtime();
        runtime.engine = runtime
            .engine
            .with_consent_wait_hook(Arc::new(crate::request_execution::ConsentWaitCapacity));
        let state = Arc::new(ModuleState {
            runtime,
            health: Arc::new(crate::health::HealthState::new()),
        });
        let routes = Arc::new(RouteBindings::new());
        for (channel, principal) in [(CHANNEL, aft()), (OTHER_CHANNEL, Principal::Direct)] {
            routes
                .insert_mode(channel, EPOCH, principal, None, CallMode::Classic)
                .unwrap();
        }
        Self {
            fixture,
            tracker,
            state,
            routes,
            correlation: AtomicU64::new(100),
        }
    }

    fn db(&self) -> Connection {
        Connection::open(self.fixture.path.path()).unwrap()
    }

    fn rows(&self) -> Vec<(String, String)> {
        let db = self.db();
        let mut statement = db.prepare("SELECT resume_id, state FROM web_search_card_wait ORDER BY first_pending_at_ms, resume_id").unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    async fn start(&self, channel: u16, corr: u64, args: Value) -> mpsc::Receiver<Frame> {
        self.start_call(
            channel,
            corr,
            json!({"name":"web_search","schema_pin":WEB_SEARCH_PIN,"arguments":args}),
        )
        .await
    }

    async fn start_call(&self, channel: u16, corr: u64, body: Value) -> mpsc::Receiver<Frame> {
        let (tx, rx) = mpsc::channel(2);
        let request = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            EPOCH,
            corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        crate::tool_dispatch::handle_frame(request, &tx, &self.state, &self.routes)
            .await
            .unwrap();
        rx
    }

    /// Bind [`BOUND_CHANNEL`] with a real `route.bind`, so the daemon's scope
    /// stamp is read the way it is in service.
    async fn bind(
        &self,
        principal: Principal,
        scope: Option<subc_protocol::scope::ScopeStamp>,
        mode: Option<CallMode>,
    ) {
        let reply =
            crate::call_mode_tests::bind_route(&self.state, &self.routes, principal, scope, mode)
                .await;
        assert_eq!(reply.header.ty, FrameType::Response);
    }

    /// Search on [`BOUND_CHANNEL`] with exactly this pin, or none.
    async fn start_bound(&self, pin: Option<&str>) -> mpsc::Receiver<Frame> {
        let mut body = json!({"name":"web_search","arguments":{"query":QUERY}});
        if let Some(pin) = pin {
            body["schema_pin"] = json!(pin);
        }
        self.start_call(BOUND_CHANNEL, 10, body).await
    }

    async fn goodbye(&self, channel: u16, epoch: u32) {
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Goodbye,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            0,
            Vec::new(),
        )
        .unwrap();
        let (writer, _) = mpsc::channel(1);
        crate::tool_dispatch::handle_frame(frame, &writer, &self.state, &self.routes)
            .await
            .unwrap();
    }

    fn usage_reports(&self) -> i64 {
        self.db()
            .query_row("SELECT COUNT(*) FROM usage_outbox", [], |row| row.get(0))
            .unwrap()
    }

    async fn search(&self, args: Value) -> Value {
        receive(
            self.start(CHANNEL, self.correlation.fetch_add(1, SeqCst), args)
                .await,
        )
        .await
    }

    async fn search_with_pin(&self, args: Value, pin: Option<Value>) -> Value {
        let mut body = json!({"name":"web_search","arguments":args});
        if let Some(pin) = pin {
            body["schema_pin"] = pin;
        }
        receive(
            self.start_call(CHANNEL, self.correlation.fetch_add(1, SeqCst), body)
                .await,
        )
        .await
    }

    async fn pending(&self) -> Value {
        let reply = self
            .search(json!({"query": format!(" {QUERY} "), "max_results": 4}))
            .await;
        assert_eq!(code(&reply), "spend_approval_pending", "{reply}");
        reply
    }
}

async fn receive(mut rx: mpsc::Receiver<Frame>) -> Value {
    let frame = recv_within(rx.recv(), crate::bounded::HANG_GUARD, "web search reply").await;
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice(&frame.body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn web_search_records_spending_wait_timeout_replies() {
    const FIXTURES: &str = "tests/fixtures/web-search-spend-limit-v1";
    for (name, code, message, answers, elapsed) in [
        (
            "check-unavailable.tool-result-v1.json",
            "spend_check_unavailable",
            "Your spending limits can't be checked at the moment, so nothing was sent. Try again in a minute.",
            std::iter::repeat_with(|| Answer::Down).take(7).collect::<Vec<_>>(),
            60_000,
        ),
        (
            "spending-unsettled.tool-result-v1.json",
            "spending_unsettled",
            "Your earlier spending couldn't be added up yet, so nothing was sent. Try again in a minute.",
            std::iter::repeat_with(|| Answer::Reply(UNSETTLED)).take(6).collect::<Vec<_>>(),
            30_000,
        ),
    ] {
        let h = Harness::with_limits(false, std::iter::once(Answer::Reply(REFUSE)).chain(answers), true, true);
        let known_limit = h.search(json!({"query": "a search refused by a known limit"})).await;
        assert_eq!(known_limit["error"]["code"], "spend_limit_reached");
        h.routes.insert_bound((CHANNEL, EPOCH), aft(), None, CallMode::Classic, None, None, None, true, false, None, false, None, false).unwrap();
        let mut rx = h.start(CHANNEL, 12, json!({"query": QUERY})).await;
        let frame = recv_within(rx.recv(), crate::bounded::HANG_GUARD, "spending wait timeout reply").await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(reply["errorCode"], code);
        assert_eq!(reply["structuredContent"], json!({"code":code,"message":message,"retryable":true,"transmission":"not_sent"}));
        assert_eq!(reply["content"][0]["text"], format!("web_search was refused ({code}): {message}"));
        assert_eq!(h.tracker.time.load(SeqCst), elapsed);
        assert_eq!(h.fixture.requests(), 0);
        let mut body = frame.body.to_vec();
        body.push(b'\n');
        if let Some(dir) = std::env::var_os("PLEXUS_REGENERATE_SEARCH_BUDGET_CAPTURES") {
            std::fs::write(std::path::Path::new(&dir).join(name), body).unwrap();
        } else {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES).join(name);
            assert_eq!(body, std::fs::read(path).unwrap());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn web_search_wait_verdict_keeps_the_existing_spending_card() {
    let h = Harness::new(
        true,
        [
            Answer::Reply(PENDING),
            Answer::Reply(UNSETTLED),
            Answer::Reply(ALLOW),
        ],
    );
    let reply = h.search(json!({"query": QUERY})).await;
    assert_eq!(reply["result"]["backend"], "exa", "{reply}");
    h.tracker.assert_same_request_and_paced();
    assert_eq!(
        h.tracker.verdicts()[2].0,
        4_000,
        "the existing card still polls at its own pace"
    );
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 1);
}

fn resume_id(reply: &Value) -> &str {
    reply["error"]["detail"]["resume_id"]
        .as_str()
        .expect("pending resume id")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_releases_dispatch_capacity_then_allows_exactly_once() {
    let gate = Arc::new(Gate::default());
    let h = Harness::new(
        true,
        [Answer::Reply(PENDING), Answer::Park(gate.clone(), ALLOW)],
    );
    let response = h.start(CHANNEL, 10, json!({"query": QUERY})).await;
    tokio::time::timeout(crate::bounded::HANG_GUARD, gate.entered.notified())
        .await
        .expect("parked Tracker poll");
    assert_eq!(
        h.routes.blocking.available_permits(),
        crate::routes::MAX_BLOCKING_REQUESTS
    );
    assert_eq!(h.fixture.requests(), 0);
    assert!(h
        .fixture
        .audit()
        .iter()
        .any(|row| row.reason_code == "spend_approval_pending"
            && row.outcome.as_deref() == Some("not_sent")));
    assert_eq!(
        h.fixture
            .store
            .web_search_allowance_used("exa", "direct", NOW_MS)
            .unwrap(),
        0
    );
    gate.release();
    let reply = receive(response).await;
    assert_eq!(reply["result"]["backend"], "exa", "{reply}");
    assert_eq!(h.fixture.requests(), 1);
    assert!(h.rows().is_empty());
    h.tracker.assert_same_request_and_paced();
    let report: String = h
        .db()
        .query_row("SELECT params_json FROM usage_outbox", [], |row| row.get(0))
        .unwrap();
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(
        report["budget_request_id"],
        h.tracker.verdicts()[0].1["request_id"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_then_refuse_relays_the_tracker_limit_and_forgets() {
    let h = Harness::new(true, [Answer::Reply(PENDING), Answer::Reply(REFUSE)]);
    let reply = h.search(json!({"query": QUERY})).await;
    let verdict: Value = serde_json::from_slice(REFUSE).unwrap();
    assert_eq!(code(&reply), "spend_limit_reached", "{reply}");
    assert_eq!(reply["error"]["detail"], json!({"limit": verdict["limit"]}));
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 0);
    h.tracker.assert_same_request_and_paced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_for_180_seconds_hands_out_exact_detail_and_resume_dispatches_once() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    assert_eq!(h.tracker.time.load(SeqCst), 180_000);
    let id = resume_id(&pending);
    let price: Value = serde_json::from_slice(PENDING).unwrap();
    assert_eq!(
        pending["error"]["detail"],
        json!({"limit":price["limit"],"card_id":price["card_id"],"resume_id":id})
    );
    assert_eq!(pending["error"]["retryable"], true);
    assert_eq!(h.rows(), [(id.to_owned(), "ready".into())]);
    assert!(!h.tracker.verdicts()[0].1["request_id"]
        .as_str()
        .unwrap()
        .eq(id));
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Reply(ALLOW));
    let result = h.search(json!({"resume_id": id})).await;
    assert_eq!(result["result"]["backend"], "exa", "{result}");
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 1);
    assert_eq!(
        h.fixture
            .web_search_rows()
            .last()
            .unwrap()
            .query_text
            .as_deref(),
        Some(QUERY)
    );
    assert_eq!(
        code(&h.search(json!({"resume_id":id})).await),
        "invalid_request"
    );
    h.tracker.assert_same_request_and_paced();
}

async fn negotiated_pending(h: &Harness) -> Value {
    h.routes
        .insert_bound(
            (CHANNEL, EPOCH),
            aft(),
            None,
            CallMode::Classic,
            None,
            None,
            None,
            true,
            false,
            None,
            false,
            None,
            false,
        )
        .unwrap();
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        42,
        serde_json::to_vec(&json!({"name":"web_search","schema_pin":WEB_SEARCH_PIN,
            "arguments":{"query":QUERY}}))
        .unwrap(),
    )
    .unwrap();
    let (writer, receiver) = mpsc::channel(1);
    crate::tool_dispatch::handle_tool_request_with_web_search_reader(
        request,
        &writer,
        &h.state,
        &h.routes,
        crate::request_execution::RequestBudget::for_tool(Instant::now(), true),
        true,
    )
    .await
    .unwrap();
    receive(receiver).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negotiated_pending_reply_makes_the_resume_collectable() {
    let h = Harness::new(true, []);
    let pending = negotiated_pending(&h).await;
    assert!(pending.get("error").is_none());
    assert_eq!(pending["errorCode"], "spend_approval_pending");
    let id = pending["structuredContent"]["detail"]["resume_id"]
        .as_str()
        .unwrap();
    assert!(pending["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains(&json!({"resume_id":id}).to_string()));
    assert_eq!(h.rows(), [(id.to_owned(), "ready".into())]);
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Reply(ALLOW));
    let resumed = h.search(json!({"resume_id":id})).await;
    assert_eq!(resumed["isError"], false, "{resumed}");
    assert_eq!(h.fixture.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_resumes_cannot_share_the_claim() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let args = json!({"resume_id": resume_id(&pending)});
    let gate = Arc::new(Gate::default());
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Park(gate.clone(), ALLOW));
    let first = h.start(CHANNEL, 11, args.clone()).await;
    tokio::time::timeout(crate::bounded::HANG_GUARD, gate.entered.notified())
        .await
        .expect("first resume claim");
    let duplicate = receive(h.start(CHANNEL, 12, args).await).await;
    gate.release();
    assert_eq!(code(&duplicate), "invalid_request", "{duplicate}");
    assert_eq!(receive(first).await["result"]["backend"], "exa");
    assert_eq!(h.fixture.requests(), 1);
    assert!(h.rows().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_caller_and_unknown_resume_receive_the_same_private_refusal() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let attempts = h.tracker.verdicts().len();
    let wrong = receive(
        h.start(OTHER_CHANNEL, 11, json!({"resume_id":resume_id(&pending)}))
            .await,
    )
    .await;
    let unknown = h.search(json!({"resume_id":"unknown-resume"})).await;
    assert_eq!(wrong, unknown);
    assert_eq!(code(&wrong), "invalid_request");
    assert!(!wrong.to_string().contains(QUERY));
    assert_eq!(h.rows(), [(resume_id(&pending).to_owned(), "ready".into())]);
    assert_eq!(attempts, h.tracker.verdicts().len());
    assert_eq!(h.fixture.requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_from_a_gone_provider_releases_the_approved_hold() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    h.db()
        .execute(
            "UPDATE connections SET status='revoked' WHERE connection_id=?1",
            [CONNECTION],
        )
        .unwrap();
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Reply(ALLOW));
    let reply = h.search(json!({"resume_id":resume_id(&pending)})).await;
    assert!(reply.get("error").is_some(), "{reply}");
    assert_eq!(
        h.tracker.calls_to("budget.release"),
        [json!({"hold_id":"example-hold"})]
    );
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_down_during_wait_does_not_send_and_down_on_resume_keeps_the_row() {
    let h = Harness::new(
        true,
        [
            Answer::Reply(PENDING),
            Answer::Down,
            Answer::Down,
            Answer::Reply(ALLOW),
        ],
    );
    let reply = h.search(json!({"query":QUERY})).await;
    assert_eq!(reply["result"]["backend"], "exa", "{reply}");
    assert_eq!(h.tracker.verdicts().len(), 4, "outage did not end the wait");
    h.tracker.assert_same_request_and_paced();

    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let id = resume_id(&pending);
    h.tracker.answers.lock().unwrap().push_back(Answer::Down);
    let reply = h.search(json!({"resume_id":id})).await;
    assert_eq!(code(&reply), "spend_check_unavailable", "{reply}");
    assert_eq!(reply["error"]["retryable"], true);
    assert_eq!(h.rows(), [(id.to_owned(), "ready".into())]);
    assert_eq!(h.fixture.requests(), 0);
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Reply(ALLOW));
    assert_eq!(
        h.search(json!({"resume_id":id})).await["result"]["backend"],
        "exa"
    );
    h.tracker.assert_same_request_and_paced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_matches_the_full_coordinates_and_withdraws_even_if_already_closed() {
    let h = Harness::with_clock(true, [], false);
    let mut response = h.start(CHANNEL, 10, json!({"query":QUERY})).await;
    tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        h.tracker.verdict_changed.notified(),
    )
    .await
    .expect("first pending");
    let slots = tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        h.routes
            .blocking
            .clone()
            .acquire_many_owned(crate::routes::MAX_BLOCKING_REQUESTS as u32),
    )
    .await
    .expect("spending wait releases its work slot")
    .unwrap();
    let (writer, _) = mpsc::channel(1);
    for (channel, epoch, corr) in [
        (OTHER_CHANNEL, EPOCH, 10),
        (CHANNEL, EPOCH - 1, 10),
        (CHANNEL, EPOCH, 11),
        (CHANNEL, EPOCH, 10),
    ] {
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Cancel,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            corr,
            Vec::new(),
        )
        .unwrap();
        crate::tool_dispatch::handle_frame(frame, &writer, &h.state, &h.routes)
            .await
            .unwrap();
        if (channel, epoch, corr) != (CHANNEL, EPOCH, 10) {
            assert!(
                tokio::time::timeout(Duration::from_millis(20), response.recv())
                    .await
                    .is_err()
            );
        }
    }
    tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        h.tracker.withdrawal_changed.notified(),
    )
    .await
    .expect("cancellation withdraws behind a full work queue");
    drop(slots);
    let response = receive(response).await;
    assert_eq!(code(&response), "cancelled");
    assert_eq!(response["error"]["transmission"], "not_sent");
    let request_id = h.tracker.verdicts()[0].1["request_id"].clone();
    assert_eq!(
        h.tracker.calls_to("budget.withdraw"),
        [json!({"request_id":request_id})]
    );
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 0);
}

/// The scope stamp of a code program that Automations runs for one agent.
fn program_stamp() -> subc_protocol::scope::ScopeStamp {
    crate::call_mode_tests::code_program_stamp(AGENT)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_waits_for_the_answer_with_or_without_a_pin() {
    for pin in [None, Some(WEB_SEARCH_PIN)] {
        let h = Harness::new(
            true,
            [
                Answer::Reply(PENDING),
                Answer::Reply(PENDING),
                Answer::Reply(ALLOW),
            ],
        );
        h.bind(basal(), Some(program_stamp()), Some(CallMode::Codemode))
            .await;
        let reply = receive(h.start_bound(pin).await).await;
        assert_eq!(reply["result"]["backend"], "exa", "{pin:?}: {reply}");
        assert_eq!(h.tracker.verdicts().len(), 3);
        h.tracker.assert_same_request_and_paced();
        assert_eq!(h.fixture.requests(), 1);
        assert_eq!(h.usage_reports(), 1);
        assert!(h.rows().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_without_a_pin_gets_the_persons_no() {
    let h = Harness::new(true, [Answer::Reply(PENDING), Answer::Reply(REFUSE)]);
    h.bind(basal(), Some(program_stamp()), Some(CallMode::Codemode))
        .await;
    let reply = receive(h.start_bound(None).await).await;
    let verdict: Value = serde_json::from_slice(REFUSE).unwrap();
    assert_eq!(code(&reply), "spend_limit_reached", "{reply}");
    assert_eq!(reply["error"]["detail"], json!({"limit": verdict["limit"]}));
    assert_eq!(h.tracker.verdicts().len(), 2);
    assert_eq!(h.fixture.requests(), 0);
    assert_eq!(h.usage_reports(), 0);
    assert!(h.rows().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_authorized_program_that_automations_runs_waits_without_a_pin() {
    let unauthorized = program_stamp().with_owner_authorized(false);
    // Automations' own route is refused before a search is priced.
    let h = Harness::new(true, []);
    h.bind(
        basal(),
        Some(unauthorized.clone()),
        Some(CallMode::Codemode),
    )
    .await;
    let reply = receive(h.start_bound(None).await).await;
    assert_eq!(code(&reply), "flow_scope_required", "{reply}");
    assert!(h.tracker.verdicts().is_empty());

    // Another module may search on such a stamp, but keeps the pin rule.
    for stamp in [unauthorized, program_stamp()] {
        let h = Harness::new(true, []);
        h.bind(aft(), Some(stamp), Some(CallMode::Codemode)).await;
        let reply = receive(h.start_bound(None).await).await;
        assert_legacy_pending_refusal(&h, reply);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_with_a_run_id_and_the_current_pin_does_not_wait() {
    for mode in [CallMode::Flow, CallMode::Codemode] {
        let mut stamp = program_stamp();
        stamp.attributes.flow_id = Some("flow-search".into());
        let h = Harness::new(true, []);
        h.bind(basal(), Some(stamp), Some(mode)).await;
        let reply = receive(h.start_bound(Some(WEB_SEARCH_PIN)).await).await;
        assert_legacy_pending_refusal(&h, reply);
    }
}

#[derive(Clone, Copy, Debug)]
enum Close {
    Goodbye,
    Replaced,
    ConnectionLost,
}

impl Close {
    async fn run(self, h: &Harness) {
        match self {
            Self::Goodbye => h.goodbye(BOUND_CHANNEL, EPOCH).await,
            Self::Replaced => h.bind(Principal::Direct, None, None).await,
            Self::ConnectionLost => {
                let (writer, _) = mpsc::channel(1);
                crate::runtime_loop::dispatch_loop(
                    &mut tokio::io::empty(),
                    writer,
                    h.state.clone(),
                    h.routes.clone(),
                    h.routes.control_replies.clone(),
                )
                .await
                .unwrap();
            }
        }
    }
}

/// A program's search and a chat's both end when `close` takes their route.
async fn assert_close_withdraws_the_card(close: Close) {
    for program in [true, false] {
        let label = format!("{close:?}, program: {program}");
        let h = Harness::with_clock(true, [], false);
        let mut response = if program {
            h.bind(basal(), Some(program_stamp()), Some(CallMode::Codemode))
                .await;
            h.start_bound(None).await
        } else {
            h.bind(aft(), None, None).await;
            h.start_bound(Some(WEB_SEARCH_PIN)).await
        };
        tokio::time::timeout(
            crate::bounded::HANG_GUARD,
            h.tracker.verdict_changed.notified(),
        )
        .await
        .expect("first pending");
        // Another route's close, or an earlier epoch's, ends nothing here.
        h.goodbye(OTHER_CHANNEL, EPOCH).await;
        h.goodbye(BOUND_CHANNEL, EPOCH - 1).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), response.recv())
                .await
                .is_err(),
            "{label}"
        );
        close.run(&h).await;
        let reply = receive(response).await;
        assert_eq!(code(&reply), "cancelled", "{label}: {reply}");
        assert_eq!(reply["error"]["transmission"], "not_sent");
        let request_id = h.tracker.verdicts()[0].1["request_id"].clone();
        assert_eq!(
            h.tracker.calls_to("budget.withdraw"),
            [json!({"request_id":request_id})],
            "{label}"
        );
        assert!(h.rows().is_empty(), "{label}");
        assert_eq!(h.fixture.requests(), 0, "{label}");
        assert_eq!(h.usage_reports(), 0, "{label}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_route_withdraws_the_card_of_a_waiting_search() {
    assert_close_withdraws_the_card(Close::Goodbye).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_route_withdraws_the_card_of_a_waiting_search() {
    assert_close_withdraws_the_card(Close::Replaced).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_withdraws_the_card_of_a_waiting_search() {
    assert_close_withdraws_the_card(Close::ConnectionLost).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_that_arrives_as_the_route_closes_is_not_spent() {
    let gate = Arc::new(Gate::default());
    let h = Harness::new(
        true,
        [Answer::Reply(PENDING), Answer::Park(gate.clone(), ALLOW)],
    );
    h.bind(basal(), Some(program_stamp()), Some(CallMode::Codemode))
        .await;
    let response = h.start_bound(None).await;
    tokio::time::timeout(crate::bounded::HANG_GUARD, gate.entered.notified())
        .await
        .expect("parked Tracker poll");
    h.goodbye(BOUND_CHANNEL, EPOCH).await;
    gate.release();
    let reply = receive(response).await;
    assert_eq!(code(&reply), "cancelled", "{reply}");
    assert_eq!(
        h.tracker.calls_to("budget.release"),
        [json!({"hold_id":"example-hold"})]
    );
    assert_eq!(h.tracker.calls_to("budget.withdraw").len(), 1);
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 0);
    assert_eq!(h.usage_reports(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_already_sent_to_its_provider_outlives_its_route() {
    let h = Harness::new(true, [Answer::Reply(PENDING), Answer::Reply(ALLOW)]);
    let sent = h.fixture.transport.hold_action("search");
    h.bind(basal(), Some(program_stamp()), Some(CallMode::Codemode))
        .await;
    let response = h.start_bound(None).await;
    assert!(
        tokio::task::block_in_place(|| sent.wait_entered(crate::bounded::HANG_GUARD)),
        "the approved search was never sent"
    );
    h.goodbye(BOUND_CHANNEL, EPOCH).await;
    sent.release(1);
    let reply = receive(response).await;
    assert_eq!(reply["result"]["backend"], "exa", "{reply}");
    assert!(h.tracker.calls_to("budget.withdraw").is_empty());
    assert_eq!(h.usage_reports(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_withdraws_an_unhanded_card_and_failed_withdraw_is_retried() {
    let h = Harness::new(true, []);
    let (writer, receiver) = mpsc::channel(1);
    drop(receiver);
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        42,
        serde_json::to_vec(&json!({"name":"web_search","schema_pin":WEB_SEARCH_PIN,
            "arguments":{"query":QUERY}}))
        .unwrap(),
    )
    .unwrap();
    assert!(
        crate::tool_dispatch::handle_tool_request(request, &writer, &h.state, &h.routes)
            .await
            .is_err()
    );
    let rows = h.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "in_flight");
    let service = &h.state.runtime.web_search;
    service.recover_spending_cards(&h.fixture.store).unwrap();
    h.tracker.withdrawal_down.store(true, SeqCst);
    service
        .retry_spending_withdrawals(&h.fixture.store)
        .unwrap();
    assert_eq!(h.rows(), [(rows[0].0.clone(), "withdraw".into())]);
    let denied = h.search(json!({"resume_id":rows[0].0})).await;
    assert_eq!(code(&denied), "invalid_request");
    h.tracker.withdrawal_down.store(false, SeqCst);
    h.tracker.time.fetch_add(30_001, SeqCst);
    service
        .retry_spending_withdrawals(&h.fixture.store)
        .unwrap();
    let request_id = h.tracker.verdicts()[0].1["request_id"].clone();
    assert_eq!(
        h.tracker.calls_to("budget.withdraw"),
        vec![json!({"request_id":request_id}); 2]
    );
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_without_card_wait_keeps_the_legacy_refusal_bytes() {
    let h = Harness::new(false, []);
    let reply = h.search(json!({"query":QUERY})).await;
    assert_legacy_pending_refusal(&h, reply);
}

fn assert_legacy_pending_refusal(h: &Harness, reply: Value) {
    let expected = br#"{"code":"spend_limit_reached","detail":{"card_id":"budget-71","limit":{"id":"example-project","limit_nanos":200000000,"period":"day","resets_at_ms":1900000300000,"scope":"project","spent_nanos":199000000}},"message":"the spending limit for web search was reached","retryable":true,"transmission":"not_sent"}"#;
    assert_eq!(serde_json::to_vec(&reply["error"]).unwrap(), expected);
    assert_eq!(h.tracker.verdicts().len(), 1);
    assert_eq!(h.tracker.time.load(SeqCst), 0);
    assert_eq!(h.fixture.requests(), 0);
    assert!(h.rows().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_current_catalog_pin_waits_for_allow() {
    let h = Harness::new(true, [Answer::Reply(PENDING), Answer::Reply(ALLOW)]);
    let reply = h
        .fixture
        .send(
            Principal::Direct,
            json!({"name":"tool.catalog","arguments":{"preset":"head"}}),
        )
        .await;
    let catalog: cortexkit_role_tool_provider::catalog::CatalogAnswer =
        serde_json::from_value(reply).unwrap();
    let tool = catalog
        .tools
        .iter()
        .find(|t| t.name == "web_search")
        .unwrap();
    let pin = tool.schema_pin().encode().unwrap();
    let reply = h
        .search_with_pin(json!({"query":QUERY}), Some(json!(pin)))
        .await;
    assert_eq!(reply["result"]["backend"], "exa", "{reply}");
    assert_eq!(h.fixture.requests(), 1);
    assert_eq!(h.tracker.verdicts().len(), 2);
    h.tracker.assert_same_request_and_paced();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_old_pin_refuses_immediately() {
    let h = Harness::new(true, []);
    let old = crate::tool_display::WEB_SEARCH_PIN.replace(":2", ":1");
    let reply = h
        .search_with_pin(json!({"query":QUERY}), Some(json!(old)))
        .await;
    assert_legacy_pending_refusal(&h, reply);
}

/// A running chat keeps its pin over an update, and also when a newer release is
/// taken back. The pin's digest is then not the one served, only its major is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_versioned_pin_of_the_same_major_waits() {
    let h = Harness::new(true, [Answer::Reply(PENDING), Answer::Reply(ALLOW)]);
    let newer_arguments = format!("tp2:web_search:{}:1", "a".repeat(64));
    let reply = h
        .search_with_pin(json!({"query":QUERY}), Some(json!(newer_arguments)))
        .await;
    assert_eq!(reply["result"]["backend"], "exa", "{reply}");
    assert_eq!(h.tracker.verdicts().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_other_major_is_refused_before_anything_is_sent() {
    let h = Harness::new(true, []);
    let held = format!("tp2:web_search:{}:2", "a".repeat(64));
    let reply = h
        .search_with_pin(json!({"query":QUERY}), Some(json!(held)))
        .await;
    assert_eq!(reply["error"]["code"], "tool_major_changed", "{reply}");
    assert_eq!(
        reply["error"]["detail"],
        json!({"tool":"web_search","expected":held,
            "current":WEB_SEARCH_PIN.replace("tp1:", "tp2:").replace(":2", ":1")})
    );
    assert_eq!(h.fixture.requests(), 0);
    assert!(h.tracker.verdicts().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_missing_pin_refuses_immediately() {
    let h = Harness::new(true, []);
    let reply = h.search_with_pin(json!({"query":QUERY}), None).await;
    assert_legacy_pending_refusal(&h, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_flow_scope_with_current_pin_refuses_immediately() {
    let h = Harness::new(true, []);
    let reply = h
        .fixture
        .send_scoped(
            basal(),
            flow_stamp(),
            json!({"name":"web_search","schema_pin":WEB_SEARCH_PIN,"arguments":{"query":QUERY}}),
        )
        .await;
    assert_legacy_pending_refusal(&h, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_malformed_pins_refuse_immediately() {
    for pin in [
        json!({"pin":WEB_SEARCH_PIN}),
        json!("x".repeat(subc_protocol::tool_call::SCHEMA_PIN_MAX_LEN + 1)),
        json!("not-a-pin"),
    ] {
        let h = Harness::new(true, []);
        let reply = h.search_with_pin(json!({"query":QUERY}), Some(pin)).await;
        assert_legacy_pending_refusal(&h, reply);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_unpinned_resume_reasks_once_and_stays_ready_on_pending() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let id = resume_id(&pending);
    let before = h.tracker.verdicts();
    let now = h.tracker.time.load(SeqCst);
    let resumed = h.search_with_pin(json!({"resume_id":id}), None).await;
    assert_eq!(resumed, pending);
    assert_eq!(
        h.tracker.verdicts()[before.len()..],
        [(now, before[0].1.clone())]
    );
    assert_eq!(h.tracker.time.load(SeqCst), now);
    assert_eq!(h.rows(), [(id.to_owned(), "ready".into())]);
    assert_eq!(h.fixture.requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_gate_unpinned_resume_reasks_once_and_dispatches_on_allow() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let id = resume_id(&pending);
    let before = h.tracker.verdicts();
    let now = h.tracker.time.load(SeqCst);
    // A row can become ready before its next scheduled poll. An unpinned
    // resume must re-ask immediately even in that case.
    assert_eq!(
        h.db()
            .execute(
                "UPDATE web_search_card_wait SET next_check_at_ms = ?1 WHERE resume_id = ?2",
                rusqlite::params![NOW_MS + now as i64 + 2_000, id],
            )
            .unwrap(),
        1
    );
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Reply(ALLOW));
    let resumed = h.search_with_pin(json!({"resume_id":id}), None).await;
    assert_eq!(resumed["result"]["backend"], "exa", "{resumed}");
    assert_eq!(
        h.tracker.verdicts()[before.len()..],
        [(now, before[0].1.clone())]
    );
    assert!(h.rows().is_empty());
    assert_eq!(h.fixture.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_search_does_not_consume_a_card_and_resume_does_not_read_its_cache() {
    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let id = resume_id(&pending);
    let original = h.tracker.verdicts()[0].1["request_id"].clone();
    h.tracker
        .answers
        .lock()
        .unwrap()
        .extend([Answer::Reply(ALLOW), Answer::Reply(ALLOW)]);
    let new_search = h.search(json!({"query":QUERY,"max_results":4})).await;
    assert_eq!(new_search["result"]["backend"], "exa", "{new_search}");
    assert_ne!(
        h.tracker.verdicts().last().unwrap().1["request_id"],
        original
    );
    assert_eq!(h.rows(), [(id.to_owned(), "ready".into())]);
    let resumed = h.search(json!({"resume_id":id})).await;
    assert_eq!(resumed["result"]["cached"], false, "{resumed}");
    assert_eq!(
        h.tracker.verdicts().last().unwrap().1["request_id"],
        original
    );
    assert_eq!(h.fixture.requests(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_or_mixed_resume_arguments_do_not_read_a_card_or_search() {
    let h = Harness::new(true, []);
    for args in [
        json!({}),
        json!({"resume_id":"x","query":QUERY}),
        json!({"resume_id":"x","max_results":null}),
        json!({"resume_id":"not an id"}),
    ] {
        let reply = h.search(args).await;
        assert_eq!(code(&reply), "invalid_request", "{reply}");
    }
    assert_eq!(h.fixture.requests(), 0);
    assert!(h.tracker.verdicts().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_shortens_a_late_wait_and_an_allow_too_late_stays_resumable() {
    let h = Harness::new(true, [Answer::Elapse(100_000, PENDING)]);
    let pending = h.pending().await;
    assert_eq!(h.rows(), [(resume_id(&pending).to_owned(), "ready".into())]);
    assert!(
        (229_000..=231_000).contains(&h.tracker.time.load(SeqCst)),
        "must leave a 65s attempt and 5s margin"
    );

    let h = Harness::new(
        true,
        [Answer::Reply(PENDING), Answer::Elapse(240_000, ALLOW)],
    );
    let pending = h.pending().await;
    assert_eq!(h.rows(), [(resume_id(&pending).to_owned(), "ready".into())]);
    assert_eq!(
        h.fixture.requests(),
        0,
        "an allow is not permission to overrun the deadline"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_and_resume_tool_display_samples() {
    use crate::tool_display::test_support::{check_live_record, display_catalog, stub, Event};

    async fn record_for(
        events: &mut mpsc::UnboundedReceiver<Event>,
        key: &str,
        kind: &str,
    ) -> Value {
        loop {
            if let Event::Write { params, .. } = recv_within(
                events.recv(),
                crate::bounded::HANG_GUARD,
                "card display record",
            )
            .await
            {
                if params["call_key"] == key && params["kind"] == kind {
                    return params;
                }
            }
        }
    }

    const ORIGINAL_KEY: &str = "sample-web-card-pending";
    const RESUME_KEY: &str = "sample-web-card-resume";
    let mut h = Harness::new(true, []);
    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    peer.serve_starts(cortexkit_role_tool_display::MAX_RECORD_BYTES);
    let mut runtime = h.fixture.runtime();
    runtime.display_peer = Some(peer);
    h.state = Arc::new(ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    });
    let pending = receive(
        h.start_call(
            CHANNEL,
            20,
            json!({"name":"web_search", "call_key":ORIGINAL_KEY, "schema_pin":WEB_SEARCH_PIN,
                "arguments":{"query":format!(" {QUERY} "), "max_results":4}}),
        )
        .await,
    )
    .await;
    assert_eq!(code(&pending), "spend_approval_pending");
    let original_end = record_for(&mut events, ORIGINAL_KEY, "record").await;
    assert_eq!(original_end["body"]["outcome"], "error");
    assert_eq!(original_end["body"]["refusal"], "spend_approval_pending");
    assert!(!original_end.to_string().contains(resume_id(&pending)));
    check_live_record("sample-web-card-pending-record.json", &original_end);

    let gate = Arc::new(Gate::default());
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Park(gate.clone(), ALLOW));
    let response = h
        .start_call(
            CHANNEL,
            21,
            json!({"name":"web_search", "call_key":RESUME_KEY, "schema_pin":WEB_SEARCH_PIN,
                "arguments":{"resume_id":resume_id(&pending)}}),
        )
        .await;
    tokio::time::timeout(crate::bounded::HANG_GUARD, gate.entered.notified())
        .await
        .expect("resume is parked before dispatch");
    let start = record_for(&mut events, RESUME_KEY, "start").await;
    assert_eq!(start["body"], json!({"query":QUERY}));
    assert_eq!(h.fixture.requests(), 0);
    gate.release();
    check_live_record("sample-web-card-resume-start.json", &start);
    assert_eq!(receive(response).await["result"]["backend"], "exa");
    let end = record_for(&mut events, RESUME_KEY, "record").await;
    assert_eq!(end["body"]["query"], QUERY);
    assert_eq!(end["body"]["outcome"], "success");
    assert!(!end.to_string().contains(resume_id(&pending)));
    check_live_record("sample-web-card-resume-record.json", &end);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_samples_pin_search_and_catalog_replies() {
    use cortexkit_role_tool_provider::catalog::{check_flat_schema, check_reply, CatalogAnswer};
    use std::{collections::BTreeMap, fmt::Write as _, fs};

    fn normalize(value: &mut Value, resume_id: &str) {
        match value {
            Value::String(text) if text.contains(resume_id) => {
                *text = text.replace(resume_id, "sample-resume-id");
            }
            Value::Array(values) => values
                .iter_mut()
                .for_each(|value| normalize(value, resume_id)),
            Value::Object(object) => {
                for (key, value) in object.iter_mut() {
                    match key.as_str() {
                        "fetched_at" => *value = json!("2026-12-01T00:00:00.000Z"),
                        _ => normalize(value, resume_id),
                    }
                }
            }
            _ => {}
        }
    }

    let h = Harness::new(true, []);
    let pending = h.pending().await;
    let id = resume_id(&pending).to_owned();
    let args = json!({"resume_id":id});
    let wrong = receive(h.start(OTHER_CHANNEL, 11, args.clone()).await).await;
    let unknown = h.search(json!({"resume_id":"sample-unknown"})).await;
    h.tracker
        .answers
        .lock()
        .unwrap()
        .push_back(Answer::Reply(ALLOW));
    let success = h.search(args).await;
    assert_eq!(success["result"]["backend"], "exa", "{success}");
    assert_eq!(code(&wrong), "invalid_request");
    assert_eq!(wrong, unknown);
    let mut samples = BTreeMap::from([
        ("spend-approval-pending.reply.json", pending),
        ("resume-success.reply.json", success),
        ("resume-wrong-caller.reply.json", wrong),
        ("resume-unknown.reply.json", unknown),
    ]);
    let mut negotiated = negotiated_pending(&Harness::new(true, [])).await;
    let negotiated_id = negotiated["structuredContent"]["detail"]["resume_id"]
        .as_str()
        .unwrap()
        .to_owned();
    normalize(&mut negotiated, &negotiated_id);
    samples.insert("spend-approval-pending.tool-result-v1.json", negotiated);
    for (preset, sample) in [
        ("flow", "catalog-flow.web_search.json"),
        ("head", "catalog-head.web_search.json"),
        ("worker", "catalog-worker.web_search.json"),
    ] {
        let reply = h
            .fixture
            .send(
                Principal::Direct,
                json!({"name":"tool.catalog","arguments":{"preset":preset}}),
            )
            .await;
        let catalog: CatalogAnswer = serde_json::from_value(reply).expect("served tool catalog");
        let tool = catalog
            .tools
            .iter()
            .find(|tool| tool.name == "web_search")
            .expect("web_search in preset");
        check_reply(tool).unwrap();
        check_flat_schema(&tool.input_schema).unwrap();
        assert_eq!(tool.reply.as_ref().unwrap().max_ms, 300_000);
        assert_eq!(
            tool.input_schema["properties"]["resume_id"]["type"],
            "string"
        );
        assert!(tool.input_schema.get("required").is_none());
        samples.insert(sample, serde_json::to_value(tool).unwrap());
    }
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/web-search-card-wait-v1");
    let regenerate =
        std::env::var("PLEXUS_REGENERATE_SEARCH_CARD_WAIT_FIXTURES").as_deref() == Ok("1");
    let check = |file: &str, bytes: &[u8]| {
        let path = directory.join(file);
        if regenerate {
            fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(
                fs::read_to_string(path).unwrap(),
                std::str::from_utf8(bytes).unwrap(),
                "{file}"
            );
        }
    };
    let mut sums = BTreeMap::new();
    for (name, mut value) in samples {
        normalize(&mut value, &id);
        let bytes = serde_json::to_vec_pretty(&value).unwrap();
        sums.insert(name, plexus_core::jcs::sha256_hex(&bytes));
        check(name, &bytes);
    }
    sums.insert(
        "schema.json",
        plexus_core::jcs::sha256_hex(&fs::read(directory.join("schema.json")).unwrap()),
    );
    let mut manifest = String::new();
    for (name, sum) in sums {
        writeln!(&mut manifest, "{sum}  {name}").unwrap();
    }
    check("SHA256SUMS", manifest.as_bytes());
}
