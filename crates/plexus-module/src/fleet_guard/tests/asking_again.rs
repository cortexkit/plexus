//! How the pause of the shared permissions ends: with the answer to the question for all records,
//! and with nothing else.

use super::*;
use plexus_core::scope::CallScope;
use std::future::Future;

const MINUTE: u64 = 60_000;
const SILENCE: u64 = SILENCE_MS as u64;

/// The daemon's catalog, as far as it says whether the question may have a name.
pub(super) struct Catalog {
    named: AtomicBool,
    /// Runs once, while a step waits to hear about the person's setting.
    while_asked: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Catalog {
    fn takes_a_name(&self, takes: bool) {
        self.named.store(takes, Ordering::Relaxed);
    }
}

impl ElicitationRoute for Catalog {
    fn module_provides(&self, module_id: &str, capability: &str) -> bool {
        if module_id == "cingulate" {
            let act = self.while_asked.lock().unwrap().take();
            if let Some(act) = act {
                act();
            }
        }
        (module_id, capability) == ("callosum", "fleet-resync-request/v1")
            && self.named.load(Ordering::Relaxed)
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        _: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        panic!("nobody asks Approvals for {operation} here");
    }
}

/// A computer that is paused although a permission for it is here.
struct Paused {
    state: Arc<ModuleState>,
    catalog: Arc<Catalog>,
    scratch: Scratch,
}

/// Started, and no key book has come yet.
pub(super) fn started(scratch: &Scratch, named: bool) -> (Arc<ModuleState>, Arc<Catalog>) {
    let mut state = module_on(scratch);
    let catalog = Arc::new(Catalog {
        named: AtomicBool::new(named),
        while_asked: Mutex::default(),
    });
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.engine = runtime
        .engine
        .clone()
        .with_consent_cards(Arc::new(ConsentCards::new(catalog.clone())));
    set_time(&state, NOW);
    opened(&state).unwrap();
    (state, catalog)
}

impl Paused {
    fn new(label: &str, named: bool) -> Self {
        let scratch = Scratch::database(label);
        let (state, catalog) = started(&scratch, named);
        install(state.store());
        follow(&state, &key_book());
        let paused = Self {
            state,
            catalog,
            scratch,
        };
        paused.deliver();
        assert!(!has_access(&paused.state));
        paused
    }

    fn restart(self) -> Self {
        let Self {
            state,
            catalog,
            scratch,
        } = self;
        let named = catalog.named.load(Ordering::Relaxed);
        drop(state);
        let (state, catalog) = started(&scratch, named);
        Self {
            state,
            catalog,
            scratch,
        }
    }

    fn deliver(&self) {
        let reply = call(&self.state, RECORD_DELIVER, container(&grant(1).sign()));
        assert_eq!(reply, done());
    }

    /// Not paused, but after a restore a permission that the person was asked to keep is missing.
    async fn with_unclear_list(label: &str) -> Self {
        let paused = Self::new(label, true);
        let request = paused.asks_by_name(&Fake::default()).await;
        assert!(paused.counts_after(Some(&request)));
        rusqlite::Connection::open(&*paused.scratch)
            .unwrap()
            .execute(
                "INSERT INTO fleet_keep (fleet_id, package, agent_id, action, unclear)
                 VALUES (?1, '@example/plugin-lost', ?2, 'access', 1)",
                [FLEET, A],
            )
            .unwrap();
        let unclear = paused.restart();
        assert!(has_access(&unclear.state));
        unclear
    }

    /// What became of the missing permission, and whether it's still unclear.
    fn missing(&self) -> (String, bool) {
        rusqlite::Connection::open(&*self.scratch)
            .unwrap()
            .query_row("SELECT state, unclear FROM fleet_keep", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap()
    }

    /// Whether the permission counts after this "caught up".
    fn counts_after(&self, request: Option<&str>) -> bool {
        assert_eq!(caught_up(&self.state, request), done());
        has_access(&self.state)
    }

    /// Sends what there is to send, and gives the questions for all records among it.
    async fn asks(&self, carrier: &impl Carrier, fake: &Fake) -> Vec<Value> {
        assert!(carrier::send_all(&self.state, carrier).await);
        let asked = questions(fake);
        fake.take_calls();
        asked
    }

    async fn asks_by_name(&self, fake: &Fake) -> String {
        let asked = self.asks(fake, fake).await;
        assert_eq!(asked.len(), 1, "{asked:?}");
        name(&asked[0])
    }
}

fn caught_up(state: &ModuleState, request: Option<&str>) -> Value {
    let mut params = caught_up_now();
    if let Some(request) = request {
        params["request"] = json!(request);
    }
    call(state, RECORDS_CAUGHT_UP, params)
}

fn questions(fake: &Fake) -> Vec<Value> {
    let calls = fake.calls.lock().unwrap();
    let asked = calls.iter().filter(|(method, _)| *method == RESYNC);
    asked.map(|(_, params)| params.clone()).collect()
}

fn name(question: &Value) -> String {
    assert_eq!(question.as_object().unwrap().len(), 1, "{question}");
    question["request"].as_str().unwrap().to_owned()
}

/// Connected Devices with a watch that can end or never open, and that can do something while
/// it is asked for all records.
#[derive(Default)]
struct Unsteady {
    fake: Fake,
    has_no_watch: bool,
    watch_ends: Notify,
    #[expect(clippy::type_complexity)]
    while_asked: Mutex<Option<Box<dyn Fn(&Value) + Send>>>,
}

impl Carrier for Unsteady {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Failure> {
        if method == RESYNC {
            let act = self.while_asked.lock().unwrap().take();
            if let Some(act) = act {
                act(&params);
            }
        }
        self.fake.call(method, params).await
    }

    async fn watch_key_book(&self, receive: &(dyn Fn(&[u8]) -> bool + Send + Sync)) -> bool {
        if self.has_no_watch {
            return false;
        }
        assert!(receive(key_book().to_string().as_bytes()));
        self.watch_ends.notified().await;
        true
    }
}

/// Runs the task beside the module for as long as `work` takes.
async fn beside(state: &ModuleState, carrier: &Unsteady, work: impl Future<Output = ()>) {
    let (_stop, stopped) = mpsc::channel(1);
    tokio::select! {
        () = carrier::run(state, carrier, stopped) => panic!("it stopped"),
        () = work => {}
    }
}

/// Catches a "caught up" from before the question that ends the pause, although removals are
/// still missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_answer_with_the_name_of_the_question_ends_the_pause() {
    let paused = Paused::new("asking-named", true);
    let fake = Fake::default();
    assert!(!paused.counts_after(None), "nobody has asked yet");
    let request = paused.asks_by_name(&fake).await;
    for other in [None, Some(""), Some("another")] {
        assert!(!paused.counts_after(other), "{other:?}");
    }
    // What the catalog says now doesn't matter for a question that is open.
    paused.catalog.takes_a_name(false);
    assert!(!paused.counts_after(None));
    assert!(paused.counts_after(Some(&request)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_connected_devices_is_asked_without_a_name() {
    let paused = Paused::new("asking-unnamed", false);
    let fake = Fake::default();
    let reply = caught_up(&paused.state, None);
    assert_eq!(reply["error"]["code"], "resync_pending");
    assert_eq!(paused.asks(&fake, &fake).await, [json!({})]);
    // An update of Connected Devices in the middle doesn't give the open question a name.
    paused.catalog.takes_a_name(true);
    assert!(paused.counts_after(None));
}

/// Catches a pause that stays for good because the question was asked before the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_in_the_middle_of_a_pause_asks_again() {
    let paused = Paused::new("asking-restart", true);
    let fake = Fake::default();
    let before = paused.asks_by_name(&fake).await;
    let paused = paused.restart();
    let request = paused.asks_by_name(&fake).await;
    assert_ne!(request, before);
    // The key book names the same group, so the question stays the one that was asked.
    follow(&paused.state, &key_book());
    assert_eq!(paused.asks(&fake, &fake).await, [Value::Null; 0]);
    assert!(!paused.counts_after(Some(&before)));
    assert!(paused.counts_after(Some(&request)));
}

#[tokio::test(start_paused = true)]
async fn a_watch_that_ends_makes_the_question_another_one() {
    let paused = Paused::new("asking-watch", true);
    let carrier = Unsteady::default();
    let asked = || questions(&carrier.fake);
    beside(&paused.state, &carrier, async {
        until("the first question", || asked().len() == 1).await;
        carrier.watch_ends.notify_one();
        until("the second question", || asked().len() == 2).await;
    })
    .await;
    let [before, request] = [0, 1].map(|number| name(&asked()[number]));
    assert_ne!(request, before);
    assert!(!paused.counts_after(Some(&before)));
    assert!(paused.counts_after(Some(&request)));
}

/// Catches a slow delivery that starts from the beginning again and again, and a lost answer
/// that nobody asks for again.
#[tokio::test(start_paused = true)]
async fn it_asks_again_only_after_ten_minutes_without_a_record() {
    let paused = Paused::new("asking-silence", true);
    let carrier = Unsteady::default();
    let asked = || questions(&carrier.fake).len();
    let sleep = |ms| tokio::time::sleep(Duration::from_millis(ms));
    let mut now = NOW;
    beside(&paused.state, &carrier, async {
        until("the question", || asked() == 1).await;
        for _ in 0..5 {
            now += SILENCE / 2;
            set_time(&paused.state, now);
            sleep(SILENCE / 2).await;
            paused.deliver();
            assert_eq!(asked(), 1);
        }
        set_time(&paused.state, now + SILENCE - 1);
        sleep(SILENCE - 1_000).await;
        call_step(&paused.state);
        sleep(500).await;
        assert_eq!(asked(), 1);
        // Nothing else happens, so only the time can be the reason.
        set_time(&paused.state, now + SILENCE);
        sleep(1_000).await;
        assert_eq!(asked(), 2);
        // The first answer may just have been slow.
        let names: Vec<_> = questions(&carrier.fake).iter().map(name).collect();
        assert_eq!(names[0], names[1]);
        assert!(paused.counts_after(Some(&names[0])));
        set_time(&paused.state, now + 3 * SILENCE);
        sleep(2 * SILENCE).await;
        call_step(&paused.state);
        sleep(MINUTE).await;
        assert_eq!(asked(), 2);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_makes_asking_again_needless() {
    let paused = Paused::new("asking-late", true);
    let fake = Fake::default();
    let request = paused.asks_by_name(&fake).await;
    set_time(&paused.state, NOW + SILENCE);
    call_step(&paused.state);
    assert!(paused.state.runtime.fleet_guard.all_records_wanted());
    assert!(paused.counts_after(Some(&request)));
    assert_eq!(paused.asks(&fake, &fake).await, [Value::Null; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clock_that_is_set_back_makes_the_wait_no_longer() {
    let paused = Paused::new("asking-clock", true);
    let fake = Fake::default();
    paused.asks_by_name(&fake).await;
    let yesterday = NOW - 24 * 60 * MINUTE;
    for (now, asked) in [(yesterday, 0), (yesterday + SILENCE, 1)] {
        set_time(&paused.state, now);
        call_step(&paused.state);
        assert_eq!(paused.asks(&fake, &fake).await.len(), asked);
    }
}

/// Catches a computer that asks for all its records again and again because it can't get the key
/// book.
#[tokio::test(start_paused = true)]
async fn a_watch_that_never_opens_ends_no_question() {
    let paused = Paused::new("asking-no-watch", true);
    let carrier = Unsteady {
        has_no_watch: true,
        ..Default::default()
    };
    beside(&paused.state, &carrier, async {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(MINUTE)).await;
            paused.deliver();
        }
    })
    .await;
    assert_eq!(questions(&carrier.fake).len(), 1);
}

/// Catches a question that counts as open although it ended before Connected Devices said that
/// it took it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_can_end_while_it_is_on_its_way() {
    let paused = Paused::new("asking-overtaken", true);
    let carrier = Unsteady::default();
    let state = Arc::clone(&paused.state);
    *carrier.while_asked.lock().unwrap() = Some(Box::new(move |_| {
        state.runtime.fleet_guard.lose_keys();
    }));
    let asked = paused.asks(&carrier, &carrier.fake).await;
    let before = name(&asked[0]);
    follow(&paused.state, &key_book());

    let state = Arc::clone(&paused.state);
    *carrier.while_asked.lock().unwrap() = Some(Box::new(move |question| {
        assert_eq!(caught_up(&state, Some(&before)), done());
        assert!(!has_access(&state));
        assert_eq!(caught_up(&state, Some(&name(question))), done());
        assert!(has_access(&state));
    }));
    assert_eq!(paused.asks(&carrier, &carrier.fake).await.len(), 1);
    assert_eq!(paused.asks(&carrier, &carrier.fake).await, [Value::Null; 0]);
    let questions = paused.state.runtime.fleet_guard.questions.lock().unwrap();
    assert!(questions.open.is_none());
}

/// Catches a "caught up" that was let through while nothing was paused, and then ends the pause
/// of a group that the key book has named meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pause_that_starts_meanwhile_is_not_ended() {
    let paused = Paused::new("asking-meanwhile", true);
    let fake = Fake::default();
    let request = paused.asks_by_name(&fake).await;
    assert!(paused.counts_after(Some(&request)));
    let state = Arc::clone(&paused.state);
    *paused.catalog.while_asked.lock().unwrap() = Some(Box::new(move || {
        let mut book = key_book();
        book["fleet_id"] = json!("fleet-other");
        follow(&state, &book);
    }));
    let params = json!({"through": 7, "fleet_id": "fleet-other"});
    assert_eq!(call(&paused.state, RECORDS_CAUGHT_UP, params), done());
    assert!(paused.state.runtime.fleet_guard.all_records_wanted());
    assert_ne!(paused.asks_by_name(&fake).await, request);
}

/// Catches a step that takes the question back because nothing is paused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unclear_list_is_asked_about_without_a_pause() {
    let unclear = Paused::with_unclear_list("asking-list").await;
    let fake = Fake::default();
    follow(&unclear.state, &key_book());
    let request = unclear.asks_by_name(&fake).await;
    call_step(&unclear.state);
    assert_eq!(unclear.asks(&fake, &fake).await, [Value::Null; 0]);
    set_time(&unclear.state, NOW + SILENCE);
    call_step(&unclear.state);
    assert_eq!(unclear.asks_by_name(&fake).await, request);
}

/// Catches an old "caught up" that ends a permission which the missing records would bring back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_right_answer_settles_an_unclear_list() {
    let unclear = Paused::with_unclear_list("asking-settled").await;
    let fake = Fake::default();
    follow(&unclear.state, &key_book());
    let open = || ("open".to_owned(), true);
    assert!(unclear.counts_after(None));
    assert_eq!(unclear.missing(), open());
    let request = unclear.asks_by_name(&fake).await;
    for other in [None, Some("another")] {
        assert!(unclear.counts_after(other));
        assert_eq!(unclear.missing(), open(), "{other:?}");
    }
    assert!(unclear.counts_after(Some(&request)));
    assert_eq!(unclear.missing(), ("ended".to_owned(), false));

    // Nothing is unclear now, so nothing is asked, also after another start.
    call_step(&unclear.state);
    assert_eq!(unclear.asks(&fake, &fake).await, [Value::Null; 0]);
    let clear = unclear.restart();
    follow(&clear.state, &key_book());
    assert!(clear.counts_after(None));
    assert_eq!(clear.asks(&fake, &fake).await, [Value::Null; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_pause_nothing_is_asked_and_caught_up_changes_nothing() {
    let mut paused = Paused::new("asking-nothing", true);
    let fake = Fake::default();
    let request = paused.asks_by_name(&fake).await;
    assert!(paused.counts_after(Some(&request)));
    for start_again in [false, true] {
        if start_again {
            paused = paused.restart();
            follow(&paused.state, &key_book());
        }
        for request in [None, Some("another")] {
            assert!(paused.counts_after(request), "{request:?}");
        }
        set_time(&paused.state, NOW + 2 * SILENCE);
        call_step(&paused.state);
        assert_eq!(paused.asks(&fake, &fake).await, [Value::Null; 0]);
    }
}
