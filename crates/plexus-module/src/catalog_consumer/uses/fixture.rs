use super::*;
use tokio::sync::oneshot;

struct TestPeer(mpsc::UnboundedSender<Request>);

impl Peer for TestPeer {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, ErrorBody> {
        let (response, reply) = oneshot::channel();
        assert!(
            self.0
                .send(Request {
                    method,
                    params,
                    response,
                })
                .is_ok(),
            "test request receiver"
        );
        reply.await.expect("test reply")
    }
}

pub(crate) struct Request {
    pub method: &'static str,
    pub params: Value,
    response: oneshot::Sender<Result<Value, ErrorBody>>,
}

impl Request {
    pub fn success(self, case: &str) {
        let reply = wire_bytes(&vector(case), "reply_bytes");
        self.answer(Ok(reply["result"].clone()));
    }

    pub fn refuse(self, case: &str) {
        self.answer(Err(
            serde_json::from_value(vector(case)["error"].clone()).unwrap()
        ));
    }

    pub fn refuse_user(self, case: &str, agent: &str) {
        let mut refusal = vector(case)["error"].clone();
        refusal["detail"]["users"] = json!([{"id": agent, "kind": "agent"}]);
        self.answer(Err(serde_json::from_value(refusal).unwrap()));
    }

    pub fn answer(self, reply: Result<Value, ErrorBody>) {
        self.response.send(reply).unwrap();
    }
}

pub(crate) struct Harness {
    calls: mpsc::UnboundedReceiver<Request>,
    stop: mpsc::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Harness {
    pub fn start(state: Arc<ModuleState>) -> Self {
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let (stop, stop_rx) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            run(
                Source {
                    store: state.store(),
                    registry: state.runtime.agent_registry.as_ref(),
                    peer: &TestPeer(calls_tx),
                    wakes: &state.runtime.catalog_plugin_wakes.uses,
                },
                stop_rx,
            )
            .await;
        });
        Self { calls, stop, task }
    }

    pub async fn next(&mut self, method: &str) -> Request {
        // These tests use paused time: do not skip past longer retry backoffs.
        let request = tokio::time::timeout(Duration::from_secs(5), self.calls.recv())
            .await
            .unwrap_or_else(|_| panic!("reporter never called {method}"))
            .expect("reporter exited instead of calling Entorhinal");
        assert_eq!(request.method, method);
        request
    }

    pub async fn expect_idle(&mut self, duration: Duration) {
        match tokio::time::timeout(duration, self.calls.recv()).await {
            Ok(Some(request)) => panic!("unexpected {} {:?}", request.method, request.params),
            Ok(None) => panic!("reporter stopped"),
            Err(_) => (),
        }
    }

    pub async fn stop(self) {
        drop(self.stop);
        self.task.await.unwrap();
    }
}

fn record(bytes: &str, case: &str) -> Value {
    serde_json::from_str::<Vec<Value>>(bytes)
        .unwrap()
        .into_iter()
        .find(|vector| vector["case"] == case)
        .unwrap_or_else(|| panic!("missing vector {case}"))
}

fn vector(case: &str) -> Value {
    record(
        include_str!("../../../tests/fixtures/catalog-use-v1/served.json"),
        case,
    )
}

pub(crate) fn wire_bytes(record: &Value, field: &str) -> Value {
    serde_json::from_str(record[field].as_str().unwrap()).unwrap()
}

pub(crate) fn params(case: &str) -> Value {
    let mut params = wire_bytes(&vector(case), "request_bytes")["params"].clone();
    params["owner"] = json!("plexus");
    params
}

pub(crate) fn install_view() -> Value {
    let record = record(
        include_str!("../../../tests/fixtures/catalog-use-v1/install-target/served.json"),
        "plugin-consumer",
    );
    wire_bytes(&record, "reply_bytes")["result"].clone()
}

#[test]
fn paging_keeps_each_users_replacement_whole() {
    let uses = BTreeMap::from([
        ("a", vec![Value::Null; 200]),
        ("b", vec![Value::Null; 57]),
        ("c", vec![Value::Null; 199]),
        ("oversized", vec![Value::Null; 257]),
        ("revoked", vec![]),
    ]);
    let mut jobs = VecDeque::new();
    Reporter::push_pages(&mut jobs, &uses);
    let mut covered = Users::new();
    for job in jobs {
        let Scope::Sync(users) = job.scope else {
            panic!("expected a sync page");
        };
        let count = users
            .iter()
            .map(|user| uses[user.as_str()].len())
            .sum::<usize>();
        if users.contains("oversized") {
            assert_eq!(users.len(), 1);
        } else {
            assert!(count <= 256);
        }
        for user in users {
            assert!(covered.insert(user));
        }
    }
    assert_eq!(
        covered,
        uses.keys().map(|user| (*user).to_owned()).collect()
    );
}

/// Entorhinal's recorded `plexus` sync for a Fonso held on another
/// computer: plexus's body must be exactly that request apart from the
/// per-attempt `request_key` the sender adds.
#[test]
fn sync_body_matches_entorhinals_recorded_plexus_sync() {
    let mut expected = wire_bytes(&vector("plexus-remote-sync"), "request_bytes")["params"].clone();
    expected.as_object_mut().unwrap().remove("request_key");
    let agent = "agent_0000000000000042";
    let locked = Locked::from([("@example/catalog-use".to_owned(), "reinstalled".to_owned())]);
    let users = Users::from([agent.to_owned()]);
    let uses = [json!({
        "package": "@example/catalog-use",
        "incarnation": "reinstalled",
        "user": user(agent),
    })];
    assert_eq!(sync_report(&locked, &users, &uses), expected);
}
