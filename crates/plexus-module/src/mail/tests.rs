use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use plexus_core::{
    consent_card::Declared,
    credentials::CkcredRouteError,
    github_identity::{PrefrontalRouteError, PrefrontalRoutePeer},
    storage::{plexus_store_descriptor, PlexusStore},
    test_scratch::Scratch,
};
use plexus_mail::{
    look::{CallError, Clock as _, Gmail, MessageFormat, Reply, SearchRequest},
    test_support::{Mailbox, TestClock},
};
use serde_json::{json, Value};
use subc_protocol::{
    call_mode::CallMode,
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, Frame, FrameType, Principal, RouteTarget,
};
use tokio::sync::mpsc;

use crate::{
    health::HealthState, runtime_for_test, tool_dispatch::handle_frame, wire, ModuleState,
    RouteBindings,
};

use super::*;

mod recordings;
#[cfg(unix)]
mod recovery;

const AGENT: &str = "agent_0123456789abcdef";
const ASSIGNMENT: &str = "00000000000000000000000000000004";
const COMPUTER: &str = "01010101010101010101010101010101";
const ACCOUNT: &str = "example-account";
const ADDRESS: &str = "billing@example.com";
const START: i64 = 1_798_586_100_000;
const MINUTE: i64 = 60_000;
const SUBJECT: &str = "Private invoice marker";
const SENDER: &str = "private-sender@example.org";
const TEXT: &str = "Private invoice text";
const PREVIEW: &str = "Private Gmail preview";

struct RegistryPeer {
    supports: AtomicBool,
    access: Mutex<Value>,
    restrictions: Mutex<Value>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl RegistryPeer {
    fn new() -> Self {
        Self {
            supports: AtomicBool::new(true),
            access: Mutex::new(json!({"result":{"sync_state":"current","log_position":"11",
                "residence":"here","residence_revision":"0","restriction_revision":"1",
                "broad_access_restricted":true,"assignments":[]}})),
            restrictions: Mutex::new(json!({"result":{"sync_state":"current","log_position":"11",
                "restrictions":[{"agent_id":AGENT,"restriction_revision":"1","broad_access_restricted":true}]}})),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn assign(&self, address_id: &str, effective: i64) {
        self.access.lock().unwrap()["result"]["assignments"] = json!([{
            "address":ADDRESS,"address_id":address_id,"agent_id":AGENT,"assignment_id":ASSIGNMENT,
            "computer_id":COMPUTER,"effective_ms":effective,"history":[],"module_id":"plexus",
            "revision":"7","rule":{"all_new":true},"source":"gmail","state":"active",
        }]);
    }

    fn state(&self, key: &str, value: Value) {
        self.access.lock().unwrap()["result"][key] = value;
    }
}

impl PrefrontalRoutePeer for RegistryPeer {
    fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
        self.calls
            .lock()
            .unwrap()
            .push((operation.into(), params.clone()));
        match operation {
            "mail.restrictions" => Ok(self.restrictions.lock().unwrap().clone()),
            "mail.access" => {
                assert_eq!(params, json!({"agent_id":AGENT,"fresh":true}));
                Ok(self.access.lock().unwrap().clone())
            }
            "mail.restriction_ack" => Ok(
                json!({"result":{"acked":true,"restriction_revision":params["restriction_revision"]}}),
            ),
            _ => panic!("the source called an unsupported registry operation"),
        }
    }
}

impl registry::Owner for RegistryPeer {
    fn declaration(&self) -> Declared {
        Declared::Read(
            self.supports
                .load(Ordering::Acquire)
                .then_some("mail-assignments/v1".into())
                .into_iter()
                .collect(),
        )
    }
}

struct Vault(Mutex<Value>);

impl CkcredRoutePeer for Vault {
    fn call(&self, operation: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(operation, "credential.list_scoped");
        assert_eq!(params, json!({}));
        Ok(self.0.lock().unwrap().clone())
    }
}

#[derive(Clone)]
struct GmailPeer {
    mailbox: Arc<Mutex<Mailbox>>,
    after_reply: Arc<Mutex<Option<AfterReply>>>,
}

type AfterReply = Box<dyn FnOnce() + Send>;

impl Gmail for GmailPeer {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError> {
        self.mailbox
            .lock()
            .unwrap()
            .search_threads(account, request)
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
        let reply = self
            .mailbox
            .lock()
            .unwrap()
            .get_message(account, message, format);
        if let Some(after) = self.after_reply.lock().unwrap().take() {
            after();
        }
        reply
    }
}

struct Rig {
    state: Arc<ModuleState>,
    owner: Arc<RegistryPeer>,
    vault: Arc<Vault>,
    gmail: GmailPeer,
    clock: TestClock,
    scratch: Scratch,
    routes: Arc<RouteBindings>,
    writer: mpsc::Sender<Frame>,
    replies: mpsc::Receiver<Frame>,
    corr: u64,
}

impl Rig {
    fn new() -> Self {
        Self::at(None)
    }

    fn at(directory: Option<&Path>) -> Self {
        let scratch = Scratch::directory("assigned-mail-wire");
        let directory = directory.unwrap_or_else(|| scratch.path());
        let descriptor = plexus_store_descriptor(directory.join("store.db").to_string_lossy());
        let mut runtime = runtime_for_test(Arc::new(PlexusStore::open(&descriptor).unwrap()));
        let owner = Arc::new(RegistryPeer::new());
        let vault = Arc::new(Vault(Mutex::new(json!({"result":{"credentials":[{
            "id":"oauth:google-workspace:work","account_id":ACCOUNT,"email":ADDRESS,
            "type":"oauth","state":"active","provider":"google-workspace",
        }]}}))));
        let clock = TestClock::new(START);
        let gmail = GmailPeer {
            mailbox: Arc::new(Mutex::new(Mailbox::new(ACCOUNT, clock.clone()))),
            after_reply: Arc::default(),
        };
        let mut mail = Service::new(
            Identity {
                module_id: "plexus".into(),
                computer_id: COMPUTER.into(),
            },
            directory.to_owned(),
            owner.clone(),
            vault.clone(),
            runtime.engine.clone(),
        );
        mail.clock = Clock(Arc::new({
            let clock = clock.clone();
            move || clock.now_ms()
        }));
        mail.require_plugin = false;
        mail.offers_gmail = true;
        mail.gmail = Arc::new({
            let gmail = gmail.clone();
            move |_| Box::new(gmail.clone())
        });
        runtime.mail = Some(Arc::new(mail));
        let (writer, replies) = mpsc::channel(16);
        Self {
            state: Arc::new(ModuleState {
                health: Arc::new(HealthState::new()),
                runtime,
            }),
            owner,
            vault,
            gmail,
            clock,
            scratch,
            routes: Arc::new(RouteBindings::new()),
            writer,
            replies,
            corr: 0,
        }
    }

    fn mail(&self) -> &Service {
        self.state.runtime.mail.as_deref().unwrap()
    }

    fn assign(&self) {
        assert!(self.mail().refresh_once());
        let id = self
            .mail()
            .read_store()
            .ok()
            .unwrap()
            .address_id(ACCOUNT)
            .unwrap();
        self.owner.assign(&id, self.clock.now_ms());
        assert!(self.mail().refresh_once());
    }

    fn message(&self) -> String {
        self.gmail.mailbox.lock().unwrap().put(
            "thread-1",
            json!({
                "sender":SENDER,"subject":SUBJECT,"snippet":PREVIEW,"plaintextBody":TEXT,
            }),
        )
    }

    async fn bind(
        &mut self,
        channel: u16,
        principal: Principal,
        app: Option<&str>,
        scope: Option<ScopeStamp>,
        mode: CallMode,
    ) -> Frame {
        let mut body = serde_json::to_value(crate::ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: 1,
            target: RouteTarget::ManagementSurface {
                module_id: "plexus".into(),
            },
            identity: BindIdentity::new("direct", "session"),
            principal: Some(principal),
            scope,
            call_mode: Some(mode),
            role_versions: None,
            consumer_capabilities: None,
            admission_facts: None,
        })
        .unwrap();
        if let Some(app) = app {
            body["operator_app"] = json!({"app":app,"pid":42});
        }
        self.call(0, body).await
    }

    async fn ask(&mut self, channel: u16, body: Value) -> u64 {
        self.corr += 1;
        let frame = Frame::build(
            FrameType::Request,
            wire::control_flags(),
            channel,
            u32::from(channel != 0),
            self.corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        assert!(handle_frame(frame, &self.writer, &self.state, &self.routes)
            .await
            .unwrap());
        self.corr
    }

    async fn receive(&mut self, corr: u64) -> Frame {
        let frame = tokio::time::timeout(Duration::from_secs(10), self.replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.header.corr, corr);
        frame
    }

    async fn call(&mut self, channel: u16, body: Value) -> Frame {
        let corr = self.ask(channel, body).await;
        self.receive(corr).await
    }

    async fn standard_binds(&mut self) {
        assert_eq!(
            self.bind(
                1,
                Principal::Direct,
                Some("alfonso-desktop"),
                None,
                CallMode::Classic
            )
            .await
            .header
            .ty,
            FrameType::Response
        );
        assert_eq!(
            self.bind(2, reserved("basal"), None, None, CallMode::Classic)
                .await
                .header
                .ty,
            FrameType::Response
        );
        assert_eq!(
            self.bind(
                3,
                reserved("prefrontal"),
                None,
                Some(scope(ScopeKind::Head, None)),
                CallMode::Classic
            )
            .await
            .header
            .ty,
            FrameType::Response
        );
    }
}

fn reserved(name: &str) -> Principal {
    Principal::Reserved {
        module_id: name.into(),
    }
}

fn scope(kind: ScopeKind, run: Option<&str>) -> ScopeStamp {
    ScopeStamp::new(reserved("prefrontal"), "session", 1, kind)
        .with_owner_authorized(true)
        .with_attributes(
            ScopeAttributes::new()
                .with_agent_id(Some(AGENT.into()))
                .with_delegates(run.is_none())
                .with_run_id(run.map(str::to_owned)),
        )
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}
fn op(method: &str, params: Value) -> Value {
    json!({"method":method,"params":params})
}
fn batch(revision: &str, position: Value) -> Value {
    op(
        "mail.next_batch",
        json!({"assignment_id":ASSIGNMENT,"revision":revision,"accepted_position":position}),
    )
}
fn list() -> Value {
    json!({"name":"mail_gmail","arguments":{"action":"list","assignment_id":ASSIGNMENT,"revision":"7"}})
}
fn open(reference: &Value) -> Value {
    json!({"name":"mail_gmail","arguments":{"action":"open","assignment_id":ASSIGNMENT,"revision":"7","message_ref":reference}})
}

fn source_state(revision: &str) -> Value {
    op(
        "mail.source_state",
        json!({"assignment_id":ASSIGNMENT,"revision":revision}),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_rechecks_residence_and_account_before_open() {
    let mut rig = Rig::new();
    rig.assign();
    rig.standard_binds().await;
    rig.clock.advance(MINUTE);
    let provider_id = rig.message();
    let (_, changes) = rig.mail().look_once(START);
    assert_eq!(changes.len(), 1);
    let mut invalid_list = list();
    invalid_list["arguments"]["batch_ref"] = Value::Null;
    let before = rig.gmail.mailbox.lock().unwrap().calls().len();
    assert_eq!(body(&rig.call(3, invalid_list).await)["isError"], true);
    assert_eq!(rig.gmail.mailbox.lock().unwrap().calls().len(), before);
    let first = body(&rig.call(3, list()).await);
    assert_eq!(
        first["structuredContent"]["messages"][0]["subject"],
        SUBJECT
    );
    let reference = first["structuredContent"]["messages"][0]["message_ref"].clone();
    assert!(reference.is_string());

    // The Fonso left and returned while Google was replying. An equal rule
    // revision and a current residence are not proof that this is the same read.
    let owner = rig.owner.clone();
    *rig.gmail.after_reply.lock().unwrap() = Some(Box::new(move || {
        owner.state("residence_revision", json!("2"))
    }));
    let changed = body(&rig.call(3, open(&reference)).await);
    assert_eq!(changed["errorCode"], "source_unavailable");
    assert_eq!(changed["structuredContent"]["transmission"], "failed");
    assert!(!changed.to_string().contains(TEXT));

    // A changed proof after an empty live recheck cannot advance the accepted
    // range. If the message returns to the Inbox it must still be noticed.
    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .set_labels(&provider_id, &["UNREAD"]);
    let owner = rig.owner.clone();
    *rig.gmail.after_reply.lock().unwrap() = Some(Box::new(move || {
        owner.state("residence_revision", json!("3"))
    }));
    let withheld = body(&rig.call(2, batch("7", Value::Null)).await);
    assert_eq!(withheld["result"]["outcome"], "not_now");
    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .set_labels(&provider_id, &["INBOX"]);
    let retried = body(&rig.call(2, batch("7", Value::Null)).await);
    assert_eq!(retried["result"]["count"], 1);

    rig.gmail
        .mailbox
        .lock()
        .unwrap()
        .switch_account("other-account");
    let vault = rig.vault.clone();
    *rig.gmail.after_reply.lock().unwrap() = Some(Box::new(move || {
        vault.0.lock().unwrap()["result"]["credentials"][0]["account_id"] = json!("other-account");
    }));
    let switched = body(&rig.call(3, open(&reference)).await);
    assert_eq!(switched["errorCode"], "source_unavailable");
    assert!(rig
        .mail()
        .read_store()
        .ok()
        .unwrap()
        .assignments()
        .unwrap()
        .is_empty());
    for protected in [SUBJECT, TEXT, PREVIEW, SENDER, &provider_id] {
        assert!(!switched.to_string().contains(protected));
        assert_file_omits(&rig.scratch.path().join("store.db"), protected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_refuses_other_callers_and_serves_a_cancelable_local_watch() {
    let mut rig = Rig::new();
    rig.assign();
    rig.standard_binds().await;
    assert_eq!(
        rig.bind(4, Principal::Direct, None, None, CallMode::Classic)
            .await
            .header
            .ty,
        FrameType::Response
    );
    assert_eq!(
        rig.bind(5, reserved("entorhinal"), None, None, CallMode::Classic)
            .await
            .header
            .ty,
        FrameType::Response
    );
    assert_eq!(
        rig.bind(
            6,
            reserved("basal"),
            None,
            Some(scope(ScopeKind::Head, None)),
            CallMode::Flow
        )
        .await
        .header
        .ty,
        FrameType::Response
    );
    assert_eq!(
        rig.bind(
            7,
            reserved("prefrontal"),
            None,
            Some(scope(ScopeKind::Worker, None)),
            CallMode::Classic
        )
        .await
        .header
        .ty,
        FrameType::Response
    );
    assert_eq!(
        rig.bind(
            8,
            reserved("basal"),
            None,
            Some(scope(ScopeKind::Ephemeral, Some("run-1"))),
            CallMode::Codemode
        )
        .await
        .header
        .ty,
        FrameType::Response
    );

    for (channel, request) in [
        (2, source_state("7")),
        (4, source_state("7")),
        (5, source_state("7")),
        (1, batch("7", Value::Null)),
        (6, batch("7", Value::Null)),
    ] {
        let frame = rig.call(channel, request).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(body(&frame)["error"]["code"], "caller_forbidden");
    }
    assert_eq!(
        body(&rig.call(5, op("mail.source_addresses", json!({}))).await)["result"]["source"],
        "gmail"
    );
    for channel in [2, 4, 6, 7] {
        let denied = body(&rig.call(channel, list()).await);
        assert_eq!(denied["errorCode"], "assignment_not_current");
    }

    let mut without_revision = list();
    without_revision["arguments"]
        .as_object_mut()
        .unwrap()
        .remove("revision");
    let denied = body(&rig.call(3, without_revision).await);
    assert_eq!(denied["errorCode"], "invalid_request");

    let catalog = json!({"name":"tool.catalog","arguments":{"preset":"head","params":{"tools":["mail_gmail"]}}});
    let offered = body(&rig.call(8, catalog.clone()).await);
    assert_eq!(offered["tools"][0]["capabilities"], json!(["mail.read/v1"]));
    // Every reader of a catalog refuses a tag that the shared contract doesn't define.
    cortexkit_role_tool_provider::check_capability_tag("mail.read/v1").unwrap();
    assert!(offered["capability_guides"]["mail.read/v1"].is_object());
    let whole = json!({"name":"tool.catalog","arguments":{"preset":"head","params":{}}});
    let found = body(&rig.call(3, whole).await);
    let is_mail = |tool: &&Value| tool["capabilities"] == json!(["mail.read/v1"]);
    let tools = found["tools"].as_array().unwrap();
    assert_eq!(tools.iter().find(is_mail).unwrap()["name"], "mail_gmail");
    let guides = found["capability_guides"].as_object().unwrap();
    assert!(guides.keys().eq(["mail.read/v1"]), "{guides:?}");
    let mut direct = catalog.clone();
    direct["arguments"]["params"]["direct"] = json!(["mail_gmail"]);
    assert!(!body(&rig.call(3, direct).await)["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty()));
    rig.owner.state("residence", json!("moving"));
    assert!(!body(&rig.call(3, catalog).await)["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty()));

    let corr = rig.ask(1, op("mail.source_state_watch", json!({}))).await;
    let first = rig.receive(corr).await;
    assert_eq!(first.header.ty, FrameType::StreamData);
    rig.mail().invalidate();
    let second = rig.receive(corr).await;
    assert_ne!(
        body(&first)["result"]["digest"],
        body(&second)["result"]["digest"]
    );
    let cancel = Frame::build(
        FrameType::Cancel,
        wire::control_flags(),
        1,
        1,
        corr,
        Vec::new(),
    )
    .unwrap();
    assert!(handle_frame(cancel, &rig.writer, &rig.state, &rig.routes)
        .await
        .unwrap());
    assert_eq!(rig.receive(corr).await.header.ty, FrameType::StreamEnd);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_refuses_mail_operations_and_tools_on_paired_routes() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/provider-route-binds-v1/cases.json"
    ))
    .unwrap();
    let mut rig = Rig::new();
    rig.assign();
    for (channel, kind) in [(1, "app"), (2, "computer"), (3, "phone_no_proof")] {
        let mut bind = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["case"] == kind)
            .unwrap()["binds"][0]
            .clone();
        bind["route_channel"] = json!(channel);
        bind["epoch"] = json!(1);
        bind["target"] = json!({"kind":"management_surface","module_id":"plexus"});
        let accepted = rig.call(0, bind).await;
        if accepted.header.ty != FrameType::Response {
            assert_ne!(
                kind, "app",
                "paired operator route never reached mail admission"
            );
            continue;
        }
        let state = body(&rig.call(channel, source_state("7")).await);
        assert_eq!(state["error"]["code"], "caller_not_allowed");
        let result = body(&rig.call(channel, list()).await);
        assert!(result["structuredContent"]["messages"].is_null());
        assert!(result["error"].is_object() || result["isError"] == true);
    }
    assert!(rig.gmail.mailbox.lock().unwrap().calls().is_empty());
}

/// The person's own phone reads the page and puts a warning away, and that's
/// all: no mail, no batch for Automations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_serves_the_mail_page_of_a_proven_phone() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/provider-route-binds-v1/cases.json"
    ))
    .unwrap();
    let mut rig = Rig::new();
    rig.assign();
    let mut bind = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["case"] == "phone_production")
        .unwrap()["binds"][0]
        .clone();
    bind["target"] = json!({"kind":"management_surface","module_id":"plexus"});
    assert_eq!(rig.call(0, bind).await.header.ty, FrameType::Response);

    let listed = body(&rig.call(1, op("mail.source_addresses", json!({}))).await);
    assert_eq!(listed["result"]["addresses"][0]["address"], ADDRESS);
    let state = body(&rig.call(1, source_state("7")).await);
    assert_eq!(state["result"]["state"]["code"], "starting");
    let gap = op(
        "mail.gap_seen",
        json!({"assignment_id":ASSIGNMENT,"expected_revision":"7","gap_id":"gap-1"}),
    );
    assert_eq!(
        body(&rig.call(1, gap).await)["error"]["code"],
        "changed_since_review",
        "no such warning, but the phone may ask"
    );
    let corr = rig.ask(1, op("mail.source_state_watch", json!({}))).await;
    assert_eq!(rig.receive(corr).await.header.ty, FrameType::StreamData);

    for refused in [batch("7", Value::Null), list()] {
        let reply = body(&rig.call(1, refused).await);
        assert_eq!(reply["error"]["code"], "caller_not_allowed", "{reply}");
    }
    assert!(rig.gmail.mailbox.lock().unwrap().calls().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_partial_snapshot_withholds_and_does_not_purge() {
    let mut rig = Rig::new();
    rig.standard_binds().await;
    let before = body(&rig.call(2, batch("7", Value::Null)).await);
    assert_eq!(before["result"]["outcome"], "not_now");
    rig.assign();
    rig.clock.advance(MINUTE);
    rig.message();
    assert_eq!(rig.mail().look_once(START).1.len(), 1);
    let store = rig.mail().read_store().ok().unwrap();
    rig.owner.state("residence", json!("elsewhere"));
    assert!(rig.mail().refresh_once());
    let elsewhere = body(&rig.call(2, batch("7", Value::Null)).await);
    assert_eq!(elsewhere["result"]["state"]["code"], "fonso_elsewhere");
    let calls = rig.gmail.mailbox.lock().unwrap().calls().len();
    rig.clock.advance(60 * MINUTE);
    assert!(rig.mail().look_once(START).1.is_empty());
    assert_eq!(rig.gmail.mailbox.lock().unwrap().calls().len(), calls);
    assert_eq!(store.assignments().unwrap().len(), 1);

    rig.owner.state("sync_state", json!("stale"));
    rig.owner.state("assignments", json!([]));
    assert!(!rig.mail().refresh_once());
    assert_eq!(store.assignments().unwrap().len(), 1);
    let wait = body(&rig.call(2, batch("7", Value::Null)).await);
    assert_eq!(wait["result"]["outcome"], "not_now");
    rig.owner.state("sync_state", json!("current"));
    assert!(rig.mail().refresh_once());
    assert!(store.assignments().unwrap().is_empty());
}

#[test]
fn the_manifest_names_the_source_and_a_missing_owner_opens_no_mail_store() {
    let build = |tool| {
        serde_json::to_value(crate::manifest::build_with_mail("plexus", None, tool))
            .unwrap()
            .to_string()
    };
    for named in [
        "mail-source/v1",
        "mail.source_addresses",
        "mail.source_state",
        "mail.source_state_watch",
        "mail.next_batch",
        "mail.gap_seen",
    ] {
        assert!(build(false).contains(named));
    }
    for only_with_gmail in ["mail_gmail", "gmail-addresses/v1"] {
        assert!(!build(false).contains(only_with_gmail));
        assert!(build(true).contains(only_with_gmail));
    }
    let rig = Rig::new();
    rig.owner.supports.store(false, Ordering::Release);
    assert!(rig.mail().refresh_once());
    assert!(rig.owner.calls.lock().unwrap().is_empty());
    assert!(!rig
        .scratch
        .path()
        .join(plexus_mail::store::FILE_NAME)
        .exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_picker_stays_empty_and_removes_the_store_without_gmail() {
    let mut rig = Rig::new();
    rig.assign();
    assert!(rig
        .scratch
        .path()
        .join(plexus_mail::store::FILE_NAME)
        .is_file());
    let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
    Arc::get_mut(runtime.mail.as_mut().unwrap())
        .unwrap()
        .require_plugin = true;
    assert!(rig.mail().refresh_once());
    assert!(!rig
        .scratch
        .path()
        .join(plexus_mail::store::FILE_NAME)
        .exists());
    rig.standard_binds().await;
    let listed = body(&rig.call(1, op("mail.source_addresses", json!({}))).await);
    assert_eq!(listed, json!({"result":{"source":"gmail","addresses":[]}}));
    assert!(!rig
        .scratch
        .path()
        .join(plexus_mail::store::FILE_NAME)
        .exists());
}

/// What this version does on a computer that has the Gmail plugin and a
/// sign-in: the Fonso's limit counts and is confirmed, so an address of
/// another source can start, and nothing of Gmail is offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_gmail_addresses_a_limit_is_still_enforced_and_confirmed() {
    let mut rig = Rig::new();
    let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
    Arc::get_mut(runtime.mail.as_mut().unwrap())
        .unwrap()
        .offers_gmail = false;
    assert!(rig.mail().refresh_once());
    let row = rig
        .state
        .store()
        .catalog_mail_limit(AGENT)
        .unwrap()
        .unwrap();
    assert_eq!((row.revision.as_str(), row.limited), ("1", true));
    assert!(rig.owner.calls.lock().unwrap().contains(&(
        "mail.restriction_ack".into(),
        json!({"agent_id":AGENT,"restriction_revision":"1"})
    )));
    rig.standard_binds().await;
    let listed = body(&rig.call(1, op("mail.source_addresses", json!({}))).await);
    let row = &listed["result"]["addresses"][0];
    assert_eq!(row["address"], ADDRESS);
    assert_eq!(row["can_assign"], false);
    assert_eq!(row["reason"], "not_yet");
    assert_eq!(listed["result"]["not_yet"], true);
    assert!(!rig
        .scratch
        .path()
        .join(plexus_mail::store::FILE_NAME)
        .exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_picker_uses_only_the_bound_gmail_identity() {
    let mut rig = Rig::new();
    rig.assign();
    rig.standard_binds().await;
    let pick = || op("mail.source_addresses", json!({}));
    let original = body(&rig.call(1, pick()).await);
    let id = original["result"]["addresses"][0]["address_id"].clone();
    assert_eq!(original["result"]["addresses"][0]["can_assign"], true);
    {
        let mut reply = rig.vault.0.lock().unwrap();
        let rows = reply["result"]["credentials"].as_array_mut().unwrap();
        rows.push(json!({"id":"oauth:google-workspace:z-other","account_id":"other-account",
            "email":"other@example.org","type":"oauth","state":"active","provider":"google-workspace"}));
        rows.push(json!({"id":"oauth:google-workspace:z-unidentified",
            "email":"unidentified@example.org","type":"oauth","state":"active","provider":"google-workspace"}));
    }
    let listed = body(&rig.call(1, pick()).await);
    let rows = listed["result"]["addresses"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["address_id"], id);
    assert_eq!(rows[1]["can_assign"], false);
    assert_eq!(rows[1]["reason"], "not_readable");
    assert!(!listed.to_string().contains("other-account"));
    {
        let mut reply = rig.vault.0.lock().unwrap();
        reply["result"]["credentials"][0]
            .as_object_mut()
            .unwrap()
            .remove("account_id");
    }
    assert!(rig.mail().refresh_once());
    assert_eq!(
        rig.mail()
            .read_store()
            .ok()
            .unwrap()
            .assignments()
            .unwrap()
            .len(),
        1
    );
    let wait = body(&rig.call(2, batch("7", Value::Null)).await);
    assert_eq!(wait["result"]["state"]["code"], "sign_in_needed");
    let unbound = body(&rig.call(1, pick()).await);
    assert_eq!(unbound["result"]["addresses"].as_array().unwrap().len(), 1);
    assert_eq!(unbound["result"]["addresses"][0]["reason"], "not_readable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_gap_is_exact_and_can_be_acknowledged_when_paused() {
    let mut rig = Rig::new();
    rig.assign();
    rig.standard_binds().await;
    rig.clock.advance(MINUTE);
    rig.message();
    rig.mail().look_once(START);
    let reset = body(&rig.call(2, batch("7", json!("foreign"))).await);
    assert_eq!(reset["result"]["state"]["code"], "position_reset");
    let state = body(&rig.call(1, source_state("7")).await);
    let id = state["result"]["gap"]["gap_id"].clone();
    assert!(id.is_string());
    rig.owner.access.lock().unwrap()["result"]["assignments"][0]["state"] = json!("pending");
    assert!(rig.mail().refresh_once());
    let ack = |rev: &str, gap: &Value| {
        op(
            "mail.gap_seen",
            json!({
                "assignment_id":ASSIGNMENT,"expected_revision":rev,"gap_id":gap,
            }),
        )
    };
    let before = rig.gmail.mailbox.lock().unwrap().calls().len();
    for (revision, gap) in [("6", id.clone()), ("7", json!("other-gap"))] {
        assert_eq!(
            body(&rig.call(1, ack(revision, &gap)).await)["error"]["code"],
            "changed_since_review"
        );
    }
    assert_eq!(
        body(&rig.call(1, ack("7", &id)).await)["result"]["acknowledged"],
        true
    );
    assert_eq!(
        body(&rig.call(1, ack("7", &id)).await)["error"]["code"],
        "changed_since_review"
    );
    assert_eq!(rig.gmail.mailbox.lock().unwrap().calls().len(), before);
}

#[test]
fn wire_keeps_mail_out_of_errors_store_audit_log_and_portable_files() {
    crate::test_support::hear_events_first_met_on_other_threads();
    thread_local! {
        static LOG: std::cell::RefCell<Option<tracing::dispatcher::DefaultGuard>> = const { std::cell::RefCell::new(None) };
    }
    let log_dir = Scratch::directory("assigned-mail-logs");
    let log_path = log_dir.path().join("module.log");
    let log_file = std::fs::File::create(&log_path).unwrap();
    let capture = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .without_time()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(Mutex::new(log_file))
            .finish(),
    );
    let worker_capture = capture.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(move || {
            LOG.with(|slot| {
                *slot.borrow_mut() = Some(tracing::dispatcher::set_default(&worker_capture))
            })
        })
        .build()
        .unwrap();
    tracing::dispatcher::with_default(&capture, || runtime.block_on(prove_private_mail(&log_path)));
}

async fn prove_private_mail(log_path: &Path) {
    let mut rig = Rig::new();
    rig.assign();
    rig.standard_binds().await;
    rig.clock.advance(MINUTE);
    let provider_id = rig.message();
    rig.mail().look_once(START);
    let listed = body(&rig.call(3, list()).await);
    let reference = listed["structuredContent"]["messages"][0]["message_ref"].clone();
    let opened = body(&rig.call(3, open(&reference)).await);
    assert_eq!(opened["structuredContent"]["text"], TEXT);
    rig.gmail.mailbox.lock().unwrap().replace_reply(
        0,
        json!({"message":[SUBJECT,SENDER,TEXT,PREVIEW,provider_id]}),
    );
    let broken = body(&rig.call(3, open(&reference)).await);
    assert_eq!(broken["errorCode"], "source_unavailable");
    let backup = Scratch::directory("assigned-mail-portable");
    for entry in crate::engram_catalog::portable_entries() {
        let relative = Path::new(&entry.path);
        assert!(!entry.path.contains(plexus_mail::store::FILE_NAME));
        let source = rig.scratch.path().join(relative);
        if source.is_file() {
            let destination = backup.path().join(relative);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::copy(source, destination).unwrap();
        }
    }
    assert!(backup.path().join("store.db").is_file());
    assert!(std::fs::read_to_string(log_path)
        .unwrap()
        .contains("tool frame received"));
    for marker in [SUBJECT, SENDER, TEXT, PREVIEW, &provider_id] {
        assert!(!broken.to_string().contains(marker));
        assert_file_omits(log_path, marker);
        assert_file_omits(&backup.path().join("store.db"), marker);
        for entry in std::fs::read_dir(rig.scratch.path()).unwrap().flatten() {
            let path = entry.path();
            if path.is_file()
                && !(marker == provider_id
                    && entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(plexus_mail::store::FILE_NAME))
            {
                assert_file_omits(&path, marker);
            }
        }
    }
}

/// Windows doesn't let anybody read a file whose bytes another handle has locked. That happens for
/// SQLite's index of the write-ahead log and for the lease, and neither has a row's content.
fn read_unless_locked(path: &Path) -> Option<Vec<u8>> {
    const LOCKED: i32 = 33;
    match std::fs::read(path) {
        Err(error) if cfg!(windows) && error.raw_os_error() == Some(LOCKED) => {
            let name = path.file_name().unwrap().to_string_lossy();
            assert!(name.ends_with("-shm") || name.ends_with(".lease"), "{name}");
            None
        }
        read => Some(read.unwrap()),
    }
}

fn assert_file_omits(path: &Path, marker: &str) {
    let Some(bytes) = read_unless_locked(path) else {
        return;
    };
    assert!(
        !bytes
            .windows(marker.len())
            .any(|bytes| bytes == marker.as_bytes()),
        "unexpected mail marker in {}",
        path.display()
    );
}

#[test]
fn registry_recordings_decode_current_history_and_residence() {
    struct Replay(Mutex<std::collections::VecDeque<Value>>);
    impl PrefrontalRoutePeer for Replay {
        fn call(&self, operation: &str, params: Value) -> Result<Value, PrefrontalRouteError> {
            let recording = self.0.lock().unwrap().pop_front().unwrap();
            assert_eq!(operation, recording["request"]["method"]);
            let mut expected = recording["request"]["params"].clone();
            // These two recordings force one row per page. The source normally
            // takes the registry's default page size and forwards its cursor.
            expected.as_object_mut().unwrap().remove("limit");
            assert_eq!(params, expected);
            Ok(recording["reply"].clone())
        }
    }
    impl registry::Owner for Replay {
        fn declaration(&self) -> Declared {
            Declared::Read(vec!["mail-assignments/v1".into()])
        }
    }
    let frames = [
        include_str!("../../tests/fixtures/mail-source-v1/registry/restrictions-page-1.json"),
        include_str!("../../tests/fixtures/mail-source-v1/registry/restrictions-page-2.json"),
        include_str!("../../tests/fixtures/mail-source-v1/registry/restrictions.json"),
        include_str!("../../tests/fixtures/mail-source-v1/registry/restriction-ack.json"),
        include_str!("../../tests/fixtures/mail-source-v1/registry/access.json"),
        include_str!("../../tests/fixtures/mail-source-v1/registry/access-elsewhere.json"),
    ];
    let peer = Arc::new(Replay(Mutex::new(
        frames
            .into_iter()
            .map(|frame| serde_json::from_str(frame).unwrap())
            .collect(),
    )));
    let registry = Registry(peer.clone());
    let (restrictions, position, _) = registry.restrictions(None);
    assert_eq!(position.as_deref(), Some("11"));
    assert_eq!(restrictions.len(), 2);
    let (full, position, _) = registry.restrictions(None);
    assert_eq!(position.as_deref(), Some("11"));
    assert!(full
        .iter()
        .zip(&restrictions)
        .all(|(stored, paged)| stored.agent_id == paged.agent_id));
    assert!(registry.ack(&restrictions[0]));
    let here = registry.access(AGENT).unwrap();
    let away = registry.access(AGENT).unwrap();
    assert!(here.broad_access_restricted && away.broad_access_restricted);
    assert!(
        here.residence() == registry::Residence::Here
            && away.residence() == registry::Residence::Elsewhere
    );
    assert_eq!(here.assignments[0].history().unwrap().start_ms(), 700);
    assert_eq!(away.assignments[0].history().unwrap().revision(), "2");
    assert!(peer.0.lock().unwrap().is_empty());
}

/// Right after this computer came to another group, the register can still
/// answer with the list of the earlier one.
#[test]
fn a_list_of_another_group_is_not_read() {
    use plexus_core::mail_limit::OwnerState::{Current, Offline, Stale};
    let peer = Arc::new(RegistryPeer::new());
    let registry = Registry(peer.clone());
    let recorded = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        registry.restrictions(Some(recorded)).2,
        Current,
        "an older register doesn't name the group"
    );
    for (recording, state) in [
        (
            include_str!("../../tests/fixtures/mail-source-v1/registry/restrictions-shared.json"),
            Current,
        ),
        (
            include_str!("../../tests/fixtures/mail-source-v1/registry/restrictions-offline.json"),
            Offline,
        ),
    ] {
        *peer.restrictions.lock().unwrap() =
            serde_json::from_str::<Value>(recording).unwrap()["reply"].clone();
        for ours in [Some(recorded), None] {
            let (rows, position, read) = registry.restrictions(ours);
            assert_eq!((rows.len(), read), (1, state));
            assert_eq!(position.is_some(), state == Current);
        }
        let (rows, position, read) = registry.restrictions(Some("another-group"));
        assert!(rows.is_empty() && position.is_none());
        assert_eq!(read, Stale);
    }
}

/// The person gave this Fonso all mail again, then assigned an address anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recorded_lift_ends_the_limit_until_the_next_assignment() {
    let rig = Rig::new();
    let limit = || {
        let row = rig
            .state
            .store()
            .catalog_mail_limit(AGENT)
            .unwrap()
            .unwrap();
        (row.revision, row.limited)
    };
    let reply = |recording: &str| -> Value {
        serde_json::from_str::<Value>(recording).unwrap()["reply"].clone()
    };
    assert!(rig.mail().refresh_once());
    assert_eq!(limit(), ("1".to_owned(), true));

    let lifted = reply(include_str!(
        "../../tests/fixtures/mail-source-v1/registry/restrictions-after-lift.json"
    ));
    let mut stale = lifted.clone();
    stale["result"]["sync_state"] = json!("behind");
    *rig.owner.restrictions.lock().unwrap() = stale;
    *rig.owner.access.lock().unwrap() = reply(include_str!(
        "../../tests/fixtures/mail-source-v1/registry/access-after-lift.json"
    ));
    rig.mail().refresh_once();
    assert_eq!(
        limit(),
        ("1".to_owned(), true),
        "only a current reply lifts"
    );

    *rig.owner.restrictions.lock().unwrap() = lifted;
    assert!(rig.mail().refresh_once());
    assert_eq!(limit(), ("2".to_owned(), false));
    assert!(rig.owner.calls.lock().unwrap().contains(&(
        "mail.restriction_ack".into(),
        json!({"agent_id":AGENT,"restriction_revision":"2"})
    )));

    *rig.owner.restrictions.lock().unwrap() = reply(include_str!(
        "../../tests/fixtures/mail-source-v1/registry/restrictions-re-restricted.json"
    ));
    rig.owner.state("restriction_revision", json!("3"));
    rig.owner.state("broad_access_restricted", json!(true));
    rig.owner.state("log_position", json!("11"));
    assert!(rig.mail().refresh_once());
    assert_eq!(limit(), ("3".to_owned(), true));
}
