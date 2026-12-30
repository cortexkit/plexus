use std::sync::atomic::AtomicBool;

use super::carrier::{Carrier, Failure, DENY_SIGN, RESULT_REPORT, RESYNC, REVOKE_SIGN};
use super::*;
use crate::bounded::recv_within;
use crate::plugin_access::tests::FixtureFleet;
use crate::{handle_control_request, handle_frame, wire, RouteBindings, Scratch};
use cortexkit_fleet_guard::cingulate_grant;
use cortexkit_fleet_guard::cortexkit_fleet_records::KeyBook;
use plexus_core::consent_card::{ElicitationCallError, ElicitationRoute};
use plexus_core::storage::catalog_plugins::{
    PluginAccessState, PluginCapability, PluginPackageAccess, ReviewedPlugin,
};
use plexus_core::{ConsentCards, PlexusStore};
use samples::*;
use std::time::Duration;
use subc_protocol::session::ModuleControlRequest;
use subc_protocol::{BindIdentity, Frame, FrameType, Principal, RouteTarget};
use tokio::sync::mpsc;

#[path = "../../../plexus-core/tests/support/fleet_records.rs"]
pub(crate) mod samples;

mod after_a_tap;
mod always;
mod asking_again;
mod denies;
mod from_page;
mod keep;
mod on_cards;
mod said_here;
mod startup_recovery;

pub(crate) const PACKAGE: &str = "@example/plugin-notes";
const A: &str = "agent_example";
pub(crate) const NOW: u64 = 1_800_000_000_000;
pub(crate) const REMOVED_AT: u64 = NOW + 60_001;

pub(crate) fn cancel_row(
    subject: &str,
    row_key: String,
    action_id: Option<&str>,
) -> cortexkit_fleet_guard::Cancel {
    cortexkit_fleet_guard::Cancel::Subject {
        subject: subject.into(),
        row_key: Some(row_key),
        action_id: action_id.map(str::to_owned),
    }
}

/// The plugin at a version of its own, for a server at another address.
pub(crate) fn plugin_at(version: &str, url: &str) -> ReviewedPlugin {
    let mut manifest = plugin().manifest.json;
    manifest["transport"]["url"] = json!(url);
    ReviewedPlugin {
        version: version.into(),
        manifest_sha256: format!("manifest-{version}"),
        manifest: plexus_core::ingest_value(manifest).unwrap(),
        ..plugin()
    }
}

fn plugin() -> ReviewedPlugin {
    ReviewedPlugin {
        package: PACKAGE.into(),
        version: "1.0.0".into(),
        manifest_sha256: "manifest".into(),
        archive_sha256: "archive".into(),
        key_provider: None,
        scopes: ["notes.read".to_owned()].into(),
        manifest: plexus_core::ingest_value(json!({
            "schema_version": 1, "key": "example__notes", "name": "Notes", "description": "Notes",
            "reuse_path": "mcp_direct", "reuse_rationale": "fixture", "tier": "S2",
            "transport": {"kind": "mcp_remote", "url": "https://notes.example.com/mcp"},
            "auth": {"mode": "oauth", "oauth": {"profile_id": "mcp"}},
            "credential_bindings": [{"ref_role": "access_token", "placement": "header",
                "key": "Authorization", "prefix": "Bearer ", "required": true}],
            "resource_filters": {"required": [], "optional": [], "write_enabling": []},
            "tools": "from_server", "actions_baseline": [],
            "defaults": {"ask_first_risk": ["write", "destructive"]}, "availability": "ga",
        }))
        .unwrap(),
    }
}

pub(crate) fn install(store: &PlexusStore) {
    install_version(store, plugin());
}

pub(crate) fn install_version(store: &PlexusStore, plugin: ReviewedPlugin) {
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: "plugin:example.notes/v1".into(),
            title: "Notes".into(),
            summary: "Keeps notes.".into(),
            guide: "Guide".into(),
        },
        tool_names: Default::default(),
        picks: None,
    };
    store
        .apply_catalog_plugins_with_access(
            &plugin.version.clone(),
            &[plugin],
            &Default::default(),
            &BTreeMap::from([(PACKAGE.to_owned(), access)]),
        )
        .unwrap();
}

fn grant(number: u64) -> GrantSpec {
    grant_at(number, NOW)
}

fn grant_at(number: u64, now: u64) -> GrantSpec {
    let plugin = plugin();
    let digest =
        plexus_core::fleet_guard::reach_digest(&plugin.manifest.manifest, None, &plugin.scopes)
            .unwrap();
    GrantSpec::new(
        number,
        vec![may_use(A, PACKAGE, &digest)],
        now - 1_000 + number,
    )
}

pub(crate) fn key_book() -> Value {
    Book::new().0
}

pub(crate) fn follow(state: &ModuleState, book: &Value) {
    assert!(follow_key_book(state, book.to_string().as_bytes()).unwrap());
}

fn module(label: &str) -> (Scratch, Arc<ModuleState>) {
    let scratch = Scratch::database(label);
    let state = module_on(&scratch);
    (scratch, state)
}

fn module_on(scratch: &Scratch) -> Arc<ModuleState> {
    let descriptor = plexus_core::storage::plexus_store_descriptor(scratch.to_string_lossy());
    let store = plexus_core::test_scratch::open_store(&descriptor).unwrap();
    let mut runtime = crate::runtime_for_test(Arc::new(store));
    runtime.machine_id = Some(HERE.into());
    Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime,
    })
}

/// Started at a fixed time, with the key book, and caught up.
fn ready(label: &str) -> (Scratch, Arc<ModuleState>) {
    let (scratch, state) = module(label);
    set_time(&state, NOW);
    opened(&state).unwrap();
    follow(&state, &key_book());
    let shared = &state.runtime.fleet_guard;
    shared.all_records_wanted.store(false, Ordering::Release);
    assert_eq!(call(&state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    (scratch, state)
}

pub(crate) fn set_time(state: &ModuleState, now: u64) {
    *state.runtime.fleet_guard.fixed_time.lock().unwrap() = Some(now as i64);
}

fn caught_up_now() -> Value {
    json!({"through": 7, "fleet_id": FLEET})
}

fn done() -> Value {
    json!({"result": {}})
}

pub(crate) fn call(state: &ModuleState, method: &str, params: Value) -> Value {
    serve(state, Some(&json!({"method": method, "params": params})))
}

pub(crate) fn container(record: &[u8]) -> Value {
    json!({"container_b64url": URL_SAFE_NO_PAD.encode(record)})
}

fn has_access(state: &ModuleState) -> bool {
    state
        .store()
        .catalog_plugin_access_state(A, PACKAGE)
        .unwrap()
        == PluginAccessState::Granted
}

/// Approvals, as far as Plexus asks it about permissions for several computers.
pub(crate) struct Approvals {
    pub(crate) takes_grants: bool,
    pub(crate) takes_names: bool,
    /// Whether a person can sign on the Permissions page.
    pub(crate) lifts_denies: bool,
    /// Whether its version has the setting for everyday permissions.
    pub(crate) has_setting: bool,
    /// How often it was asked for that setting.
    pub(crate) asked: usize,
    /// Runs whenever it's asked.
    pub(crate) while_asked: Option<Box<dyn Fn() + Send>>,
    /// The same of Connected Devices, which the daemon lists beside them.
    pub(crate) signs_denies: bool,
    pub(crate) asks_before_move: bool,
    /// `None` when it doesn't answer.
    pub(crate) card_check: Option<Value>,
    /// The cards that Plexus files by itself.
    pub(crate) desk: keep::Desk,
}

/// Plexus's route to them.
pub(crate) struct ToApprovals(Mutex<Approvals>);

impl ToApprovals {
    pub(crate) fn now(&self) -> std::sync::MutexGuard<'_, Approvals> {
        self.0.lock().unwrap()
    }
}

impl ElicitationRoute for ToApprovals {
    fn module_provides(&self, module_id: &str, capability: &str) -> bool {
        match (module_id, capability) {
            ("cingulate", "option-grant/v1") => self.now().takes_grants,
            ("cingulate", "fleet-record-publish-names/v1") => self.now().takes_names,
            ("cingulate", "permissions-sign/v1") => self.now().lifts_denies,
            ("cingulate", "card-check-setting/v1") => self.now().has_setting,
            ("callosum", "fleet-deny/v1") => self.now().signs_denies,
            ("callosum", super::carrier::ACCOUNT_MOVE_ASKED) => self.now().asks_before_move,
            ("cingulate", capability) => self.now().desk.provides(capability),
            _ => false,
        }
    }

    fn call_unscoped(
        &self,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        if operation != "consent.card_check" {
            return self.now().desk.call(operation, &params);
        }
        assert_eq!(params, json!({}));
        let mut now = self.now();
        now.asked += 1;
        if let Some(run) = &now.while_asked {
            run();
        }
        now.card_check
            .clone()
            .ok_or(ElicitationCallError::OutcomeUnknown)
    }

    fn call_scoped(
        &self,
        _: &plexus_core::scope::CallScope,
        operation: &str,
        _: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        panic!("{operation} belongs on Plexus's own route");
    }
}

/// A computer that is caught up in a group with one other, where the person signs with a check.
/// Permissions for several computers are offered only after [`Self::writing`] turned that on.
pub(crate) struct SharingRig {
    pub(crate) state: Arc<ModuleState>,
    pub(crate) approvals: Arc<ToApprovals>,
    database: Scratch,
}

impl SharingRig {
    pub(crate) fn pause_after_restore(&self) {
        always::restore(self);
    }

    pub(crate) fn new(label: &str, fonsos: Value) -> Self {
        let (scratch, mut state) = module(label);
        let approvals = Arc::new(ToApprovals(Mutex::new(Approvals {
            takes_grants: true,
            takes_names: true,
            lifts_denies: true,
            has_setting: true,
            asked: 0,
            while_asked: None,
            signs_denies: true,
            asks_before_move: false,
            card_check: Some(json!({"card_check": "tap_and_check"})),
            desk: Default::default(),
        })));
        let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
        runtime.engine = runtime
            .engine
            .clone()
            .with_consent_cards(Arc::new(ConsentCards::new(approvals.clone())));
        runtime.plugin_access_fleet = Some(FixtureFleet::listing(fonsos));
        opened(&state).unwrap();
        let rig = Self {
            state,
            approvals,
            database: scratch,
        };
        rig.key_book(|_| {});
        let shared = &rig.state.runtime.fleet_guard;
        shared.all_records_wanted.store(false, Ordering::Release);
        assert_eq!(call(&rig.state, RECORDS_CAUGHT_UP, caught_up_now()), done());
        rig
    }

    /// Everything that is dated or numbered comes out the same each time.
    pub(crate) fn for_samples(&self) {
        set_time(&self.state, NOW);
        *self.state.runtime.fleet_guard.fixed_ids.lock().unwrap() = Some(0);
        *self
            .state
            .runtime
            .fleet_guard
            .computer_names
            .lock()
            .unwrap() = Some(json!({
            "self": {"machine_id": HERE, "fingerprint": "f0".repeat(16), "name": "Studio"},
            "computers": [{"machine_id": ELSEWHERE, "fingerprint": "f1".repeat(16),
                           "name": "Laptop"}],
        }));
    }

    pub(crate) fn key_book(&self, change: impl FnOnce(&mut Value)) {
        let mut book = key_book();
        // The last one left the group. Its keys stay for the removals it signed.
        for (id, paired) in [(ELSEWHERE.to_owned(), true), (id(0xc), false)] {
            let mut row = json!({"box_id": id, "public_keys_b64url": []});
            if paired {
                row["paired"] = json!(true);
            }
            book["computers"].as_array_mut().unwrap().push(row);
        }
        change(&mut book);
        follow(&self.state, &book);
    }

    /// The key book once it also has the device that was a stranger.
    pub(crate) fn meet_the_stranger(&self) {
        self.key_book(|book| {
            let mut known = Book(book.take());
            known.register(&stranger());
            *book = known.0;
        });
    }

    /// The key book once it also has the second key of the person's phone.
    pub(crate) fn know_second_key(&self) {
        self.key_book(|book| {
            let mut known = Book(book.take());
            known.register_for_taps(&phone_after_a_tap());
            *book = known.0;
        });
    }

    pub(crate) fn deliver(&self, record: &[u8]) {
        let reply = call(&self.state, RECORD_DELIVER, container(record));
        assert_eq!(reply, done());
    }

    pub(crate) fn records_held(&self) -> usize {
        let reply = call(&self.state, RECORDS_HELD, json!({}));
        reply["result"]["containers_b64url"]
            .as_array()
            .unwrap()
            .len()
    }

    /// The removals that this computer still has to send, each with the computers it's for.
    pub(crate) fn removals(&self) -> Vec<Value> {
        let removals = self.state.store().fleet_records_to_sign().unwrap();
        removals
            .iter()
            .map(|(_, removal)| {
                let record: Value = serde_json::from_slice(&removal.record).unwrap();
                record["computers"].clone()
            })
            .collect()
    }

    pub(crate) fn may_use(&self, agent: &str, package: &str) -> bool {
        self.state
            .store()
            .catalog_plugin_access_state(agent, package)
            .unwrap()
            == PluginAccessState::Granted
    }

    /// Whether the access list says that this access counts on several computers.
    pub(crate) fn is_shared(&self, agent: &str, package: &str) -> bool {
        let list = self.state.store().catalog_plugin_access_list(agent);
        list.unwrap()
            .iter()
            .any(|row| row.package == package && row.shared)
    }
}

/// What a device signs for these ticks, one container for each record.
pub(crate) fn signed_with(
    grant: &Value,
    ticked: &[&str],
    key: &p256::ecdsa::SigningKey,
) -> Vec<Vec<u8>> {
    cingulate_grant::picked(grant, ticked)
        .unwrap()
        .iter()
        .map(|picked| sign_drawn(&picked.record, &picked.payload, key))
        .collect()
}

pub(crate) fn signed(grant: &Value, ticked: &[&str]) -> Vec<Vec<u8>> {
    signed_with(grant, ticked, &phone())
}

/// Connected Devices as Plexus sees it. It takes everything that it isn't told to refuse.
#[derive(Default)]
struct Fake {
    down: AtomicBool,
    refuses: Mutex<Option<&'static str>>,
    /// What it says then; `fed_not_ready` without this.
    refusal: Mutex<Option<(&'static str, Option<&'static str>)>>,
    calls: Mutex<Vec<(&'static str, Value)>>,
    books: Mutex<Vec<Value>>,
}

impl Fake {
    fn take_calls(&self) -> Vec<(&'static str, Value)> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

impl Carrier for Fake {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Failure> {
        if self.down.load(Ordering::Relaxed) {
            return Err(Failure::Unanswered);
        }
        let reply = match method {
            RESYNC => json!({}),
            REVOKE_SIGN | DENY_SIGN => json!({"queued": true, "record_id": params["record"]["id"]}),
            _ => json!({"queued": true}),
        };
        self.calls.lock().unwrap().push((method, params));
        if *self.refuses.lock().unwrap() == Some(method) {
            let (code, reason) = self
                .refusal
                .lock()
                .unwrap()
                .unwrap_or(("fed_not_ready", None));
            return Err(Failure::Refused {
                code: code.into(),
                reason: reason.map(str::to_owned),
            });
        }
        Ok(reply)
    }

    async fn watch_key_book(&self, receive: &(dyn Fn(&[u8]) -> bool + Send + Sync)) -> bool {
        for book in std::mem::take(&mut *self.books.lock().unwrap()) {
            receive(book.to_string().as_bytes());
        }
        std::future::pending().await
    }
}

/// The group after this key book, for a computer that was in another one before, and what the
/// book says about the computers.
fn read(book: &Value) -> (Option<String>, Computers) {
    let message = book.to_string();
    let mut read = CarrierBook::new(Some("fleet-before".into()));
    let taken = read.take(message.as_bytes()).unwrap();
    assert_eq!(taken.unread, []);
    let computers = Computers::read(message.as_bytes());
    (read.fleet_id().map(str::to_owned), computers)
}

#[test]
fn only_an_explicit_null_means_no_group() {
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut book = key_book();
        change(&mut book);
        let (fleet, computers) = read(&book);
        (fleet, computers.here)
    };
    let here = Some(HERE.to_owned());
    assert_eq!(changed(&|_| {}), (Some(FLEET.into()), here.clone()));
    assert_eq!(
        changed(&|book| book["fleet_id"] = Value::Null),
        (None, here)
    );
    // Today's version names neither, and a later one leaves out what it doesn't know yet.
    let without = |book: &mut Value| {
        let book = book.as_object_mut().unwrap();
        book.remove("fleet_id");
        book.remove("box_id");
    };
    assert_eq!(changed(&without), (Some("fleet-before".into()), None));
    let mut book = key_book();
    let rows = [
        ("paired", json!(true)),
        ("left", json!(false)),
        ("odd", json!("yes")),
    ];
    for (id, paired) in rows {
        let row = json!({"box_id": id, "public_keys_b64url": [], "paired": paired});
        book["computers"].as_array_mut().unwrap().push(row);
    }
    assert_eq!(read(&book).1.paired, ["paired".to_owned()].into());
}

/// The key books that Connected Devices recorded from its own handler.
#[test]
fn recorded_key_books_are_read_as_they_are_meant() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/callosum-tap-key-v1/key-book.json"
    );
    let recorded: Value = serde_json::from_slice(&std::fs::read(folder).unwrap()).unwrap();
    let mut seen = 0;
    for set in ["cases", "computers", "fleets"] {
        for case in recorded[set].as_array().unwrap() {
            let Some(reply) = case.get("reply") else {
                assert!(case["error"].is_object(), "{case}");
                continue;
            };
            let here = read(reply).1.here;
            assert_eq!(here.as_deref(), reply["box_id"].as_str());
            let mut book = CarrierBook::default();
            assert_eq!(book.take(reply.to_string().as_bytes()).unwrap().unread, []);
            // A key that signs without asking the person isn't taken for one that asks.
            for (list, asks) in [("devices", true), ("tap_devices", false)] {
                for device in reply[list].as_array().into_iter().flatten() {
                    let fingerprint = device["fingerprint"].as_str().unwrap();
                    assert_eq!(book.device(fingerprint).is_some(), asks, "{case}");
                    assert_eq!(book.tap_device(fingerprint).is_some(), !asks, "{case}");
                }
            }
            for computer in reply["computers"].as_array().unwrap() {
                let keys = book.computer(computer["box_id"].as_str().unwrap());
                let sent = computer["public_keys_b64url"].as_array().unwrap();
                assert_eq!(keys.len(), sent.len(), "{case}");
            }
            seen += 1;
        }
    }
    assert_eq!(seen, 9);
    let fleet = |name: &str| {
        let fleets = recorded["fleets"].as_array().unwrap();
        let case = fleets.iter().find(|case| case["name"] == name).unwrap();
        read(&case["reply"]).0
    };
    let last_known = Some("fleet-before".to_owned());
    assert_eq!(fleet("the_vault_has_not_answered"), last_known);
    assert_eq!(fleet("no_group"), None);
    assert_eq!(fleet("in_a_group"), Some("fixture-fleet".into()));
}

/// A computer that was removed from its account keeps the keys of the others, but it has no group,
/// so no permission for all computers counts there.
#[test]
fn a_computer_removed_from_the_account_has_no_group() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/callosum-key-book-removed-v3/cases.json"
    );
    let recorded: Value = serde_json::from_slice(&std::fs::read(folder).unwrap()).unwrap();
    let seen: Vec<_> = recorded["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            let (fleet, computers) = read(&case["reply"]);
            assert_eq!(computers.paired.len(), 1, "{case}");
            (case["name"].as_str().unwrap(), fleet)
        })
        .collect();
    let group = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned());
    assert_eq!(
        seen,
        [
            ("before_the_removal", group.clone()),
            ("removed", None),
            ("back_in_the_account", group.clone()),
            ("account_move_before_yes", None),
            ("account_move_after_yes", group),
        ]
    );
}

/// Signing in to another account often keeps the group, because the hub is the same. While the
/// person hasn't said yes there's no group, and nothing for several computers counts. Afterwards
/// it counts again as soon as all records are here, also what came from another computer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moving_to_another_account_in_the_same_group_waits_for_the_records() {
    let recorded: Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/callosum-key-book-removed-v3/cases.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let book = |name: &str| {
        let cases = recorded["cases"].as_array().unwrap();
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        // The devices of this test's records, with the group and membership as recorded.
        let mut book = key_book();
        let members = book.as_object_mut().unwrap();
        members.remove("membership");
        for member in ["fleet_id", "membership"] {
            match case["reply"][member].as_str() {
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") => {
                    members.insert(member.into(), json!(FLEET))
                }
                _ => case["reply"]
                    .get(member)
                    .and_then(|value| members.insert(member.into(), value.clone())),
            };
        }
        book
    };
    let (_scratch, state) = ready("fleet-account-move");
    install(state.store());
    follow(&state, &book("before_the_removal"));
    call(&state, RECORD_DELIVER, container(&grant(1).sign()));
    assert!(has_access(&state));
    follow(&state, &book("account_move_before_yes"));
    assert!(!has_access(&state));
    follow(&state, &book("account_move_after_yes"));
    assert!(
        !has_access(&state),
        "a removal can have passed this computer by"
    );
    let fake = Fake::default();
    assert!(carrier::send_all(&state, &fake).await);
    assert_eq!(fake.take_calls()[0], (RESYNC, json!({})));
    assert_eq!(call(&state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    assert!(has_access(&state));
}

/// The key books of a computer whose group is being restored: the hold comes with the group, and
/// it ends with it.
#[test]
fn a_recorded_hold_stands_as_long_as_its_group() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/callosum-permission-recovery-hold-book-v1/cases.json"
    );
    let recorded: Value = serde_json::from_slice(&std::fs::read(folder).unwrap()).unwrap();
    let (scratch, state) = ready("fleet-recorded-hold");
    let stored = || -> Option<String> {
        rusqlite::Connection::open(&*scratch)
            .unwrap()
            .query_row("SELECT hold FROM fleet_guard", [], |row| row.get(0))
            .unwrap()
    };
    let group = "b".repeat(32);
    let hold = "3".repeat(32);
    let held = (Some(group.as_str()), Some(hold.as_str()));
    let cases = recorded["cases"].as_array().unwrap();
    // Without `fleet_id` nobody knows the group right now, so the last known one stays, with its
    // hold. The fifth reply is the first one once more, now that there is a hold.
    let order = [0, 1, 2, 3, 0, 4, 5].map(|index| &cases[index]);
    for (case, (fleet, hold)) in order.into_iter().zip([
        (Some(FLEET), None),
        held,
        held,
        held,
        held,
        held,
        (None, None),
    ]) {
        let name = &case["name"];
        follow(&state, &case["reply"]);
        let book = state.runtime.fleet_guard.book().unwrap();
        assert_eq!((book.fleet_id(), book.hold()), (fleet, hold), "{name}");
        assert_eq!(stored().as_deref(), hold, "{name}");
    }
    assert_eq!(cases.len(), 6);
}

/// The group is the same as when Plexus was stopped. Only the membership says that the computer
/// was away meanwhile, and that a removal can have passed it by.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_after_the_computer_was_away_waits_for_the_removals() {
    let (scratch, state) = ready("fleet-membership");
    install(state.store());
    call(&state, RECORD_DELIVER, container(&grant(1).sign()));
    let member = |name: &str| {
        let mut book = key_book();
        book["membership"] = json!(name);
        book
    };
    follow(&state, &member("first"));
    assert!(has_access(&state));
    drop(state);
    let start = |membership: &str| {
        let state = module_on(&scratch);
        set_time(&state, NOW);
        opened(&state).unwrap();
        follow(&state, &member(membership));
        state
    };
    let state = start("first");
    assert!(has_access(&state));
    drop(state);

    let state = start("second");
    assert!(!has_access(&state));
    let fake = Fake::default();
    assert!(carrier::send_all(&state, &fake).await);
    assert_eq!(fake.take_calls()[0], (RESYNC, json!({})));
    assert_eq!(call(&state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    assert!(has_access(&state));
}

/// What Connected Devices recorded from its own handler as the answer to Plexus.
#[test]
fn a_computer_without_a_name_stays_without_one() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/callosum-computers-read-v1.4/cases.json"
    );
    let recorded: Value = serde_json::from_slice(&std::fs::read(folder).unwrap()).unwrap();
    let cases = recorded["cases"].as_array().unwrap();
    let case = cases.iter().find(|case| case["name"] == "plexus").unwrap();
    assert_eq!(case["request"]["method"], carrier::COMPUTERS_READ);
    let ids = ["1", "2", "3", "4"].map(|digit| digit.repeat(32));
    let names = |reply: &Value, asked: &[String]| {
        writing::names_in(reply, &asked.iter().cloned().collect())
            .into_iter()
            .collect::<Vec<_>>()
    };
    let named = |n: usize, name: &str| (ids[n].clone(), name.to_owned());
    // This computer is in the reply, but nobody has named it.
    assert_eq!(case["reply"]["self"]["machine_id"], ids[0].as_str());
    assert_eq!(
        names(&case["reply"], &ids),
        [named(1, "computer 02"), named(2, "computer 03")]
    );
    // Only the computers of the permission are named.
    assert_eq!(names(&case["reply"], &ids[..2]), [named(1, "computer 02")]);
    let refused = json!({"code": "fed_not_authorized", "message": "not for you"});
    assert!(names(&refused, &ids).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_waits_until_connected_devices_takes_it() {
    let (_scratch, state) = ready("fleet-answers");
    install(state.store());
    let fake = Fake::default();
    fake.down.store(true, Ordering::Relaxed);
    let grant = grant(1);
    assert_eq!(
        call(&state, RECORD_DELIVER, container(&grant.sign())),
        done()
    );
    assert!(has_access(&state));
    assert!(!carrier::send_all(&state, &fake).await);

    fake.down.store(false, Ordering::Relaxed);
    *fake.refuses.lock().unwrap() = Some(RESULT_REPORT);
    assert!(!carrier::send_all(&state, &fake).await);
    *fake.refuses.lock().unwrap() = None;
    assert!(carrier::send_all(&state, &fake).await);
    let report = |seq: u64| {
        let params = json!({"record_id": id(1), "record_digest": grant.digest(),
                            "state": "applied", "seq": seq});
        (RESULT_REPORT, params)
    };
    assert_eq!(fake.take_calls(), [report(2), report(3)]);
    // The number of the call that nobody answered isn't used again. The answer was taken
    // over, so it isn't sent again until the record is delivered again.
    call_step(&state);
    assert!(carrier::send_all(&state, &fake).await);
    assert_eq!(fake.take_calls(), []);
    call(&state, RECORD_DELIVER, container(&grant.sign()));
    assert!(carrier::send_all(&state, &fake).await);
    assert_eq!(fake.take_calls(), [report(4)]);
}

async fn until(what: &str, ready: impl FnMut() -> bool) {
    let held = crate::test_support::eventually(crate::bounded::HANG_GUARD, ready).await;
    assert!(held, "{what}");
}

pub(crate) fn call_step(state: &ModuleState) {
    step(state, FleetCall::Recheck).unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catch_up_counts_only_after_everything_was_asked_for_again() {
    let (_scratch, state) = module("fleet-resync");
    set_time(&state, NOW);
    opened(&state).unwrap();
    install(state.store());
    let fake = Fake::default();
    // Nobody is asked while the group isn't known.
    assert!(carrier::send_all(&state, &fake).await);
    assert_eq!(fake.take_calls(), []);

    follow(&state, &key_book());
    call(&state, RECORD_DELIVER, container(&grant(1).sign()));
    let reply = call(&state, RECORDS_CAUGHT_UP, caught_up_now());
    assert_eq!(reply["error"]["code"], "resync_pending");
    assert!(!has_access(&state));

    assert!(carrier::send_all(&state, &fake).await);
    assert_eq!(fake.take_calls()[0], (RESYNC, json!({})));
    assert_eq!(call(&state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    assert!(has_access(&state));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_is_sent_unchanged_until_it_is_taken() {
    let (_scratch, state) = ready("fleet-removal");
    install(state.store());
    call(&state, RECORD_DELIVER, container(&grant(1).sign()));
    let fake = Fake::default();
    assert!(carrier::send_all(&state, &fake).await);
    fake.take_calls();
    state
        .store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    *fake.refuses.lock().unwrap() = Some(REVOKE_SIGN);
    assert!(!carrier::send_all(&state, &fake).await);
    *fake.refuses.lock().unwrap() = None;
    assert!(carrier::send_all(&state, &fake).await);
    let calls = fake.take_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], calls[1]);
    let (method, params) = &calls[0];
    assert_eq!(*method, REVOKE_SIGN);
    assert_eq!(params["record"]["computers"], "fleet");
    assert_eq!(params["record"]["cancels"][0]["grant_id"], json!(id(1)));

    call_step(&state);
    assert!(carrier::send_all(&state, &fake).await);
    let calls = fake.take_calls();
    assert_eq!(calls.len(), 1, "the removal was taken: {calls:?}");
    assert_eq!(calls[0].1["state"], "removed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugin_installed_later_counts_without_anybody_asking() {
    let (_scratch, state) = module("fleet-task");
    opened(&state).unwrap();
    let fake = Arc::new(Fake::default());
    fake.books.lock().unwrap().push(key_book());
    let (stop, stopped) = mpsc::channel(1);
    let task = tokio::spawn({
        let (state, fake) = (Arc::clone(&state), Arc::clone(&fake));
        async move { carrier::run(&state, &*fake, stopped).await }
    });
    let shared = &state.runtime.fleet_guard;
    until("the resync is taken", || {
        shared.in_fleet.load(Ordering::Acquire) && !shared.all_records_wanted()
    })
    .await;
    assert_eq!(call(&state, RECORDS_CAUGHT_UP, caught_up_now()), done());
    let grant = grant_at(1, now_ms() as u64);
    call(&state, RECORD_DELIVER, container(&grant.sign()));
    assert!(!has_access(&state));
    install(state.store());
    until("the plugin can be used", || has_access(&state)).await;
    drop(stop);
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_from_the_page_is_confirmed_with_its_removal_record() {
    let (_scratch, state) = ready("fleet-bus-revoke");
    install(state.store());
    call(&state, RECORD_DELIVER, container(&grant(1).sign()));
    let row =
        plexus_core::permissions::list(state.store(), Some(A), NOW as i64).unwrap()[0].to_wire();
    let event = json!({
        "revoke_id": "revoke-example", "module": "plexus", "grant_id": row["id"],
        "requested_at_ms": 1,
        "fleet": {"scope": "all_computers", "grant_id": row["fleet"]["grant_id"],
                  "row_key": row["fleet"]["row_key"]},
    });
    let apply = || async {
        let revoke = serde_json::from_value(event.clone()).unwrap();
        let confirmation = crate::bus_revokes::apply_revoke(&state, revoke)
            .await
            .unwrap();
        serde_json::to_value(confirmation).unwrap()
    };
    let first = apply().await;
    assert_eq!(first["outcome"], "revoked");
    assert_eq!(first["fleet_revoke"]["id"].as_str().unwrap().len(), 32);
    assert_eq!(first["fleet_revoke"]["digest"].as_str().unwrap().len(), 64);
    assert!(!has_access(&state));
    assert_eq!(apply().await["fleet_revoke"], first["fleet_revoke"]);
}

#[test]
fn health_speaks_up_after_an_hour_and_only_then() {
    let (_scratch, state) = ready("fleet-health");
    install(state.store());
    call(&state, RECORD_DELIVER, container(&grant(1).sign()));
    let notes = |at: u64| {
        set_time(&state, at);
        let mut metrics = json!({});
        read_health(&state, &mut metrics);
        health_notes(&metrics)
    };
    let hour = OVERDUE_MS as u64;
    assert!(notes(NOW + hour).is_empty());
    assert_eq!(
        notes(NOW + hour + 1),
        [
            "your other computers can't see which shared permissions count here, because \
             Connected Devices hasn't passed it on for more than an hour; check that Connected \
             Devices is running"
        ]
    );
    // A person's removal is dated with the real clock.
    state
        .store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    let made_at = state.store().fleet_records_to_sign().unwrap()[0].0 as u64;
    assert_eq!(
        notes(made_at + hour + 1)[0],
        "a permission you removed may still count on your other computers, because Connected \
         Devices hasn't passed the removal on for more than an hour; check that Connected \
         Devices is running"
    );
    assert!(health_notes(&json!({})).is_empty());
}

async fn bind(
    state: &Arc<ModuleState>,
    principal: Principal,
    harness: &str,
    target: RouteTarget,
) -> (Frame, Arc<RouteBindings>) {
    let routes = Arc::new(RouteBindings::new());
    let body = serde_json::to_vec(&ModuleControlRequest::RouteBind {
        route_channel: 17,
        epoch: 3,
        target,
        identity: BindIdentity::new(harness, "session"),
        principal: Some(principal),
        scope: None,
        call_mode: None,
        role_versions: None,
        consumer_capabilities: None,
        admission_facts: None,
    })
    .unwrap();
    let frame = Frame::build(FrameType::Request, wire::control_flags(), 0, 0, 1, body).unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    handle_control_request(frame, &writer, state, &routes)
        .await
        .unwrap();
    let reply = recv_within(replies.recv(), crate::bounded::HANG_GUARD, "route bind").await;
    (reply, routes)
}

fn surface() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: crate::DEFAULT_MODULE_ID.into(),
    }
}

fn reserved(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

async fn ask(state: &Arc<ModuleState>, routes: &Arc<RouteBindings>, body: Value) -> Value {
    let frame = Frame::build(
        FrameType::Request,
        wire::control_flags(),
        17,
        3,
        9,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    handle_frame(frame, &writer, state, routes).await.unwrap();
    let reply = recv_within(replies.recv(), crate::bounded::HANG_GUARD, "reply").await;
    serde_json::from_slice(&reply.body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_connected_devices_brings_records_and_it_can_do_nothing_else() {
    let (_scratch, state) = ready("fleet-admission");
    let (reply, routes) = bind(&state, reserved("callosum"), "callosum-fleet", surface()).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    let held = json!({"method": RECORDS_HELD, "params": {}});
    assert_eq!(
        ask(&state, &routes, held.clone()).await,
        json!({"result": {"containers_b64url": []}})
    );
    for body in [
        json!({"method": "permissions.list"}),
        json!({"method": "plugin_access.revoke", "params": {"agent_id": A, "package": PACKAGE}}),
        json!({"method": "plexus.admin.grant", "params": {}}),
        json!({"name": "invoke", "arguments": {"op": "call"}}),
        json!({"name": "tool.catalog", "arguments": {}}),
        json!([]),
    ] {
        let reply = ask(&state, &routes, body.clone()).await;
        assert_eq!(
            reply["error"]["code"], "caller_not_allowed",
            "{body}: {reply}"
        );
    }
    for principal in [
        Principal::Direct,
        reserved("cingulate"),
        reserved("prefrontal"),
    ] {
        let (_, routes) = bind(&state, principal.clone(), "test", surface()).await;
        let reply = ask(&state, &routes, held.clone()).await;
        assert_eq!(
            reply["error"]["code"], "unknown_method",
            "{principal:?}: {reply}"
        );
    }
    // Without a scope, what it carries for others stays refused.
    let phone = format!("fed-phone:{HERE}");
    for (harness, target) in [
        (phone.as_str(), surface()),
        (
            "callosum-fleet",
            RouteTarget::ToolProvider {
                module_id: crate::DEFAULT_MODULE_ID.into(),
            },
        ),
    ] {
        let (reply, _) = bind(&state, reserved("callosum"), harness, target).await;
        assert_eq!(reply.header.ty, FrameType::Error, "{harness}");
    }
}

/// Everything Connected Devices exchanges with Plexus about a few records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn samples_for_connected_devices_match_the_handlers() {
    let (_scratch, state) = ready("fleet-samples");
    install(state.store());
    let fake = Fake::default();
    let exchange = |method: &'static str, params: Value| {
        let (state, fake) = (Arc::clone(&state), &fake);
        async move {
            let reply = call(&state, method, params.clone());
            assert!(carrier::send_all(&state, fake).await);
            let then: Vec<_> = fake
                .take_calls()
                .into_iter()
                .map(|(method, params)| json!({"method": method, "params": params}))
                .collect();
            json!({"request": {"method": method, "params": params}, "reply": reply,
                   "plexus_then_calls": then})
        }
    };
    let held = |cursor: Option<&Value>, containers: usize| {
        let params = cursor.map_or_else(|| json!({}), |cursor| json!({"cursor": cursor}));
        let limit = PageLimit {
            containers,
            ..HELD_PAGE
        };
        let reply = super::held(&state, &params, limit).unwrap();
        json!({"request": {"method": RECORDS_HELD, "params": params}, "reply": reply})
    };
    let mut recorded = vec![
        ("keybook.json", key_book()),
        ("records-held-empty.json", held(None, 64)),
    ];
    let grant = container(&grant(1).sign());
    let revoke = container(&removal(90, &[1], NOW));
    let stranger = container(&super::tests::grant(2).sign_with(&stranger()));
    for (name, params) in [
        ("record-deliver-grant.json", &grant),
        ("record-deliver-repeat.json", &grant),
        ("record-deliver-revoke.json", &revoke),
        ("record-deliver-unknown-signer.json", &stranger),
    ] {
        recorded.push((name, exchange(RECORD_DELIVER, params.clone()).await));
    }
    recorded.push(("records-held-one-page.json", held(None, 64)));
    let first = held(None, 2);
    let second = held(Some(&first["reply"]["result"]["next_cursor"]), 2);
    assert!(second["reply"]["result"].get("next_cursor").is_none());
    recorded.push(("records-held-page-1.json", first));
    recorded.push(("records-held-page-2.json", second));
    recorded.push((
        "records-caught-up.json",
        exchange(RECORDS_CAUGHT_UP, caught_up_now()).await,
    ));
    crate::test_fixtures::check_captured_samples(
        "fleet-guard-replies-v1",
        "PLEXUS_REGENERATE_FLEET_GUARD_REPLIES",
        recorded,
    );
}
