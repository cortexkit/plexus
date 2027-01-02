//! A "Don't allow" that is said here and counts on all computers.

use super::super::super::fleet_guard::PlaceForDenies;
use super::super::super::target_rules::AddRuleOutcome;
use super::*;
use crate::shared_deny_journal;
use cortexkit_fleet_guard::{CarrierBook, OwnKind};
use std::cell::RefCell;

const OTHER_FLEET: &str = "fleet-other";

/// This computer in a group and caught up with it. Another one may be in it, too.
struct Rig {
    store: Option<PlexusStore>,
    scratch: Scratch,
    /// `None` until Connected Devices has sent one after a start.
    book: RefCell<Option<CarrierBook>>,
}

fn place_in(fleet: &str) -> PlaceForDenies {
    PlaceForDenies {
        fleet_id: fleet.into(),
        machine_id: HERE.into(),
        now_ms: now_ms(),
        new_id: Box::new(crate::fleet_guard::new_record_id),
    }
}

fn place() -> Option<PlaceForDenies> {
    Some(place_in(FLEET))
}

fn may_not_use(holder: RuleHolder, tool: &str) -> NewTargetRule {
    NewTargetRule {
        holder,
        action: tool.into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Deny,
        made_by: RuleOrigin::App,
    }
}

impl Rig {
    /// Started, but in no group yet.
    fn alone() -> Self {
        let (scratch, store) = gmail_store();
        let rig = Self {
            store: Some(store),
            scratch,
            book: RefCell::default(),
        };
        rig.start();
        rig
    }

    fn new() -> Self {
        let rig = Self::alone();
        rig.joins(FLEET);
        rig
    }

    fn store(&self) -> &PlexusStore {
        self.store.as_ref().unwrap()
    }

    fn step(&self, call: FleetCall<'_>, place: Option<PlaceForDenies>) -> FleetStep {
        let book = self.book.borrow();
        let moment = FleetMoment {
            book: book.as_ref(),
            ..FleetMoment::at(now_ms())
        };
        self.store()
            .fleet_step_with_denies(call, moment, place)
            .unwrap()
            .unwrap()
    }

    fn start(&self) {
        let machine_id = Some(HERE);
        *self.book.borrow_mut() = None;
        self.step(FleetCall::Opened { machine_id }, None);
    }

    fn key_book(&self, fleet: Option<&str>) {
        self.take_book(
            Book::new().in_fleet(fleet).read(),
            fleet.map_or_else(place, |fleet| Some(place_in(fleet))),
        );
    }

    fn take_book(&self, book: CarrierBook, place: Option<PlaceForDenies>) {
        *self.book.borrow_mut() = Some(book);
        let machine_id = Some(HERE);
        self.step(FleetCall::KeyBook { machine_id }, place);
    }

    fn caught_up(&self, fleet: &str) {
        let call = FleetCall::CaughtUp {
            through: 1,
            fleet_id: Some(fleet),
        };
        self.step(call, Some(place_in(fleet)));
    }

    fn joins(&self, fleet: &str) {
        self.key_book(Some(fleet));
        self.caught_up(fleet);
    }

    fn deliver(&self, container: &[u8]) {
        self.step(FleetCall::Deliver { container }, None);
    }

    fn add(&self, rule: &NewTargetRule, place: Option<PlaceForDenies>) -> AddRuleOutcome {
        let actor = super::super::super::target_rules::owner_rule_actor(OWNER);
        self.store()
            .add_target_rule_audited(OWNER, CONNECTION, rule, actor, place)
            .unwrap()
    }

    /// The rule stays on this computer. Gives its id.
    fn say_here(&self, rule: &NewTargetRule) -> String {
        match self.add(rule, None) {
            AddRuleOutcome::Applied(id) => id,
            other => panic!("{other:?}"),
        }
    }

    /// "No Fonso may use search", for all computers. Gives the id of the record.
    fn say_search(&self) -> String {
        match self.add(&may_not_use(RuleHolder::AnyLocal, "search"), place()) {
            AddRuleOutcome::Shared {
                row_id,
                added: true,
            } => row_id.split(':').nth(1).unwrap().to_owned(),
            other => panic!("{other:?}"),
        }
    }

    fn block(&self, rule_id: &str, connection: &str, account: &str, to: (&str, Option<&str>)) {
        self.store().sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,
                    address,actions_json,recipient_kind,recipient_value,effect,rule_id,created_at_ms)
                 VALUES (?1,?2,?3,'oauth:google-workspace',?4,'me@example.com',
                    '[\"send_message\"]',?5,?6,'block',?7,1)",
                (OWNER, connection, CEDAR, account, to.0, to.1, rule_id),
            )
        });
    }

    /// Which rule stops the tool for this Fonso.
    fn stops(&self, tool: &str) -> Option<String> {
        refuses(self.store(), &agent(CEDAR), tool, &[])
    }

    fn table(&self) -> Vec<SharedDeny> {
        self.store()
            .sql_for_test(|conn| read_on_conn(conn, Some(GMAIL)))
    }

    fn live_rules(&self) -> Vec<String> {
        let rules = self.store().list_target_rules(OWNER, None).unwrap();
        let blocks = self.store().list_email_rules(OWNER, None).unwrap();
        rules
            .into_iter()
            .map(|rule| rule.rule_id)
            .chain(blocks.into_iter().map(|rule| rule.rule_id))
            .collect()
    }

    /// The records that wait for a signature: id, record, payload.
    fn to_sign(&self) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let own = self.store().fleet_records_to_sign().unwrap();
        own.into_iter()
            .map(|(_, own)| {
                assert_eq!(own.kind, OwnKind::Deny);
                (own.id, own.record, own.payload.unwrap())
            })
            .collect()
    }

    /// The signed form of the one record that waits.
    fn signed(&self) -> Vec<u8> {
        let [(_, record, payload)] = self.to_sign().try_into().unwrap();
        deny_by_computer(&record, &payload)
    }

    fn journal(&self) -> shared_deny_journal::LastWords {
        let path = self.scratch.with_file_name(shared_deny_journal::NAME);
        shared_deny_journal::read(&path).unwrap()
    }

    /// The records that the journal has in force.
    fn recorded(&self) -> Vec<String> {
        let last = self.journal();
        let set = last.into_iter().filter(|(_, set)| set.is_some());
        set.map(|(id, _)| id).collect()
    }

    /// The person's last word about "No Fonso may use search" on this computer alone.
    fn recorded_here(&self) -> Option<bool> {
        let path = self
            .scratch
            .with_file_name(crate::restriction_journal::NAME);
        let last = crate::restriction_journal::LastWords::read(&path).unwrap();
        last.deny_rules.values().next().map(Option::is_some)
    }

    fn origins(&self) -> i64 {
        self.store().sql_for_test(|conn| {
            conn.query_row("SELECT count(*) FROM fleet_deny_origins", [], |row| {
                row.get(0)
            })
        })
    }

    fn audited(&self, reason: &str) -> i64 {
        self.store().sql_for_test(|conn| {
            conn.query_row(
                "SELECT count(*) FROM audit_journal WHERE reason_code=?1 AND actor='plexus'",
                [reason],
                |row| row.get(0),
            )
        })
    }

    /// A copy of the database as a backup has it, without the files beside it.
    fn backup(&mut self) -> Vec<u8> {
        drop(self.store.take());
        let copy = std::fs::read(&*self.scratch).unwrap();
        self.open();
        copy
    }

    fn restore(&mut self, copy: &[u8]) {
        drop(self.store.take());
        for end in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", self.scratch.to_string_lossy()));
        }
        std::fs::write(&*self.scratch, copy).unwrap();
        self.open();
    }

    fn open(&mut self) {
        let descriptor = plexus_store_descriptor(self.scratch.to_string_lossy());
        self.store = Some(PlexusStore::open(&descriptor).unwrap());
    }
}

/// Catches a "no" that is only said to others, one that leaves the rule of this computer behind,
/// and one that ends the rule before the shared one counts.
#[test]
fn a_no_counts_everywhere_from_the_write_that_saves_it() {
    let rig = Rig::new();
    // The rule may only go while the shared one is there already.
    rig.store().sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TEMP TRIGGER never_neither BEFORE UPDATE OF revoked_at_ms ON main.target_rules
             WHEN NEW.revoked_at_ms IS NOT NULL AND NOT EXISTS (SELECT 1 FROM fleet_denies)
             BEGIN SELECT RAISE(ABORT, 'nothing forbids it now'); END;",
        )
    });
    let mut deny_id = String::new();
    let calls = rig
        .store()
        .count_store_calls_for_test(|| deny_id = rig.say_search());
    assert_eq!(calls, 1, "one transaction");
    assert_eq!(rig.stops("search"), Some(format!("fleet-deny:{deny_id}")));
    assert!(rig.live_rules().is_empty());
    assert_eq!(rig.audited("became_shared"), 1);
    assert_eq!(rig.recorded(), [deny_id.as_str()]);
    assert_eq!(rig.recorded_here(), Some(false));

    let [(id, record, payload)] = rig.to_sign().try_into().unwrap();
    assert_eq!(id, deny_id);
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_eq!(record["fleet_id"], FLEET);
    assert_eq!(record["computers"], "fleet");
    let payload: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        payload["rows"],
        json!([{"holder": {"kind": "every_agent"},
                "subject": {"kind": "package", "id": GMAIL},
                "actions": [{"id": "tool:search", "label": "Use “Search”"}]}])
    );
}

/// Catches a "no" that is refused or lost because sharing it went wrong.
#[test]
fn a_no_stays_on_this_computer_when_a_step_of_the_guard_fails() {
    let rig = Rig::new();
    let rule = may_not_use(RuleHolder::AnyLocal, "search");
    // Whichever write fails: the table, or the end of the rule after it.
    for (name, on) in [
        ("table", "INSERT ON main.fleet_denies"),
        ("rule", "UPDATE OF revoked_at_ms ON main.target_rules"),
    ] {
        rig.store().sql_for_test(|conn| {
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER broken BEFORE {on}
                 BEGIN SELECT RAISE(ABORT, 'broken'); END;"
            ))
        });
        let id = match rig.add(&rule, place()) {
            AddRuleOutcome::Applied(id) | AddRuleOutcome::Unchanged(id) => id,
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(rig.stops("search"), Some(id), "{name}");
        assert_eq!(rig.recorded_here(), Some(true), "{name}");
        assert!(rig.to_sign().is_empty(), "{name}");
        rig.store()
            .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER broken"));
    }
    // The next run takes it.
    rig.caught_up(FLEET);
    assert_eq!(rig.table().len(), 1);
    assert!(rig.live_rules().is_empty());
}

/// Catches a "no" that the guard refuses and that is therefore not saved at all.
#[test]
fn a_no_that_the_guard_refuses_stays_on_this_computer() {
    let rig = Rig::new();
    let long = "x".repeat(200);
    let id = match rig.add(&may_not_use(agent(CEDAR), &long), place()) {
        AddRuleOutcome::Applied(id) => id,
        other => panic!("{other:?}"),
    };
    assert_eq!(rig.stops(&long), Some(id.clone()));
    // It keeps no other one from being shared.
    rig.say_search();
    assert_eq!(rig.live_rules(), [id]);
}

/// Catches sharing with a group that isn't this computer's, and sharing during a pause, when a
/// copy may still be on its way.
#[test]
fn a_no_stays_here_without_the_group_and_while_this_computer_catches_up() {
    let here = |rig: &Rig, place| {
        let rule = may_not_use(RuleHolder::AnyLocal, "search");
        assert!(matches!(
            rig.add(&rule, place),
            AddRuleOutcome::Applied(_) | AddRuleOutcome::Unchanged(_)
        ));
        assert!(rig.table().is_empty());
        assert_eq!(rig.live_rules().len(), 1);
    };
    let rig = Rig::alone();
    here(&rig, place());
    rig.key_book(Some(FLEET));
    here(&rig, place());
    here(&rig, Some(place_in(OTHER_FLEET)));
    rig.step(
        FleetCall::CaughtUp {
            through: 1,
            fleet_id: Some(FLEET),
        },
        None,
    );
    here(&rig, None);
    here(&rig, Some(place_in(OTHER_FLEET)));
}

/// Catches a "no" from before the second computer that never reaches it, and one that is said
/// again at each step.
#[test]
fn a_no_from_before_the_group_is_shared_once_the_group_is_known() {
    let rig = Rig::alone();
    let old = rig.say_here(&may_not_use(agent(CEDAR), "search"));
    rig.key_book(Some(FLEET));
    assert_eq!(rig.stops("search"), Some(old));
    rig.caught_up(FLEET);
    let [(id, _, _)] = rig.to_sign().try_into().unwrap();
    assert_eq!(rig.stops("search"), Some(format!("fleet-deny:{id}")));
    assert!(rig.live_rules().is_empty());
    rig.joins(FLEET);
    assert_eq!(rig.to_sign().len(), 1);
    assert_eq!(rig.table().len(), 1);

    // A key book is enough when this computer has caught up before.
    rig.say_here(&may_not_use(RuleHolder::AnyLocal, "*"));
    rig.key_book(Some(FLEET));
    assert_eq!(rig.to_sign().len(), 2);
    assert!(rig.live_rules().is_empty());
}

/// Catches a kind of rule that is shared with a wrong meaning, or that has to stay and doesn't.
#[test]
fn each_kind_of_no_is_shared_as_what_it_says_or_stays() {
    let rig = Rig::new();
    let paired = RuleHolder::Paired {
        caller: crate::federated::card::CallerIdentity {
            peer_fingerprint: "fp".into(),
            pairing_id: "pair".into(),
            peer_class: "computer".into(),
            claim_kind: "agent".into(),
            canonical_claim_identity: r#"{"agent_id":"agent_cedar"}"#.into(),
        },
        selector: "exact_claim".into(),
    };
    let at_a_site = |holder| NewTargetRule {
        target: RuleTarget::Target {
            kind: TargetKind::WebHost,
            scope: TargetScope::Domain,
            value: "example.com".into(),
        },
        ..may_not_use(holder, OPEN)
    };
    let mut stay = vec![
        rig.say_here(&may_not_use(RuleHolder::Module, "search")),
        rig.say_here(&at_a_site(agent(CEDAR))),
        rig.say_here(&at_a_site(paired)),
    ];
    rig.store()
        .insert_connection(OWNER, "by-hand", "mock", "active", &json!({}))
        .unwrap();
    let by_hand =
        rig.store()
            .add_target_rule(OWNER, "by-hand", &may_not_use(agent(CEDAR), "search"));
    let AddRuleOutcome::Applied(by_hand) = by_hand.unwrap() else {
        panic!("a new rule");
    };
    stay.push(by_hand);
    let allow = NewTargetRule {
        effect: RuleEffect::Allow,
        ..may_not_use(agent(BIRCH), "search")
    };
    stay.push(rig.say_here(&allow));
    for (id, connection, to) in [
        (
            "plxe_umlaut",
            CONNECTION,
            ("exact", Some("jörg@example.org")),
        ),
        (
            "plxe_number",
            CONNECTION,
            ("exact", Some("anna@[192.0.2.1]")),
        ),
        ("plxe_by_hand", "by-hand", ("anyone", None)),
    ] {
        rig.block(id, connection, "account", to);
        stay.push(id.into());
    }

    rig.say_here(&may_not_use(agent(CEDAR), "search"));
    rig.say_here(&may_not_use(RuleHolder::AnyLocal, "*"));
    rig.block(
        "plxe_1",
        CONNECTION,
        "account",
        ("exact", Some("press@example.com")),
    );
    rig.block(
        "plxe_2",
        CONNECTION,
        "account",
        ("domain", Some("example.net")),
    );
    rig.block("plxe_3", CONNECTION, "account", ("anyone", None));
    rig.caught_up(FLEET);

    let mut live = rig.live_rules();
    live.sort();
    stay.sort();
    assert_eq!(live, stay);
    let mut rows: Vec<Value> = rig
        .to_sign()
        .iter()
        .map(|(_, _, payload)| {
            let payload: Value = serde_json::from_slice(payload).unwrap();
            assert_eq!(payload["rows"].as_array().unwrap().len(), 1);
            let mut row = payload["rows"][0].clone();
            assert_eq!(
                row.as_object_mut().unwrap().remove("subject"),
                Some(json!({"kind": "package", "id": GMAIL}))
            );
            row
        })
        .collect();
    let cedar = json!({"kind": "agent", "agent_id": CEDAR});
    let send = json!([{"id": "email.send", "label": "Send email"}]);
    let mut expected = vec![
        json!({"holder": cedar, "actions": [{"id": "tool:search", "label": "Use “Search”"}]}),
        json!({"holder": {"kind": "every_agent"}}),
        json!({"holder": cedar, "actions": send}),
        json!({"holder": cedar, "actions": send, "resource": {
            "kind": "email", "key": "exact:press@example.com", "label": "press@example.com"}}),
        json!({"holder": cedar, "actions": send, "resource": {
            "kind": "email", "key": "domain:example.net", "label": "anyone at example.net"}}),
    ];
    rows.sort_by_key(Value::to_string);
    expected.sort_by_key(Value::to_string);
    assert_eq!(rows, expected);
}

/// Catches a second record for the same "no", which the person would have to take back twice.
#[test]
fn the_same_no_has_one_record() {
    let rig = Rig::new();
    let shared = rig.say_search();
    let again = rig.add(&may_not_use(RuleHolder::AnyLocal, "search"), place());
    let AddRuleOutcome::Shared {
        row_id,
        added: false,
    } = again
    else {
        panic!("{again:?}");
    };
    assert!(row_id.starts_with(&format!("fleet-deny:{shared}:")));
    // Two accounts of one plugin become one, because it's about the plugin.
    let everyone = ("anyone", None);
    rig.block("plxe_1", CONNECTION, "account", everyone);
    rig.block("plxe_2", CONNECTION, "another", everyone);
    rig.caught_up(FLEET);
    assert_eq!(rig.to_sign().len(), 2);
    assert!(rig.live_rules().is_empty());

    // One from another computer counts as well, but not one for some computers only.
    let row = |tool: &str| {
        let action = format!("tool:{tool}");
        vec![may_not(None, GMAIL, (&action, "Whatever"), None)]
    };
    let listed = cortexkit_fleet_guard::cortexkit_fleet_records::Computers::Listed(vec![
        HERE.into(),
        ELSEWHERE.into(),
    ]);
    rig.deliver(&deny(1, row("other"), now() - 1_000));
    rig.deliver(&deny_on(2, row("third"), now() - 1_000, listed));
    let other = rig.add(&may_not_use(RuleHolder::AnyLocal, "other"), place());
    assert!(matches!(other, AddRuleOutcome::Shared { added: false, .. }));
    let third = rig.add(&may_not_use(RuleHolder::AnyLocal, "third"), place());
    assert!(matches!(third, AddRuleOutcome::Shared { added: true, .. }));
}

/// Catches a "no" that the person can't get rid of, here or after the next restore.
#[test]
fn a_lift_from_a_phone_ends_it_and_the_journal_follows() {
    let rig = Rig::new();
    let shared = rig.say_search();
    let signed = rig.signed();
    let record_id = shared.as_str();
    rig.step(FleetCall::Signed { record_id }, None);
    assert!(rig.to_sign().is_empty());
    assert!(rig.stops("search").is_some(), "it counts while it's away");
    rig.deliver(&signed);
    assert!(rig.stops("search").is_some());
    assert_eq!(rig.recorded(), [shared.as_str()]);
    assert_eq!(rig.origins(), 1);

    rig.deliver(&lift(1, &signed, now()));
    assert_eq!(rig.stops("search"), None);
    assert!(rig.table().is_empty());
    assert!(rig.recorded().is_empty());
    assert_eq!(rig.origins(), 0);
    // Nothing on this computer says it again.
    rig.joins(FLEET);
    assert!(rig.table().is_empty());

    // The person can, as a new record.
    assert_ne!(rig.say_search(), shared);
}

/// Catches a page that was read before the rule was shared and tells the person that it's gone.
#[test]
fn the_rule_behind_a_shared_no_can_only_be_lifted() {
    use crate::permissions::{apply_durable_revoke, revoke_with_plugin_changes};
    use crate::permissions::{DurableRevokeOutcome, RevokeOutcome};

    let rig = Rig::alone();
    rig.start();
    let rule = rig.say_here(&may_not_use(RuleHolder::AnyLocal, "search"));
    assert!(!rig.store().needs_lift(&rule).unwrap());
    rig.joins(FLEET);
    let revoke = || revoke_with_plugin_changes(rig.store(), "direct", &rule, now_ms(), |_, _| {});
    assert_eq!(revoke().unwrap(), RevokeOutcome::LiftRequired);
    assert_eq!(
        apply_durable_revoke(rig.store(), &rule, now_ms(), now_ms(), true, |_, _| {}).unwrap(),
        DurableRevokeOutcome::LiftRequired
    );
    assert!(rig.stops("search").is_some());

    // On its own again, it can be taken back like any rule of this computer.
    rig.key_book(None);
    assert_eq!(revoke().unwrap(), RevokeOutcome::RuleRevoked);
    assert_eq!(rig.stops("search"), None);
}

/// Catches a restored store that allows for a while what the person forbade, and one whose "no"
/// is lost because no other computer has it.
#[test]
fn a_restored_store_forbids_at_once_what_nobody_delivers_and_says_it_again() {
    let mut rig = Rig::new();
    let copy = rig.backup();
    rig.start();
    rig.joins(FLEET);
    let lost = rig.say_search();
    rig.restore(&copy);
    assert_eq!(rig.stops("search"), Some(format!("fleet-deny:{lost}")));
    assert!(rig.table()[0].restored);
    // Steps before the catch-up leave it alone, and nothing is said during the pause.
    rig.start();
    rig.key_book(Some(FLEET));
    assert_eq!(rig.stops("search"), Some(format!("fleet-deny:{lost}")));
    assert!(rig.to_sign().is_empty());

    rig.caught_up(FLEET);
    let [(new, _, _)] = rig.to_sign().try_into().unwrap();
    assert_ne!(new, lost);
    assert_eq!(rig.stops("search"), Some(format!("fleet-deny:{new}")));
    assert_eq!(rig.recorded(), [new.as_str()]);
    let table = rig.table();
    assert_eq!((table.len(), table[0].restored), (1, false));
    rig.caught_up(FLEET);
    assert_eq!(rig.to_sign().len(), 1);
}

/// Catches a "no" that is said twice after a restore, and one that comes back after its lift.
#[test]
fn a_restored_store_lets_the_delivered_records_decide() {
    let mut rig = Rig::alone();
    let old = rig.say_here(&may_not_use(RuleHolder::AnyLocal, "search"));
    let copy = rig.backup();
    rig.start();
    rig.joins(FLEET);
    let shared = rig.table()[0].deny_id.clone();
    let signed = rig.signed();

    // The store has the rule of this computer again, although it became the shared one.
    rig.restore(&copy);
    assert!(rig.stops("search").is_some());
    rig.start();
    rig.key_book(Some(FLEET));
    rig.deliver(&signed);
    let table = rig.table();
    assert_eq!((table.len(), table[0].restored), (1, false));
    rig.caught_up(FLEET);
    assert!(rig.to_sign().is_empty(), "nobody says it a second time");
    assert_eq!(rig.table()[0].deny_id, shared);
    assert_eq!(rig.live_rules(), [old.as_str()]);

    // After the lift the old rule still counts here, but nobody shares it again.
    rig.deliver(&lift(1, &signed, now()));
    rig.caught_up(FLEET);
    assert!(rig.table().is_empty());
    rig.restore(&copy);
    assert!(rig.table().is_empty(), "the journal says that it ended");
    rig.start();
    rig.joins(FLEET);
    assert!(rig.table().is_empty());
    assert_eq!(rig.live_rules(), [old]);
}

/// Catches a restored "no" that is said again although one of the person's devices has lifted
/// it: the lift can be here before the record that it names.
#[test]
fn a_lift_alone_ends_a_restored_no() {
    let mut rig = Rig::new();
    let copy = rig.backup();
    rig.start();
    rig.joins(FLEET);
    rig.say_search();
    let signed = rig.signed();
    rig.restore(&copy);
    rig.start();
    rig.key_book(Some(FLEET));
    assert_eq!(rig.table().len(), 1);
    // Nobody can check this one, so it decides nothing.
    let mut unchecked: Value = serde_json::from_slice(&lift(1, &signed, now())).unwrap();
    unchecked["signer"]["fingerprint"] = json!("f".repeat(64));
    rig.deliver(&crate::jcs::canonicalize(&unchecked).unwrap());
    assert_eq!(rig.table().len(), 1);

    rig.deliver(&lift(2, &signed, now()));
    assert!(rig.table().is_empty());
    rig.caught_up(FLEET);
    assert!(rig.to_sign().is_empty());
    assert_eq!(rig.stops("search"), None);
}

/// Catches a store that a version without the journal wrote.
#[test]
fn a_no_that_the_journal_never_heard_of_is_recorded_at_the_start() {
    let mut rig = Rig::new();
    let shared = rig.say_search();
    drop(rig.store.take());
    let path = rig.scratch.with_file_name(shared_deny_journal::NAME);
    std::fs::write(&path, "").unwrap();
    rig.open();
    assert_eq!(rig.recorded(), [shared.as_str()]);
}

/// Catches a "no" that ends because the computers were separated.
#[test]
fn a_no_said_here_counts_on_its_own_again_when_the_group_is_gone() {
    let rig = Rig::alone();
    let first = rig.say_here(&may_not_use(RuleHolder::AnyLocal, "search"));
    let one = ("exact", Some("press@example.com"));
    rig.block("plxe_1", CONNECTION, "account", one);
    rig.block("plxe_2", CONNECTION, "another", one);
    rig.joins(FLEET);
    // Said on another computer, so it ends with the group.
    let row = may_not(None, GMAIL, ("tool:open_page", "Use open_page"), None);
    rig.deliver(&deny(1, vec![row], now()));
    assert!(rig.live_rules().is_empty());
    assert_eq!(rig.table().len(), 3);

    // A key book that doesn't name the group changes nothing.
    let mut silent = Book::new();
    silent.0.as_object_mut().unwrap().remove("fleet_id");
    rig.take_book(silent.read_after(Some(FLEET)), place());
    assert_eq!(rig.table().len(), 3);

    rig.key_book(None);
    assert!(rig.table().is_empty());
    assert_eq!(rig.live_rules(), [first.as_str(), "plxe_1", "plxe_2"]);
    assert_eq!(rig.stops("search"), Some(first));
    assert_eq!(rig.stops(OPEN), None);
    assert_eq!(
        refuses_email(rig.store(), Some(CEDAR), &["press@example.com"]),
        Some("plxe_1".into())
    );
    assert_eq!(rig.audited("group_left"), 3);
    assert_eq!(rig.recorded_here(), Some(true));
    assert!(rig.recorded().is_empty());
    assert_eq!(rig.origins(), 0);
}

/// Catches a second row after the person said the same again, and an error where the connection
/// is gone: a step that fails would keep the old group's records for good.
#[test]
fn only_what_is_missing_comes_back_when_the_group_is_gone() {
    let rig = Rig::new();
    rig.say_search();
    rig.block("plxe_1", CONNECTION, "account", ("anyone", None));
    rig.caught_up(FLEET);
    let same = rig.say_here(&may_not_use(RuleHolder::AnyLocal, "search"));
    // What the end of a connection does to its rules.
    rig.store()
        .sql_for_test(|conn| conn.execute("DELETE FROM email_rules", []));
    rig.key_book(None);
    assert_eq!(rig.live_rules(), [same]);
    assert!(rig.table().is_empty());
}

/// Catches two records, or a rule beside the record, after a computer comes back.
#[test]
fn the_same_group_again_brings_the_same_record() {
    let rig = Rig::new();
    let shared = rig.say_search();
    rig.key_book(None);
    assert_eq!(rig.live_rules().len(), 1);
    rig.key_book(Some(FLEET));
    assert!(rig.stops("search").is_some(), "also while it catches up");
    rig.caught_up(FLEET);
    let [(id, _, _)] = rig.to_sign().try_into().unwrap();
    assert_eq!(id, shared);
    assert_eq!(rig.table().len(), 1);
    assert!(rig.live_rules().is_empty());
    // And it could come back once more.
    assert_eq!(rig.origins(), 1);
    assert_eq!(rig.recorded(), [shared.as_str()]);
}

/// Catches a "no" that doesn't move to the new group, or that is there twice.
#[test]
fn another_group_gets_a_record_of_its_own() {
    let rig = Rig::new();
    let first = rig.say_search();
    rig.key_book(Some(OTHER_FLEET));
    assert!(rig.table().is_empty());
    assert_eq!(rig.live_rules().len(), 1);
    rig.caught_up(OTHER_FLEET);
    let [(second, record, _)] = rig.to_sign().try_into().unwrap();
    assert_ne!(second, first);
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_eq!(record["fleet_id"], OTHER_FLEET);
    assert_eq!(rig.table().len(), 1);
    assert!(rig.live_rules().is_empty());

    rig.joins(FLEET);
    let table = rig.table();
    assert_eq!((table.len(), &table[0].deny_id), (1, &first));
    assert!(rig.live_rules().is_empty());
}

fn move_foreign_deny(through_no_group: bool) {
    let rig = Rig::new();
    let allow = NewTargetRule {
        holder: agent(CEDAR),
        action: "search".into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    };
    let allow_id = rig.say_here(&allow);
    let deny = deny(
        1,
        vec![may_not(
            Some(CEDAR),
            GMAIL,
            ("tool:search", "Use search"),
            None,
        )],
        now() - 2_000,
    );
    rig.deliver(&deny);
    assert_eq!(rig.stops("search"), no(1));
    if through_no_group {
        rig.key_book(None);
        assert!(
            rig.table().is_empty(),
            "the departure note doesn't count at null"
        );
    }

    rig.key_book(Some(OTHER_FLEET));
    assert_eq!(
        rig.stops("search"),
        no(1),
        "the foreign refusal survives even without the capability"
    );
    assert!(rig.table()[0].restored);
    assert_eq!(rig.live_rules(), [allow_id]);
    assert_eq!(rig.recorded(), [id(1)]);
    assert!(
        rig.to_sign().is_empty(),
        "wait until catch-up to share it again"
    );

    rig.caught_up(OTHER_FLEET);
    let [(fresh, record, _)] = rig.to_sign().try_into().unwrap();
    assert_ne!(fresh, id(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&record).unwrap()["fleet_id"],
        OTHER_FLEET
    );
    assert_eq!(rig.stops("search"), Some(format!("fleet-deny:{fresh}")));
    assert_eq!(
        rig.recorded(),
        [fresh],
        "the journal keeps the replacement, not the old record"
    );
}

#[test]
fn a_foreign_deny_wins_over_a_local_allow_after_a_direct_move() {
    move_foreign_deny(false);
}

#[test]
fn a_foreign_deny_wins_over_a_local_allow_after_a_gap() {
    move_foreign_deny(true);
}

#[test]
fn a_local_origin_for_one_row_does_not_lose_the_other_refusals() {
    let rig = Rig::new();
    let container = deny(
        1,
        vec![
            may_not(None, GMAIL, ("tool:search", "Use search"), None),
            may_not(Some(CEDAR), GMAIL, ("tool:open_page", "Open page"), None),
        ],
        now() - 2_000,
    );
    rig.deliver(&container);
    rig.add(&may_not_use(RuleHolder::AnyLocal, "search"), place());
    assert_eq!(rig.origins(), 1);
    rig.key_book(Some(OTHER_FLEET));
    assert_eq!(
        rig.live_rules().len(),
        1,
        "the local origin is brought back"
    );
    assert_eq!(
        rig.stops(OPEN),
        no(1),
        "the other refusal does not depend on that origin"
    );
}

/// Catches a "no" that the person took back and that leaving the group brings up again.
#[test]
fn a_lifted_no_does_not_come_back_when_the_group_is_gone() {
    let rig = Rig::new();
    rig.say_search();
    rig.deliver(&lift(1, &rig.signed(), now()));
    assert_eq!(rig.origins(), 0);
    rig.key_book(None);
    assert!(rig.live_rules().is_empty());
    assert_eq!(rig.stops("search"), None);
}

/// Catches a history that misses a rule a person made, says it twice, or names the wrong computers.
#[test]
fn the_history_hears_about_each_new_rule_with_its_row() {
    use crate::storage::history_reports::{PressBy, ReportKind, RuleNames};
    let rig = Rig::new();
    let names = RuleNames {
        agents: BTreeMap::from([("agent_a".into(), "Cedar".into())]),
        ..RuleNames::default()
    };
    let press = |rule: &NewTargetRule, place| {
        let actor = super::super::super::target_rules::owner_rule_actor(OWNER);
        let history = Some((PressBy::command(false), &names));
        let outcome = rig
            .store()
            .add_target_rule_with_history(OWNER, CONNECTION, rule, actor, place, history)
            .unwrap();
        let kind = ReportKind::Given;
        let pending = rig.store().first_history_report(kind, now_ms()).unwrap();
        let report = pending.map(|pending| {
            let id = &pending.id;
            rig.store().finish_history_report(kind, id).unwrap();
            serde_json::from_str::<Value>(&pending.body).unwrap()
        });
        (outcome, report)
    };

    let shared = may_not_use(RuleHolder::Agent("agent_a".into()), "search");
    let (AddRuleOutcome::Shared { row_id, .. }, Some(report)) = press(&shared, place()) else {
        panic!("a shared rule is reported");
    };
    assert_eq!(report["scope"], "all_computers");
    assert_eq!(report["pressed"], "rule_added");
    assert_eq!(report["rows"].as_array().unwrap().len(), 1);
    assert_eq!(report["rows"][0]["id"], row_id);
    assert_eq!(report["rows"][0]["effect"], "deny");
    assert_eq!(report["rows"][0]["holder"]["label"], "Cedar");
    assert_eq!(press(&shared, place()).1, None, "it was there already");

    let here = may_not_use(RuleHolder::AnyLocal, "other");
    let (AddRuleOutcome::Applied(id), Some(report)) = press(&here, None) else {
        panic!("a rule of this computer is reported");
    };
    assert_eq!(report["scope"], "this_computer");
    assert_eq!(report["rows"][0]["id"], id);
    assert_eq!(press(&here, None).1, None, "it was there already");

    let allow = NewTargetRule {
        effect: RuleEffect::Allow,
        ..may_not_use(RuleHolder::Agent("agent_a".into()), "third")
    };
    let (AddRuleOutcome::Applied(id), Some(report)) = press(&allow, place()) else {
        panic!("a permission is reported");
    };
    assert_eq!(report["rows"][0]["id"], id);
    assert!(report["rows"][0].get("effect").is_none());
    assert_eq!(report["rows"][0]["holder"]["label"], "Cedar");
}
