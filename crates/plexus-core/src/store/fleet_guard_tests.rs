use super::samples::*;
use super::*;
use crate::manifest::ingest_value;
use crate::storage::catalog_plugins::{
    InstallPicks, PluginAccessState, PluginCapability, PluginPackageAccess, ReviewedPlugin,
};
use crate::storage::history_reports::ReportKind;
use crate::test_scratch::Scratch;
use cortexkit_fleet_guard::cortexkit_fleet_records::{Computers, Revoke};
use serde_json::json;

#[path = "fleet_guard/unsent_tests.rs"]
mod unsent;

const PACKAGE: &str = "@example/plugin-notes";
const CONNECTION: &str = "plugin-example__notes";
const A: &str = "agent_a";
const B: &str = "agent_b";

/// A computer in a group, with the phone of its owner in the key book.
struct Rig {
    store: Option<PlexusStore>,
    path: Scratch,
    /// `None` until Connected Devices has sent one.
    book: Option<CarrierBook>,
    /// What the person's setting says about a tap.
    tap: Tap,
}

/// One version of the plugin. The scopes are what it asks for.
fn plugin(version: &str, scopes: &[&str]) -> ReviewedPlugin {
    plugin_named(PACKAGE, "example__notes", version, scopes)
}

fn plugin_named(package: &str, key: &str, version: &str, scopes: &[&str]) -> ReviewedPlugin {
    ReviewedPlugin {
        package: package.into(),
        version: version.into(),
        manifest_sha256: format!("manifest-{version}"),
        archive_sha256: format!("archive-{version}"),
        key_provider: None,
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        manifest: ingest_value(json!({
            "schema_version": 1, "key": key, "name": "Notes",
            "description": format!("Notes {version}"),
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

fn digest_of(plugin: &ReviewedPlugin) -> String {
    crate::fleet_guard::reach_digest(&plugin.manifest.manifest, None, &plugin.scopes).unwrap()
}

/// "Fonso A may use the plugin" as the person signed it for version 1.
fn grant_for(number: u64, agent: &str) -> GrantSpec {
    let digest = digest_of(&plugin("1", &["notes.read", "notes.write"]));
    GrantSpec::new(
        number,
        vec![may_use(agent, PACKAGE, &digest)],
        now() - 60_000 + number,
    )
}

fn now() -> u64 {
    now_ms() as u64
}

#[test]
fn fleet_record_access_is_listed_but_not_usable_before_the_first_book() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.store()
        .grant_catalog_plugin_access(B, PACKAGE, "manifest-1", "person")
        .unwrap();
    let before = rig.agent_grants(A);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].1, "fleet_record");

    let opened = rig.restart();
    assert!(opened.awaits_book && opened.pair_changes.is_empty());
    assert!(rig.has_access(A));
    assert_eq!(rig.agent_grants(A), before);

    let access = |rig: &Rig, agent: &str| {
        rig.store()
            .catalog_plugin_call_access(CONNECTION, Some(agent), true)
            .unwrap()
    };
    assert_eq!(
        access(&rig, A),
        (Some(PluginAccessState::None), Some("Notes".into()))
    );
    assert_eq!(access(&rig, B), (Some(PluginAccessState::Granted), None));
    let connection = rig
        .store()
        .connection("direct", CONNECTION)
        .unwrap()
        .unwrap();
    let grants = rig
        .store()
        .scoped_invoke_grant_rows(&connection, "reserved:basal", Some(A))
        .unwrap();
    assert!(grants.iter().all(|row| row.agent_id.is_none()));

    assert!(!rig.take_book(&Book::new()).awaits_book);
    assert_eq!(access(&rig, A), (Some(PluginAccessState::Granted), None));
    assert_eq!(rig.agent_grants(A), before);
}

fn open(path: &Path) -> PlexusStore {
    crate::test_scratch::open_store(&plexus_store_descriptor(path.to_string_lossy())).unwrap()
}

fn said(answers: &[Answer]) -> Vec<String> {
    answers
        .iter()
        .map(|answer| {
            let state = serde_json::to_value(answer.state).unwrap();
            let number = u64::from_str_radix(&answer.record_id[16..], 16).unwrap();
            let reason = answer.reason.as_deref().unwrap_or("-");
            format!("{number} {} {reason}", state.as_str().unwrap())
        })
        .collect()
}

impl Rig {
    /// Started, in a group and caught up, without a plugin.
    fn new() -> Self {
        let path = Scratch::database("fleet-guard");
        let mut rig = Self {
            store: Some(open(&path)),
            path,
            book: None,
            tap: Tap::Unknown,
        };
        rig.start();
        rig.take_book(&Book::new());
        rig.caught_up();
        rig
    }

    fn with_plugin() -> Self {
        let rig = Self::new();
        rig.install(plugin("1", &["notes.read", "notes.write"]), &[]);
        rig
    }

    fn store(&self) -> &PlexusStore {
        self.store.as_ref().unwrap()
    }

    fn try_step(&self, call: FleetCall<'_>) -> Result<FleetStep, Refusal> {
        let moment = FleetMoment {
            book: self.book.as_ref(),
            tap: self.tap,
            now_ms: now_ms(),
            sign_ins: &[],
        };
        self.store().fleet_step(call, moment).unwrap()
    }

    fn take_book(&mut self, book: &Book) -> FleetStep {
        let last_fleet = self.book.take();
        let last_fleet = last_fleet.as_ref().and_then(CarrierBook::fleet_id);
        self.book = Some(book.read_after(last_fleet));
        self.step(FleetCall::KeyBook {
            machine_id: Some(HERE),
        })
    }

    fn step(&self, call: FleetCall<'_>) -> FleetStep {
        self.try_step(call).unwrap()
    }

    fn start(&self) -> FleetStep {
        self.step(FleetCall::Opened {
            machine_id: Some(HERE),
        })
    }

    /// Ends the process and starts it again, before Connected Devices is there.
    fn restart(&mut self) -> FleetStep {
        self.book = None;
        drop(self.store.take());
        self.store = Some(open(&self.path));
        self.start()
    }

    fn caught_up(&self) -> FleetStep {
        self.step(FleetCall::CaughtUp {
            through: 1,
            fleet_id: Some(FLEET),
        })
    }

    fn deliver(&self, container: &[u8]) -> FleetStep {
        self.step(FleetCall::Deliver { container })
    }

    fn install(&self, plugin: ReviewedPlugin, picks: &[&str]) {
        let version = plugin.version.clone();
        let package = plugin.package.clone();
        let installed = self.store().catalog_plugin_installs().unwrap();
        let others = installed
            .iter()
            .map(|install| install.package.as_str())
            .filter(|name| *name != package)
            .collect();
        let access = PluginPackageAccess {
            capability: PluginCapability {
                tag: format!("plugin:{package}"),
                title: "Notes".into(),
                summary: "Keeps notes.".into(),
                guide: "Guide".into(),
            },
            tool_names: BTreeSet::new(),
            picks: (!picks.is_empty()).then(|| InstallPicks {
                review_id: version.clone(),
                agent_ids: picks.iter().map(|agent| (*agent).to_owned()).collect(),
            }),
        };
        self.store()
            .apply_catalog_plugins_with_access(
                &version,
                &[plugin],
                &others,
                &BTreeMap::from([(package, access)]),
            )
            .unwrap();
    }

    fn uninstall(&self) {
        self.store()
            .apply_catalog_plugins("none", &[], &BTreeSet::new())
            .unwrap();
    }

    fn has_access(&self, agent: &str) -> bool {
        self.may_use(agent, PACKAGE)
    }

    fn may_use(&self, agent: &str, package: &str) -> bool {
        self.store()
            .catalog_plugin_access_state(agent, package)
            .unwrap()
            == PluginAccessState::Granted
    }

    fn agent_grants(&self, agent: &str) -> Vec<(String, String)> {
        self.store().sql_for_test(|conn| {
            let mut query = conn.prepare(
                "SELECT g.grant_id, s.source_kind FROM grants g
                 JOIN plugin_grant_sources s USING (grant_id)
                 WHERE g.connection_id=?1 AND g.agent_id=?2 ORDER BY g.grant_id",
            )?;
            let rows =
                query.query_map((CONNECTION, agent), |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        })
    }

    fn mark_path(&self) -> PathBuf {
        self.path.with_file_name(MARK_FILE)
    }

    fn removals(&self) -> Vec<Revoke> {
        self.store()
            .fleet_records_to_sign()
            .unwrap()
            .into_iter()
            .map(|(_, removal)| match Record::decode(&removal.record) {
                Ok(Record::Revoke(revoke)) => revoke,
                other => panic!("not a removal: {other:?}"),
            })
            .collect()
    }

    /// The row of the Permissions page for this Fonso.
    fn row(&self, agent: &str) -> Option<serde_json::Value> {
        crate::permissions::list(self.store(), Some(agent), now_ms())
            .unwrap()
            .into_iter()
            .map(|row| row.to_wire())
            .find(|row| row["scope"] == "plugin_access")
    }

    fn revoke_everywhere(
        &self,
        revoke_id: &str,
        grant: u64,
        agent: &str,
    ) -> (DurableRevokeOutcome, Option<FleetRevokeRef>) {
        crate::permissions::apply_durable_fleet_revoke(
            self.store(),
            &crate::permissions::FleetRevokeRequest {
                revoke_id,
                row_id: "plx_example",
                fleet_grant_id: &id(grant),
                row_key: &row_key(agent, PACKAGE),
            },
            now_ms(),
            |_, _| {},
        )
        .unwrap()
    }
}

#[test]
fn installing_the_plugin_makes_a_permission_count_without_a_new_delivery() {
    let rig = Rig::new();
    let step = rig.deliver(&grant_for(1, A).sign());
    assert_eq!(said(&step.answers), ["1 refused plugin_not_installed"]);

    rig.install(plugin("1", &["notes.read", "notes.write"]), &[]);
    let step = rig.step(FleetCall::Recheck);
    assert_eq!(said(&step.answers), ["1 applied -"]);
    assert_eq!(step.pair_changes.len(), 1);
    assert_eq!(step.pair_changes[0].title.as_deref(), Some("Notes"));
    assert!(rig.has_access(A));

    rig.uninstall();
    let step = rig.step(FleetCall::Recheck);
    assert_eq!(said(&step.answers), ["1 refused plugin_not_installed"]);
}

#[test]
fn each_row_of_a_record_follows_its_own_plugin() {
    const OTHER: &str = "@example/plugin-tasks";
    let tasks =
        |version: &str, scopes: &[&str]| plugin_named(OTHER, "example__tasks", version, scopes);
    let rig = Rig::with_plugin();
    let mut both = grant_for(1, A);
    both.rows
        .push(may_use(A, OTHER, &digest_of(&tasks("1", &["tasks.read"]))));
    let step = rig.deliver(&both.sign());
    assert_eq!(said(&step.answers), ["1 applied -"]);
    assert!(rig.may_use(A, PACKAGE));
    assert!(!rig.may_use(A, OTHER));
    let notes_grants = rig.agent_grants(A);

    rig.install(tasks("1", &["tasks.read"]), &[]);
    let step = rig.step(FleetCall::Recheck);
    let changed: Vec<_> = step.pair_changes.iter().map(|c| &c.package).collect();
    assert_eq!(changed, [OTHER]);
    assert!(rig.may_use(A, OTHER));
    assert_eq!(rig.agent_grants(A), notes_grants);

    rig.install(
        plugin("2", &["notes.read", "notes.write", "notes.delete"]),
        &[],
    );
    let step = rig.step(FleetCall::Recheck);
    assert_eq!(said(&step.answers), ["1 applied -"]);
    assert!(step.pair_changes.is_empty());
    assert!(!rig.may_use(A, PACKAGE));
    assert!(rig.may_use(A, OTHER));
}

#[test]
fn a_permission_outlives_an_update_that_asks_for_no_more() {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    // The same, then less.
    for (version, scopes) in [
        ("2", &["notes.read", "notes.write"][..]),
        ("3", &["notes.read"]),
    ] {
        rig.install(plugin(version, scopes), &[]);
        assert!(rig.has_access(A), "version {version}");
        let step = rig.step(FleetCall::Recheck);
        assert_eq!(said(&step.answers), ["1 applied -"], "version {version}");
        assert!(step.pair_changes.is_empty());
        assert!(rig.has_access(A), "version {version}");
    }

    rig.install(plugin("4", &["notes.read", "notes.delete"]), &[]);
    let step = rig.step(FleetCall::Recheck);
    assert_eq!(said(&step.answers), ["1 refused definition_unknown"]);
    assert!(!rig.has_access(A));
    // What counted before the larger one doesn't come back with a smaller one.
    rig.install(plugin("5", &["notes.read"]), &[]);
    rig.step(FleetCall::Recheck);
    assert!(!rig.has_access(A));
}

#[test]
fn access_given_here_is_kept_when_a_record_says_the_same_and_ends_with_it() {
    let rig = Rig::new();
    rig.install(plugin("1", &["notes.read", "notes.write"]), &[A, B]);
    let before = rig.agent_grants(A);
    assert_eq!(before[0].1, "install_review");

    let step = rig.deliver(&grant_for(1, A).sign());
    assert!(step.pair_changes.is_empty(), "{:?}", step.pair_changes);
    let after = rig.agent_grants(A);
    assert_eq!(after, [(before[0].0.clone(), "fleet_record".to_owned())]);

    let step = rig.deliver(&removal(90, &[1], now()));
    assert_eq!(step.pair_changes.len(), 1);
    assert_eq!(step.pair_changes[0].agent_id, A);
    assert!(!rig.has_access(A));
    // Only this computer ever gave access to the other one.
    assert!(rig.has_access(B));
}

#[test]
fn one_of_two_permissions_leaves_the_access_and_the_switch_ends_both() {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.deliver(&grant_for(2, A).sign());
    assert_eq!(rig.row(A).unwrap()["fleet"]["grant_id"], json!(id(1)));

    let (outcome, record) = rig.revoke_everywhere("revoke-one", 1, A);
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    assert_eq!(rig.removals()[0].id, record.unwrap().id);
    assert!(rig.has_access(A));
    assert_eq!(rig.row(A).unwrap()["fleet"]["grant_id"], json!(id(2)));

    rig.deliver(&grant_for(3, A).sign());
    let changes = rig
        .store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert!(!rig.has_access(A));
    let removals = rig.removals();
    let last = removals.iter().find(|r| r.cancels.len() == 2).unwrap();
    assert_eq!(last.computers, Computers::Fleet);
    assert_eq!(
        last.cancels,
        [2, 3].map(|number| cancel(&id(number), &row_key(A, PACKAGE)))
    );
    // It doesn't come back with the next look at the records.
    assert!(rig.step(FleetCall::Recheck).pair_changes.is_empty());
    assert!(!rig.has_access(A));
}

#[test]
fn a_restored_store_pauses_until_it_has_caught_up() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.deliver(&grant_for(2, B).sign());
    let backup = Scratch::database("fleet-guard-backup");
    rusqlite::Connection::open(rig.path.as_ref())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
        .unwrap();
    let taken = removal(90, &[2], now());
    rig.deliver(&taken);
    assert!(!rig.has_access(B));
    // Only the database comes back; what lies beside it is from today.
    for name in [MARK_FILE, crate::grant_journal::NAME] {
        std::fs::copy(rig.path.with_file_name(name), backup.with_file_name(name)).unwrap();
    }
    drop(rig.store.take());
    rig.path = backup;

    rig.store = Some(open(&rig.path));
    let step = rig.start();
    assert!(step.paused);
    assert!(!rig.has_access(A));
    assert!(!rig.has_access(B));
    // Nobody here knows yet that the second one was taken away.
    for agent in [A, B] {
        assert_eq!(rig.row(agent).unwrap()["problem"]["reason"], "catching_up");
    }
    // Connected Devices delivers what was missed.
    let step = rig.deliver(&taken);
    assert_eq!(rig.row(B), None);
    assert!(step.pair_changes.is_empty());
    let step = rig.step(FleetCall::CaughtUp {
        through: 2,
        fleet_id: Some("another-fleet"),
    });
    assert!(step.paused, "a message about another group ends nothing");
    assert!(!rig.has_access(A));
    let step = rig.caught_up();
    assert!(!step.paused);
    assert!(rig.has_access(A));
    assert!(!rig.has_access(B));
}

/// The doctor tells the person to move a damaged database away. What lies beside
/// it stays: the journals and the mark.
#[test]
fn a_new_store_beside_the_journals_starts_and_gives_nothing_back_that_was_taken() {
    const ONLY_HERE: &str = "agent_c";
    let mut rig = Rig::with_plugin();
    let grants = [grant_for(1, A).sign(), grant_for(2, B).sign()];
    let taken = removal(90, &[2], now());
    for record in grants.iter().chain([&taken]) {
        rig.deliver(record);
    }
    rig.store()
        .grant_catalog_plugin_access(ONLY_HERE, PACKAGE, "manifest-1", "request")
        .unwrap();
    assert!(rig.has_access(ONLY_HERE));
    let may_search = |store: &PlexusStore| {
        store.ensure_default_grants().unwrap();
        let grants = store.list_label_grants(Some("direct"), None).unwrap();
        ["reserved:broca", "reserved:prefrontal"].map(|module| {
            grants
                .iter()
                .any(|grant| grant.grantee_principal == module && grant.label == "web-search")
        })
    };
    assert_eq!(may_search(rig.store()), [true, true]);
    let audit = AuditRecord::ceremony("direct", None, None, "revoke_label_grant", "read", None);
    assert!(rig
        .store()
        .revoke_label_grant("direct", "lg_default-search:broca", &audit)
        .unwrap());

    drop(rig.store.take());
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        let _ = std::fs::rename(
            rig.path.with_file_name(name),
            rig.path.with_file_name(format!("moved-{name}")),
        );
    }
    assert!(rig.mark_path().exists());
    rig.book = None;
    rig.store = Some(open(&rig.path));
    // Connected Devices has to deliver everything again.
    assert!(rig.start().all_records_wanted);
    assert_eq!(may_search(rig.store()), [false, true]);
    assert!(rig.store().catalog_plugin_installs().unwrap().is_empty());

    // Agents and Projects still has the plugin. Nobody's access comes with it.
    rig.install(plugin("1", &["notes.read", "notes.write"]), &[]);
    rig.take_book(&Book::new());
    for agent in [A, B, ONLY_HERE] {
        assert!(!rig.has_access(agent), "{agent}");
    }
    for record in grants.iter().chain([&taken]) {
        rig.deliver(record);
    }
    assert!(!rig.caught_up().paused);
    assert!(rig.has_access(A));
    assert!(!rig.has_access(B));
    assert!(!rig.has_access(ONLY_HERE));
}

/// The doctor also tells the person to move a damaged journal away. The database
/// that stays has everything that the journal said.
#[test]
fn a_damaged_journal_can_go_while_the_store_stays() {
    use crate::{
        federated_journal, grant_journal, label_journal, paired_deny_journal, restriction_journal,
        rule_journal, shared_deny_journal,
    };
    let mut rig = Rig::new();
    rig.install(plugin("1", &["notes.read"]), &[A, B]);
    rig.store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    rig.store()
        .set_policy("direct", CONNECTION, "*", "block", None)
        .unwrap();
    drop(rig.store.take());
    let descriptor = plexus_store_descriptor(rig.path.to_string_lossy());
    for name in [
        grant_journal::NAME,
        rule_journal::NAME,
        federated_journal::NAME,
        label_journal::NAME,
        restriction_journal::NAME,
        shared_deny_journal::NAME,
        paired_deny_journal::NAME,
    ] {
        let journal = rig.path.with_file_name(name);
        let mut lines = std::fs::read(&journal).unwrap();
        lines.extend_from_slice(b"damaged\n");
        std::fs::write(&journal, lines).unwrap();
        assert!(
            crate::test_scratch::open_store(&descriptor).is_err(),
            "{name}"
        );
        std::fs::rename(&journal, journal.with_extension("damaged")).unwrap();
        rig.store = Some(open(&rig.path));
        assert!(!rig.has_access(A), "{name}");
        assert!(rig.has_access(B), "{name}");
        let blocks: i64 = rig.store().sql_for_test(|conn| {
            let sql = "SELECT count(*) FROM policies WHERE effect='block'";
            conn.query_row(sql, [], |row| row.get(0))
        });
        assert_eq!(blocks, 1, "{name}");
        drop(rig.store.take());
    }
    // What is forbidden is written down again, for the next backup.
    let restrictions = rig.path.with_file_name(restriction_journal::NAME);
    assert!(std::fs::read_to_string(restrictions)
        .unwrap()
        .contains(CONNECTION));
}

#[test]
fn restarts_without_connected_devices_change_nothing() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    let grants = rig.agent_grants(A);
    let mark = std::fs::read(rig.mark_path()).unwrap();
    for _ in 0..2 {
        let step = rig.restart();
        assert!(step.pair_changes.is_empty());
        assert!(!step.paused);
        assert_eq!(rig.agent_grants(A), grants);
        assert_eq!(std::fs::read(rig.mark_path()).unwrap(), mark);
    }
    assert!(rig.has_access(A));
}

#[test]
fn a_repeated_delivery_gets_the_same_answer_and_no_second_grant() {
    let rig = Rig::with_plugin();
    let container = grant_for(1, A).sign();
    let first = rig.deliver(&container);
    let grants = rig.agent_grants(A);
    rig.step(FleetCall::Answered {
        answer: &first.answers[0],
    });
    assert!(rig.step(FleetCall::Recheck).answers.is_empty());

    let second = rig.deliver(&container);
    assert_eq!(second.answers, first.answers);
    assert!(second.pair_changes.is_empty());
    assert_eq!(rig.agent_grants(A), grants);
    assert_eq!(grants.len(), 1);
}

#[test]
fn a_crash_before_the_mark_file_only_pauses() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.deliver(&grant_for(2, B).sign());
    let before = std::fs::read(rig.mark_path()).unwrap();
    rig.deliver(&removal(90, &[2], now()));
    assert_ne!(std::fs::read(rig.mark_path()).unwrap(), before);
    // As if the process had ended right after the store was saved.
    std::fs::write(rig.mark_path(), before).unwrap();

    assert!(rig.restart().paused);
    assert!(!rig.has_access(A));
    rig.caught_up();
    assert!(rig.has_access(A));
    assert!(!rig.has_access(B));
    assert!(!rig.restart().paused);
}

#[test]
fn a_record_from_an_unknown_phone_counts_for_nothing_until_its_key_is_known() {
    let mut rig = Rig::with_plugin();
    let container = grant_for(1, A).sign_with(&stranger());
    let step = rig.deliver(&container);
    assert_eq!(said(&step.answers), ["1 waiting signer_unknown"]);
    assert!(step.pair_changes.is_empty());
    assert!(!rig.has_access(A));
    assert_eq!(rig.row(A), None);

    let mut book = Book::new();
    book.register(&stranger());
    assert_eq!(said(&rig.take_book(&book).answers), ["1 applied -"]);
    assert!(rig.has_access(A));
}

#[test]
fn a_removal_on_this_computer_names_only_this_computer() {
    let rig = Rig::with_plugin();
    let spec = grant_for(1, A);
    rig.deliver(&spec.sign());
    let row = rig.row(A).unwrap();
    assert_eq!(
        row["fleet"],
        json!({"grant_id": id(1), "record_digest": spec.digest(),
               "row_key": row_key(A, PACKAGE), "computers": [HERE, ELSEWHERE]})
    );
    assert_eq!(row["granted_at_ms"], json!(spec.issued_at_ms));

    let row_id = row["id"].as_str().unwrap();
    crate::permissions::revoke(rig.store(), "direct", row_id, now_ms()).unwrap();
    assert!(!rig.has_access(A));
    let removals = rig.removals();
    assert_eq!(removals.len(), 1);
    assert_eq!(removals[0].computers, Computers::Listed(vec![HERE.into()]));

    // The page offers to extend it to all computers, although the row is gone here.
    let (outcome, record) = rig.revoke_everywhere("revoke-rest", 1, A);
    assert_eq!(outcome, DurableRevokeOutcome::NotFound);
    let removals = rig.removals();
    let everywhere = removals
        .iter()
        .find(|removal| removal.id == record.as_ref().unwrap().id)
        .unwrap();
    assert_eq!(everywhere.computers, Computers::Fleet);
}

#[test]
fn a_removal_of_access_that_only_this_computer_gave_leaves_no_record() {
    let rig = Rig::new();
    rig.install(plugin("1", &["notes.read", "notes.write"]), &[A]);
    assert!(rig.row(A).unwrap().get("fleet").is_none());
    rig.store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    assert!(!rig.has_access(A));
    assert!(rig.removals().is_empty());
}

#[test]
fn removal_history_switch_includes_a_signed_permission_for_another_version() {
    use crate::storage::history_reports::PressBy;
    let rig = Rig::new();
    rig.install(plugin("2", &["notes.delete"]), &[]);
    rig.deliver(&grant_for(1, A).sign());
    assert!(rig.row(A).is_none());
    rig.store()
        .switch_off_catalog_plugin_access(A, PACKAGE, "direct", PressBy::command(false))
        .unwrap();
    let pending = rig
        .store()
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .unwrap();
    let body: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
    assert_eq!(body["scope"], "all_computers");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1);
    assert_eq!(body["rows"][0]["holder"]["agent_id"], A);
    assert_eq!(body["rows"][0]["scope"], "plugin_access");
    assert!(body["rows"][0].get("effect").is_none());
    assert_eq!(
        rig.removals()[0].cancels,
        [cancel(&id(1), &row_key(A, PACKAGE))]
    );
}

#[test]
fn removal_history_does_not_report_a_plugin_gone_from_the_catalog() {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    assert!(rig.row(A).unwrap().get("fleet").is_some());
    let removed = rig
        .store()
        .apply_catalog_plugins("no-plugins", &[], &BTreeSet::new())
        .unwrap();
    assert!(!removed.is_empty());
    assert!(rig
        .store()
        .first_history_report(ReportKind::Removed, now_ms())
        .unwrap()
        .is_none());
}

#[test]
fn a_removal_reaches_a_permission_that_counts_only_on_another_computer() {
    let rig = Rig::new();
    // This computer has a version that asks for more, and the person said yes to it here.
    rig.install(plugin("2", &["notes.delete"]), &[A]);
    rig.deliver(&grant_for(1, A).sign());
    rig.store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    assert!(!rig.has_access(A));
    assert_eq!(
        rig.removals()[0].cancels,
        [cancel(&id(1), &row_key(A, PACKAGE))]
    );
}

#[test]
fn leaving_the_group_ends_what_came_from_it_and_removals_stay_local() {
    let mut rig = Rig::new();
    rig.install(plugin("1", &["notes.read", "notes.write"]), &[B]);
    rig.deliver(&grant_for(1, A).sign());
    // An answer without a group keeps the one that's known.
    let mut silent = Book::new();
    silent.0.as_object_mut().unwrap().remove("fleet_id");
    let step = rig.take_book(&silent);
    assert!(step.pair_changes.is_empty());
    let step = rig.take_book(&Book::new().in_fleet(None));
    assert_eq!(step.pair_changes.len(), 1);
    assert!(!rig.has_access(A));
    assert!(rig.has_access(B));
    rig.store()
        .revoke_catalog_plugin_access(B, PACKAGE, "direct")
        .unwrap();
    assert!(!rig.has_access(B));
    assert_eq!(
        rig.revoke_everywhere("revoke-late", 1, A),
        (DurableRevokeOutcome::NotFound, None)
    );
}

#[test]
fn the_same_request_gets_the_same_record() {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    let (outcome, record) = rig.revoke_everywhere("revoke-1", 1, A);
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    assert!(record.is_some());
    assert_eq!(rig.revoke_everywhere("revoke-1", 1, A).1, record);
    assert_eq!(rig.removals().len(), 1);
    // The signed form takes its place, and the request still names it.
    let (_, own) = rig.store().fleet_records_to_sign().unwrap().remove(0);
    rig.step(FleetCall::Signed { record_id: &own.id });
    assert!(rig.removals().is_empty());
    rig.deliver(&by_computer(&own.record));
    assert_eq!(rig.revoke_everywhere("revoke-1", 1, A).1, record);
}

#[test]
fn a_request_for_a_replaced_permission_leaves_the_new_one() {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.deliver(&grant_for(2, A).replacing(1).sign());
    assert_eq!(
        rig.revoke_everywhere("revoke-old", 1, A),
        (DurableRevokeOutcome::NotFound, None)
    );
    assert!(rig.has_access(A));
}

#[test]
fn a_retired_fonso_gets_nothing_from_a_record_until_it_is_known_again() {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.deliver(&grant_for(2, B).sign());
    let registry = crate::StubAgentRegistry::with_default_response(crate::AgentLookup::Known);
    registry.set_response(A, crate::AgentLookup::Retired);
    crate::agent_retirement::sweep_retired_agents(rig.store(), &registry).unwrap();
    assert!(!rig.has_access(A));
    assert!(rig.step(FleetCall::Recheck).pair_changes.is_empty());
    assert!(!rig.has_access(A));
    assert!(rig.has_access(B));
    // Being retired is no decision about the permission.
    assert!(rig.removals().is_empty());

    registry.set_response(A, crate::AgentLookup::Known);
    crate::agent_retirement::sweep_retired_agents(rig.store(), &registry).unwrap();
    rig.step(FleetCall::Recheck);
    assert!(rig.has_access(A));
}

#[test]
fn a_waiting_removal_reaches_a_paused_permission() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    let row = rig.row(A).unwrap();
    let requested_at = now_ms();
    std::fs::remove_file(rig.mark_path()).unwrap();
    rig.restart();
    assert_eq!(rig.row(A).unwrap()["id"], row["id"]);
    let outcome = crate::permissions::apply_durable_revoke(
        rig.store(),
        row["id"].as_str().unwrap(),
        requested_at,
        now_ms(),
        false,
        |_, _| {},
    )
    .unwrap();
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    rig.caught_up();
    assert!(!rig.has_access(A));
}

/// Catches a removal that is ignored because the phone's clock was ahead when the person signed
/// the permission.
#[test]
fn a_waiting_removal_reaches_a_paused_permission_from_the_future() {
    let mut rig = Rig::with_plugin();
    let mut spec = grant_for(1, A);
    spec.issued_at_ms = now() + 120_000;
    rig.deliver(&spec.sign());
    let row = rig.row(A).unwrap();
    std::fs::remove_file(rig.mark_path()).unwrap();
    rig.restart();
    let outcome = crate::permissions::apply_durable_revoke(
        rig.store(),
        row["id"].as_str().unwrap(),
        now_ms() - 1_000,
        now_ms(),
        false,
        |_, _| {},
    )
    .unwrap();
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    rig.caught_up();
    assert!(!rig.has_access(A));
}

#[test]
fn a_removal_asked_for_during_a_pause_is_not_older_than_the_permission() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    let requested_at = now_ms();
    std::fs::remove_file(rig.mark_path()).unwrap();
    rig.restart();
    rig.caught_up();
    let row = rig.row(A).unwrap();
    let outcome = crate::permissions::apply_durable_revoke(
        rig.store(),
        row["id"].as_str().unwrap(),
        requested_at,
        now_ms(),
        false,
        |_, _| {},
    )
    .unwrap();
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    assert!(!rig.has_access(A));
}

#[test]
fn revoking_a_single_grant_as_an_operator_isnt_undone_by_the_record() {
    for shared_by_all in [false, true] {
        let rig = Rig::with_plugin();
        rig.deliver(&grant_for(1, A).sign());
        let grant = if shared_by_all {
            rig.store().sql_for_test(|conn| {
                conn.query_row(
                    "SELECT grant_id FROM grants WHERE connection_id=?1 AND agent_id IS NULL
                     AND authority_kind='invoke'",
                    [CONNECTION],
                    |row| row.get::<_, String>(0),
                )
            })
        } else {
            rig.agent_grants(A)[0].0.clone()
        };
        let changes = rig
            .store()
            .revoke_catalog_plugin_grant_audited(
                "direct",
                &grant,
                "direct",
                crate::storage::history_reports::PressBy::command(false),
                &|grant| {
                    AuditRecord::ceremony(
                        "direct",
                        None,
                        None,
                        "revoke_grant",
                        &grant.risk_ceiling,
                        None,
                    )
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(changes.len(), 1);
        rig.step(FleetCall::Recheck);
        assert!(!rig.has_access(A), "shared_by_all: {shared_by_all}");
        assert_eq!(
            rig.removals()[0].computers,
            Computers::Listed(vec![HERE.into()])
        );
    }
}

#[test]
fn a_document_that_cant_be_read_allows_nothing_and_stays() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    let later = r#"{"format":2,"anything":[]}"#;
    rig.store()
        .sql_for_test(|conn| conn.execute("UPDATE fleet_guard SET state_json=?1", [later]));
    let step = rig.restart();
    assert_eq!(step.pair_changes.len(), 1);
    assert!(!rig.has_access(A));
    let kept: String = rig.store().sql_for_test(|conn| {
        conn.query_row("SELECT state_json FROM fleet_guard", [], |row| row.get(0))
    });
    assert_eq!(kept, later);
    // A request from the page is answered, so that the next one gets its turn.
    assert_eq!(
        rig.revoke_everywhere("revoke-unreadable", 1, A),
        (DurableRevokeOutcome::NotFound, None)
    );
}

#[test]
fn held_records_come_back_as_they_were_delivered() {
    let rig = Rig::with_plugin();
    let containers = [grant_for(1, A).sign(), removal(90, &[1], now())];
    for container in &containers {
        rig.deliver(container);
    }
    let [grant, removal] = containers;
    let page = rig
        .store()
        .fleet_records_held(
            None,
            PageLimit {
                containers: 9,
                bytes: usize::MAX,
            },
            now_ms(),
        )
        .unwrap()
        .unwrap();
    // Removals come first, so that a cut-off transfer never leaves out what takes away.
    assert_eq!(page.containers, [removal, grant]);
    assert_eq!(page.next_cursor, None);
}

#[cfg(target_os = "macos")]
#[test]
fn time_machine_leaves_the_mark_file_out() {
    let rig = Rig::new();
    let path = rig.mark_path();
    let mut command = std::process::Command::new("/usr/bin/tmutil");
    command.arg("isexcluded").arg(&path);
    let output = crate::bounded::child_output(&mut command, "tmutil").unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.starts_with("[Excluded]"), "{said}");
}

/// A computer that knows the phone's second key. `tap` is the person's setting on it.
fn rig_with_taps(tap: Tap) -> Rig {
    let mut rig = Rig::with_plugin();
    let mut book = Book::new();
    book.register_for_taps(&phone_after_a_tap());
    rig.take_book(&book);
    rig.tap = tap;
    rig
}

/// Catches a step that accepts a permission by an older answer, and one that takes away what
/// counted already.
#[test]
fn a_tapped_permission_starts_to_count_only_in_a_step_that_was_told_so() {
    let mut rig = rig_with_taps(Tap::NeedsCheck);
    let container = grant_for(1, A).sign_with(&phone_after_a_tap());
    let step = rig.deliver(&container);
    assert_eq!(said(&step.answers), ["1 waiting needs_check"]);
    assert!(step.waits_for_setting);
    // Nothing that reads the records or takes something away can let it count.
    rig.store()
        .revoke_catalog_plugin_access(B, PACKAGE, "direct")
        .unwrap();
    rig.revoke_everywhere("revoke-other", 9, B);
    rig.tap = Tap::Unknown;
    let step = rig.step(FleetCall::Recheck);
    let of_first = |step: &FleetStep| {
        let said = said(&step.answers);
        said.into_iter().find(|said| said.starts_with("1 "))
    };
    assert_eq!(
        of_first(&step).as_deref(),
        Some("1 waiting guard_unavailable")
    );
    assert!(step.waits_for_setting && !rig.has_access(A));

    rig.tap = Tap::Allowed;
    let step = rig.step(FleetCall::Recheck);
    assert_eq!(of_first(&step).as_deref(), Some("1 applied -"));
    assert!(!step.waits_for_setting && rig.has_access(A));
    for tap in [Tap::NeedsCheck, Tap::Unknown] {
        rig.tap = tap;
        rig.step(FleetCall::Recheck);
        assert!(rig.has_access(A), "{tap:?}");
    }
}

/// Turning a plugin off means all computers. On another one a tap can be enough.
#[test]
fn turning_a_plugin_off_names_the_permission_that_waits_here() {
    let mut rig = rig_with_taps(Tap::NeedsCheck);
    rig.install(plugin("2", &["notes.read", "notes.write"]), &[A]);
    rig.deliver(&grant_for(1, A).sign_with(&phone_after_a_tap()));
    assert!(rig.has_access(A), "by this computer alone");
    rig.store()
        .revoke_catalog_plugin_access(A, PACKAGE, "direct")
        .unwrap();
    assert_eq!(
        rig.removals()[0].cancels,
        [cancel(&id(1), &row_key(A, PACKAGE))]
    );
    rig.tap = Tap::Allowed;
    rig.step(FleetCall::Recheck);
    assert!(!rig.has_access(A));
}

/// The person can ask for a removal on the Permissions page while Plexus is stopped. It then also
/// reaches a permission that waits for the check, unless that one was given after they asked.
#[test]
fn a_removal_that_waited_reaches_a_permission_that_waits_for_the_check() {
    use crate::permissions::{apply_durable_revoke, list_with, NeedsCheck, WaitingRemoval};
    let rig = rig_with_taps(Tap::NeedsCheck);
    let spec = grant_for(1, A);
    rig.deliver(&spec.sign_with(&phone_after_a_tap()));
    let listed = || list_with(rig.store(), None, NeedsCheck::Listed, now_ms()).unwrap();
    let row = listed().remove(0).to_wire();
    assert_eq!(row["waiting"], json!({"reason": "needs_check"}));
    let given = spec.issued_at_ms as i64;
    for (asked, outcome) in [
        (
            given - WaitingRemoval::UNSURE_MS - 1,
            DurableRevokeOutcome::KeptRegranted,
        ),
        (given, DurableRevokeOutcome::Revoked),
        (given, DurableRevokeOutcome::NotFound),
    ] {
        let id = row["id"].as_str().unwrap();
        let done = apply_durable_revoke(rig.store(), id, asked, now_ms(), false, |_, _| {});
        assert_eq!(done.unwrap(), outcome);
    }
    assert!(listed().is_empty());
}

/// Whoever may use a plugin already is ticked on its install card. This one gives nothing here.
#[test]
fn an_install_card_doesnt_tick_a_fonso_whose_permission_waits() {
    let rig = rig_with_taps(Tap::NeedsCheck);
    rig.deliver(&grant_for(1, A).sign_with(&phone_after_a_tap()));
    rig.deliver(&grant_for(2, B).sign());
    let plugin = plugin("1", &["notes.read", "notes.write"]);
    let manifest = &plugin.manifest.manifest;
    let described = crate::fleet_guard::PluginDescription::new(
        PACKAGE,
        "Notes",
        manifest,
        None,
        &plugin.scopes,
    )
    .unwrap();
    let holders = rig.store().fleet_holders_of(&[&described], now_ms());
    assert_eq!(
        holders.unwrap(),
        BTreeMap::from([(PACKAGE.to_owned(), BTreeSet::from([B.to_owned()]))])
    );
}

/// Catches permissions of a group that this computer has left, when the step that should have
/// saved it failed.
#[test]
fn a_later_step_takes_over_the_group_that_the_key_book_named() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    assert!(rig.has_access(A));
    rig.book = Some(Book::new().in_fleet(None).read());
    // This step changes no permission, so the next one has to find out that the group is gone.
    let step = rig.step(FleetCall::Signed { record_id: &id(9) });
    assert!(!step.fleet_changed && rig.has_access(A));
    let step = rig.step(FleetCall::Recheck);
    assert!(step.fleet_changed && !step.in_fleet);
    assert!(!rig.has_access(A));
}

/// Catches a permission that the person took back while this computer was in no group, and that
/// counts again as soon as it returns.
#[test]
fn a_computer_that_comes_back_to_its_group_waits_until_it_has_caught_up() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.take_book(&Book::new().in_fleet(None));
    let step = rig.take_book(&Book::new());
    assert!(step.paused && step.all_records_wanted);
    assert!(!rig.has_access(A));
    rig.deliver(&removal(9, &[1], now()));
    rig.caught_up();
    assert!(!rig.has_access(A));
}

/// The same when the step for the key book couldn't be saved, and a catch-up comes first.
#[test]
fn a_catch_up_doesnt_end_the_pause_of_a_group_that_it_finds_out_about() {
    let mut rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    rig.take_book(&Book::new().in_fleet(None));
    rig.book = Some(Book::new().read());
    let step = rig.caught_up();
    assert!(step.paused && step.all_records_wanted);
    assert!(!rig.has_access(A));
    assert!(!rig.caught_up().paused);
    assert!(rig.has_access(A));
}
