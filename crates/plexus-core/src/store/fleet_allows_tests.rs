use cortexkit_fleet_guard::cingulate_grant::{ResourceKind, RowInput};
use cortexkit_fleet_guard::cortexkit_fleet_records::{Computers, Record, Revoke};
use cortexkit_fleet_guard::{CarrierBook, Tap, MARK_FILE};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};

use super::super::catalog_plugins::ReviewedPlugin;
use super::super::fleet_guard::samples::*;
use super::super::fleet_guard::{FleetCall, FleetMoment, FleetRevokeRef, FleetStep};
use super::super::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleOrigin, RuleTarget, TargetRuleMatches,
};
use super::*;
use crate::fleet_guard::unasked::{email_digest, ListedTool};
use crate::manifest::{ingest_value, AppManifest, IngestedManifest};
use crate::permissions::{
    apply_durable_fleet_revoke, apply_durable_revoke, list_rules, list_shared_email, revoke,
    signed_row, DurableRevokeOutcome, FleetRevokeRequest, NeedsCheck, RevokeOutcome, RuleDateZone,
};
use crate::test_scratch::Scratch;

#[path = "fleet_guard/keeping_absence_tests.rs"]
mod keeping_absence;

const DESK: &str = "@cortexkit/plugin-desk";
const CONNECTION: &str = "plugin-ck__desk";
const CEDAR: &str = "agent_cedar";
const BIRCH: &str = "agent_birch";
const ME: &str = "me@example.com";
const ANNA: &str = "anna@example.com";
/// The hash of the input schema that every tool has at first.
const SCHEMA: &str = "sha256:first";

/// A plugin with tools of its server, one of which sends email.
fn desk(mail_args: Value) -> IngestedManifest {
    ingest_value(json!({
        "schema_version": 1, "key": "ck__desk", "name": "Desk", "description": "Fixture",
        "tier": "S2", "reuse_path": "mcp_direct", "reuse_rationale": "Fixture",
        "tools": "from_server",
        "transport": {"kind": "mcp_remote", "url": "https://desk.example.com/mcp"},
        "auth": {"mode": "oauth", "oauth": {"profile_id": "google-workspace"}},
        "credential_bindings": [{"key": "Authorization", "prefix": "Bearer ",
            "placement": "header", "ref_role": "primary", "required": true}],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": [
            {"name": "send_message", "risk": "write", "ask_first": true, "email_send": true,
             "args_allowed": mail_args},
            {"name": "open_page", "risk": "write", "ask_first": true,
             "words": {"to": "open pages on", "does": "opens pages"},
             "targets": [{"pointer": "/url", "kind": "web.host"}]},
        ],
        "defaults": {"ask_first_risk": ["write"]}, "availability": "ga",
    }))
    .unwrap()
}

fn plugin(version: &str, manifest: IngestedManifest) -> ReviewedPlugin {
    ReviewedPlugin {
        package: DESK.into(),
        version: version.into(),
        manifest_sha256: format!("manifest-{version}"),
        archive_sha256: format!("archive-{version}"),
        key_provider: None,
        scopes: Default::default(),
        manifest,
    }
}

fn marks(destructive: bool) -> Value {
    json!({"destructiveHint": destructive})
}

/// What a person signs for a tool as it was listed at first.
fn digest_of(manifest: &AppManifest, tool: &str) -> String {
    let marks = marks(false);
    let hash = crate::jcs::jcs_sha256(&marks).unwrap();
    ListedTool::new(manifest, tool, SCHEMA, &hash, &marks, false)
        .unwrap()
        .digest()
        .to_owned()
}

fn now() -> u64 {
    now_ms() as u64
}

/// A computer in a group that has caught up, with the plugin and its tools.
struct Rig {
    store: PlexusStore,
    path: Scratch,
    /// `None` until Connected Devices has sent one.
    book: RefCell<Option<CarrierBook>>,
    /// What the person's setting says about a tap.
    tap: Cell<Tap>,
}

impl Rig {
    fn new() -> Self {
        let path = Scratch::database("shared-allows");
        let rig = Self {
            store: open(&path),
            path,
            book: RefCell::default(),
            tap: Cell::new(Tap::Unknown),
        };
        rig.step(FleetCall::Opened {
            machine_id: Some(HERE),
        });
        rig.join(Some(FLEET));
        rig.caught_up();
        rig.install("1", json!(["to", "cc", "bcc", "subject", "body"]));
        for tool in ["save_issue", "close_issue", "send_message", "open_page"] {
            rig.list_tool(tool, SCHEMA, false);
        }
        rig
    }

    fn step(&self, call: FleetCall<'_>) -> FleetStep {
        let book = self.book.borrow();
        let moment = FleetMoment {
            book: book.as_ref(),
            tap: self.tap.get(),
            now_ms: now_ms(),
            sign_ins: &[],
        };
        self.store.fleet_step(call, moment).unwrap().unwrap()
    }

    fn join(&self, fleet: Option<&str>) {
        let mut book = Book::new().in_fleet(fleet);
        book.register_for_taps(&phone_after_a_tap());
        *self.book.borrow_mut() = Some(book.read());
        self.step(FleetCall::KeyBook {
            machine_id: Some(HERE),
        });
    }

    fn caught_up(&self) {
        self.step(FleetCall::CaughtUp {
            through: 1,
            fleet_id: Some(FLEET),
        });
    }

    /// Starts again as after a restore from a backup, which has no mark file: paused.
    fn restored(self) -> Self {
        std::fs::remove_file(self.path.with_file_name(MARK_FILE)).unwrap();
        let Self {
            store,
            path,
            book,
            tap,
        } = self;
        drop(store);
        let rig = Self {
            store: open(&path),
            path,
            book,
            tap,
        };
        let step = rig.step(FleetCall::Opened {
            machine_id: Some(HERE),
        });
        assert!(step.paused);
        rig
    }

    /// The answer to a record, as `state` or `state reason`.
    fn deliver(&self, container: &[u8]) -> String {
        let step = self.step(FleetCall::Deliver { container });
        let id: Value = serde_json::from_slice(container).unwrap();
        let answer = step
            .answers
            .iter()
            .find(|answer| json!(answer.record_id) == id["record"]["id"])
            .unwrap();
        let state = serde_json::to_value(answer.state).unwrap();
        let reason = answer.reason.as_deref().unwrap_or_default();
        format!("{} {reason}", state.as_str().unwrap())
            .trim_end()
            .to_owned()
    }

    /// Sign these rows on the phone and deliver them.
    fn sign(&self, number: u64, rows: Vec<RowInput>) -> String {
        self.deliver(&GrantSpec::new(number, rows, now() - 60_000 + number).sign())
    }

    fn install(&self, version: &str, mail_args: Value) {
        self.store
            .apply_catalog_plugins(
                version,
                &[plugin(version, desk(mail_args))],
                &BTreeSet::new(),
            )
            .unwrap();
    }

    /// What the plugin's server says about this tool now. No step of the guard follows.
    fn list_tool(&self, name: &str, schema_hash: &str, destructive: bool) {
        self.store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: CONNECTION.into(),
                principal: OWNER.into(),
                name: name.into(),
                title: None,
                schema_hash: schema_hash.into(),
                schema: json!({"type": "object"}),
                risk: "write".into(),
                severity: "S2".into(),
                ask_first: true,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        let marks = marks(destructive);
        let label = if destructive { "destructive" } else { "write" };
        self.store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE catalog_actions SET tool_annotations_json=?1, tool_annotations_hash=?2,
                     tool_label=?3 WHERE name=?4",
                (
                    marks.to_string(),
                    crate::jcs::jcs_sha256(&marks).unwrap(),
                    label,
                    name,
                ),
            )
        });
    }

    fn sql(&self, sql: &str) {
        self.store.sql_for_test(|conn| conn.execute_batch(sql));
    }

    fn manifest(&self) -> AppManifest {
        (*self.store.cached_manifest("ck__desk").unwrap()).clone()
    }

    fn tool(&self, agent: &str, tool: &str) -> RowInput {
        always_tool(agent, DESK, tool, &digest_of(&self.manifest(), tool))
    }

    fn email(&self, account: &str, key: &str) -> RowInput {
        let digest = email_digest(&self.manifest()).unwrap();
        always_email(CEDAR, DESK, account, key, &digest)
    }

    /// Which permission lets this call run without a card, if none stands against it.
    fn runs(&self, holder: &RuleHolder, tool: &str) -> Option<String> {
        allowed(
            &self
                .store
                .match_target_rules(OWNER, CONNECTION, tool, holder, &[])
                .unwrap(),
        )
    }

    fn cedar_runs(&self, tool: &str) -> bool {
        self.runs(&agent(CEDAR), tool).is_some()
    }

    /// The same for an email that Cedar sends.
    fn sends(&self, from: &str, to: &[&str]) -> Option<String> {
        allowed(&self.email_matches(CEDAR, from, to))
    }

    fn email_matches(&self, agent: &str, from: &str, to: &[&str]) -> TargetRuleMatches {
        let to: Vec<_> = to
            .iter()
            .map(|address| Target {
                kind: TargetKind::Email,
                value: (*address).into(),
            })
            .collect();
        self.store
            .match_email_rules(
                OWNER,
                CONNECTION,
                "send_message",
                Some(agent),
                &account(from),
                &to,
                None,
            )
            .unwrap()
    }

    fn removals(&self) -> Vec<Revoke> {
        self.store
            .fleet_records_to_sign()
            .unwrap()
            .into_iter()
            .map(|(_, removal)| match Record::decode(&removal.record) {
                Ok(Record::Revoke(revoke)) => revoke,
                other => panic!("not a removal: {other:?}"),
            })
            .collect()
    }

    /// What the Permissions page lists, as its apps get it.
    fn page(&self) -> Vec<Value> {
        let (store, now) = (&self.store, now_ms());
        let access = crate::permissions::list(store, None, now).unwrap();
        let rules = list_rules(store, None, NeedsCheck::LeftOut, now, RuleDateZone::Utc).unwrap();
        let email = list_shared_email(store, None, now).unwrap();
        let denies = crate::permissions::list_shared_denies(store, None, None, now).unwrap();
        access
            .iter()
            .map(|row| row.to_wire())
            .chain(rules.iter().map(|row| row.to_wire(None, None)))
            .chain(email.iter().map(|row| row.to_wire(None)))
            .chain(denies.iter().map(|row| row.to_wire(None)))
            .collect()
    }

    fn page_fingerprint(&self) -> Option<String> {
        let overview = self.store.connections_overview(1, false).unwrap();
        overview.shared_access_fingerprint
    }

    fn may_use(&self, agent: &str) -> RowInput {
        let reach = crate::fleet_guard::reach_digest(&self.manifest(), None, &BTreeSet::new());
        may_use(agent, DESK, &reach.unwrap())
    }

    /// The ids of the shared rows on the Permissions page.
    fn listed(&self) -> Vec<String> {
        let rules = list_rules(
            &self.store,
            None,
            NeedsCheck::LeftOut,
            now_ms(),
            RuleDateZone::Utc,
        )
        .unwrap();
        let email = list_shared_email(&self.store, None, now_ms()).unwrap();
        rules
            .iter()
            .filter(|row| row.is_shared())
            .map(|row| row.rule().rule_id.clone())
            .chain(email.iter().map(|row| row.id()))
            .collect()
    }

    fn remove_everywhere(
        &self,
        row_id: &str,
        grant: u64,
        row_key: &str,
    ) -> (DurableRevokeOutcome, Option<FleetRevokeRef>) {
        apply_durable_fleet_revoke(
            &self.store,
            &FleetRevokeRequest {
                revoke_id: &format!("revoke-{grant}"),
                row_id,
                fleet_grant_id: &id(grant),
                row_key,
            },
            now_ms(),
            |_, _| {},
        )
        .unwrap()
    }

    /// Save an "Always allow" for the tool on this computer alone.
    fn allow_here(&self, tool: &str) -> String {
        let rule = NewTargetRule {
            holder: agent(CEDAR),
            action: tool.into(),
            target: RuleTarget::Action,
            effect: RuleEffect::Allow,
            made_by: RuleOrigin::App,
        };
        match self
            .store
            .add_target_rule(OWNER, CONNECTION, &rule)
            .unwrap()
        {
            AddRuleOutcome::Applied(id) => id,
            other => panic!("{other:?}"),
        }
    }
}

fn open(path: &Path) -> PlexusStore {
    crate::test_scratch::open_store(&plexus_store_descriptor(path.to_string_lossy())).unwrap()
}

fn agent(id: &str) -> RuleHolder {
    RuleHolder::Agent(id.into())
}

fn account(address: &str) -> Account {
    Account {
        credential_id: "oauth:google-workspace".into(),
        account_id: "account".into(),
        address: address.into(),
    }
}

fn allowed(matches: &TargetRuleMatches) -> Option<String> {
    matches
        .covers_call()
        .then(|| matches.first_allow().unwrap().rule_id.clone())
}

fn denied(matches: &TargetRuleMatches) -> Option<&str> {
    matches.first_deny().map(|deny| deny.rule_id.as_str())
}

#[test]
fn a_tool_runs_without_asking_for_exactly_whom_and_what_was_signed() {
    let rig = Rig::new();
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]), "applied");
    let rule = rig.runs(&agent(CEDAR), "save_issue").unwrap();
    assert_eq!(rig.listed(), std::slice::from_ref(&rule));
    let key = format!("{}\ntool.unasked:save_issue", row_key(CEDAR, DESK));
    let hash = crate::jcs::sha256_hex(key.as_bytes());
    assert_eq!(rule, format!("fleet-allow:{}:{}", id(1), &hash[..16]));

    let paired = RuleHolder::Paired {
        caller: crate::federated::card::CallerIdentity {
            peer_fingerprint: "fp".into(),
            pairing_id: "pair".into(),
            peer_class: "computer".into(),
            claim_kind: "agent".into(),
            canonical_claim_identity: format!(r#"{{"agent_id":"{CEDAR}"}}"#),
        },
        selector: "exact_claim".into(),
    };
    for (holder, tool) in [
        (agent(CEDAR), "close_issue"),
        (agent(BIRCH), "save_issue"),
        (RuleHolder::Module, "save_issue"),
        (paired, "save_issue"),
    ] {
        assert_eq!(rig.runs(&holder, tool), None, "{holder:?} {tool}");
    }
    let elsewhere =
        rig.store
            .match_target_rules("someone-else", CONNECTION, "save_issue", &agent(CEDAR), &[]);
    assert!(!elsewhere.unwrap().covers_call());
    // Rules from a card wait until every removal that was sent meanwhile has arrived.
    let early = rig
        .store
        .match_target_rules_for_call(OWNER, CONNECTION, "save_issue", &agent(CEDAR), &[], false)
        .unwrap();
    assert!(!early.covers_call());
}

#[test]
fn a_changed_tool_asks_at_once_and_runs_again_when_the_change_is_taken_back() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    assert!(rig.cedar_runs("save_issue"));
    // No step of the guard runs between a change and the next call.
    rig.list_tool("save_issue", "sha256:second", false);
    assert!(!rig.cedar_runs("save_issue"));
    rig.list_tool("save_issue", SCHEMA, false);
    assert!(rig.cedar_runs("save_issue"));
    rig.list_tool("save_issue", SCHEMA, true);
    assert!(!rig.cedar_runs("save_issue"), "the server's marks changed");
    rig.list_tool("save_issue", SCHEMA, false);
    rig.sql("UPDATE catalog_actions SET status='disabled' WHERE name='save_issue'");
    assert!(!rig.cedar_runs("save_issue"), "the server took it away");

    // The other computers and the page hear of it with the next step.
    rig.step(FleetCall::Recheck);
    assert!(rig.listed().is_empty());
    rig.list_tool("save_issue", SCHEMA, false);
    rig.step(FleetCall::Recheck);
    assert!(rig.cedar_runs("save_issue"));
    assert_eq!(rig.listed().len(), 1);
}

#[test]
fn a_tool_that_this_person_calls_destructive_asks_each_time() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.email(ME, "exact:anna@example.com")]);
    // Only the label changes: the server says the same as before, so the digest still fits.
    let label = |label: &str| {
        rig.sql(&format!(
            "UPDATE catalog_actions SET tool_label='{label}', tool_label_source='you'"
        ));
    };
    label("destructive");
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sends(ME, &[ANNA]), None);
    label("write");
    assert!(rig.cedar_runs("save_issue"));
    assert!(rig.sends(ME, &[ANNA]).is_some());
}

#[test]
fn rows_that_arent_exactly_a_permission_for_one_tool_count_for_nothing() {
    let rig = Rig::new();
    let good = || rig.tool(CEDAR, "save_issue");
    let digest = digest_of(&rig.manifest(), "save_issue");
    let with = |change: &dyn Fn(&mut RowInput)| {
        let mut row = good();
        change(&mut row);
        row
    };
    for (number, (row, answer)) in [
        // A row about a tool passes with a tap, and this one would let email out to anybody.
        (rig.tool(CEDAR, "send_message"), "refused row_unsupported"),
        // It names none of the destinations that the package has reviewed for this tool.
        (rig.tool(CEDAR, "open_page"), "refused row_unsupported"),
        (
            always_tool(CEDAR, DESK, "*", &digest),
            "refused row_unsupported",
        ),
        (
            always_tool(CEDAR, DESK, "read_anything", &digest),
            "refused definition_unknown",
        ),
        (
            always_tool(CEDAR, DESK, "save_issue", &"0".repeat(64)),
            "refused definition_unknown",
        ),
        // The digest of one tool says nothing about another.
        (
            always_tool(CEDAR, DESK, "close_issue", &digest),
            "refused definition_unknown",
        ),
        (
            always_tool(CEDAR, "@cortexkit/plugin-other", "save_issue", &digest),
            "refused plugin_not_installed",
        ),
        (
            with(&|row| row.actions[0].label = "Use close_issue".into()),
            "refused display_mismatch",
        ),
        (
            with(&|row| {
                row.actions[0].effect = cortexkit_fleet_guard::cingulate_grant::Effect::Send
            }),
            "refused display_mismatch",
        ),
        // It would have been shown as a tool that only reads.
        (
            with(&|row| {
                row.actions[0].effect = cortexkit_fleet_guard::cingulate_grant::Effect::Read
            }),
            "refused definition_unknown",
        ),
        (
            with(&|row| {
                row.holder = cortexkit_fleet_guard::cingulate_grant::Holder::Project {
                    project_root: "/work/example".into(),
                }
            }),
            "refused row_unsupported",
        ),
        (
            with(&|row| {
                row.subject.kind = cortexkit_fleet_guard::cingulate_grant::SubjectKind::Connection
            }),
            "refused row_unsupported",
        ),
        // Two kinds in one row: removing one of them would take the other with it.
        (
            with(&|row| {
                let access = may_use(CEDAR, DESK, &digest);
                row.actions.extend(access.actions);
            }),
            "refused row_unsupported",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            rig.sign(number as u64 + 1, vec![row.clone()]),
            answer,
            "{row:?}"
        );
        for tool in ["save_issue", "close_issue", "send_message", "open_page"] {
            assert!(!rig.cedar_runs(tool), "{tool}: {row:?}");
        }
        assert_eq!(rig.sends(ME, &[ANNA]), None, "{row:?}");
    }
    assert!(rig.listed().is_empty());
}

/// The check of a call doesn't rely on the guard's answer: the package can have changed since.
#[test]
fn a_row_of_the_table_for_a_tool_that_no_permission_covers_allows_nothing() {
    let rig = Rig::new();
    for tool in ["send_message", "open_page", "get_connection_string"] {
        rig.list_tool(tool, SCHEMA, false);
        let digest = digest_of(&rig.manifest(), tool);
        rig.sql(&format!(
            "INSERT INTO fleet_allows (package,agent_id,action,definition_digest,grant_id,
                 record_digest,row_key)
             VALUES ('{DESK}','{CEDAR}','tool.unasked:{tool}','{digest}','{}','d','k')",
            id(1)
        ));
        assert!(!rig.cedar_runs(tool), "{tool}");
        assert_eq!(rig.sends(ME, &[ANNA]), None);
    }
}

#[test]
fn an_email_runs_for_exactly_the_account_and_the_address_that_were_signed() {
    let rig = Rig::new();
    assert_eq!(
        rig.sign(1, vec![rig.email(ME, "exact:anna@example.com")]),
        "applied"
    );
    assert!(rig.sends(ME, &[ANNA]).is_some());
    assert!(rig.sends("Me@Example.com", &[ANNA]).is_some());
    for (from, to) in [
        ("other@example.com", &[ANNA][..]),
        (ME, &["ben@example.com"]),
        (ME, &["anna+news@example.com"]),
        (ME, &["anna@mail.example.com"]),
        (ME, &[ANNA, "ben@example.com"]),
        (ME, &[]),
    ] {
        assert_eq!(rig.sends(from, to), None, "{from} {to:?}");
    }
    assert!(!rig.email_matches(BIRCH, ME, &[ANNA]).covers_call());
    // It says nothing about the tool itself.
    assert!(!rig.cedar_runs("send_message"));

    rig.sign(2, vec![rig.email(ME, "domain:example.org")]);
    assert!(rig.sends(ME, &["ben@example.org"]).is_some());
    assert!(rig.sends(ME, &["ben@example.org", ANNA]).is_some());
    assert_eq!(rig.sends(ME, &["ben@mail.example.org"]), None);
    rig.sign(3, vec![rig.email(ME, "anyone")]);
    assert!(rig.sends(ME, &["ben@mail.example.org"]).is_some());
    assert_eq!(rig.sends("other@example.com", &["ben@example.org"]), None);
}

#[test]
fn rows_that_arent_exactly_a_permission_for_email_count_for_nothing() {
    let rig = Rig::new();
    let anna = "exact:anna@example.com";
    let good = || rig.email(ME, anna);
    let mut nowhere = good();
    nowhere.resource = None;
    let mut plugin = good();
    plugin.subject.kind = cortexkit_fleet_guard::cingulate_grant::SubjectKind::Package;
    let mut words = good();
    words.actions[0].label = "Read email".into();
    let mut website = good();
    website.resource = Some(cortexkit_fleet_guard::cingulate_grant::Resource {
        kind: ResourceKind::Website,
        key: "domain:example.com".into(),
        label: "example.com and everything below it".into(),
    });
    for (number, (row, answer)) in [
        // Without an address it would stand for all of them, and it passes with a tap.
        (nowhere, "refused row_unsupported"),
        (plugin, "refused row_unsupported"),
        (website, "refused row_unsupported"),
        (words, "refused display_mismatch"),
        (rig.email("Me@example.com", anna), "refused row_unsupported"),
        (rig.email("", anna), "refused row_unsupported"),
        (
            rig.email(ME, "exact:Anna@example.com"),
            "refused row_unsupported",
        ),
        (
            always_email(CEDAR, DESK, ME, anna, &"0".repeat(64)),
            "refused definition_unknown",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            rig.sign(number as u64 + 1, vec![row.clone()]),
            answer,
            "{row:?}"
        );
        assert_eq!(rig.sends(ME, &[ANNA]), None, "{row:?}");
    }
}

#[test]
fn an_update_that_changes_how_a_package_sends_email_asks_once_more() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.email(ME, "exact:anna@example.com")]);
    assert!(rig.sends(ME, &[ANNA]).is_some());
    rig.install("2", json!(["body", "subject", "bcc", "cc", "to"]));
    assert!(rig.sends(ME, &[ANNA]).is_some(), "the same limits");
    rig.install("3", json!(["to", "body", "attachments"]));
    assert_eq!(rig.sends(ME, &[ANNA]), None);
}

#[test]
fn a_dont_allow_wins_and_the_permission_is_shown_without_effect() {
    let rig = Rig::new();
    let use_save = ("tool:save_issue", "Use save_issue");
    let send = ("email.send", "Send email");
    let domain = Some((ResourceKind::Email, "domain:example.com"));
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.email(ME, "exact:anna@example.com")]);
    let no_tool = deny(11, vec![may_not(None, DESK, use_save, None)], now());
    let no_mail = deny(12, vec![may_not(Some(CEDAR), DESK, send, domain)], now());
    rig.deliver(&no_tool);
    rig.deliver(&no_mail);

    let of_tool = rig
        .store
        .match_target_rules(OWNER, CONNECTION, "save_issue", &agent(CEDAR), &[])
        .unwrap();
    let no = format!("fleet-deny:{}", id(11));
    assert_eq!(denied(&of_tool), Some(no.as_str()));
    let of_mail = rig.email_matches(CEDAR, ME, &[ANNA]);
    let no = format!("fleet-deny:{}", id(12));
    assert_eq!(denied(&of_mail), Some(no.as_str()));
    let rules = list_rules(
        &rig.store,
        None,
        NeedsCheck::LeftOut,
        now_ms(),
        RuleDateZone::Utc,
    )
    .unwrap();
    assert!(rules[0]
        .stopped_by()
        .unwrap()
        .starts_with(&format!("fleet-deny:{}:", id(11))));
    let email = list_shared_email(&rig.store, None, now_ms()).unwrap();
    assert!(email[0].to_wire(None)["stopped_by"]
        .as_str()
        .unwrap()
        .starts_with(&format!("fleet-deny:{}:", id(12))));

    // Both permissions were kept, and count again without the "no".
    rig.deliver(&lift(13, &no_tool, now()));
    rig.deliver(&lift(14, &no_mail, now()));
    assert!(rig.cedar_runs("save_issue"));
    assert!(rig.sends(ME, &[ANNA]).is_some());

    // One of this computer wins, too, and for the email also one about everything.
    let everything = NewTargetRule {
        holder: RuleHolder::AnyLocal,
        action: "*".into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Deny,
        made_by: RuleOrigin::App,
    };
    let AddRuleOutcome::Applied(here) = rig
        .store
        .add_target_rule(OWNER, CONNECTION, &everything)
        .unwrap()
    else {
        panic!("the rule wasn't saved");
    };
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sends(ME, &[ANNA]), None);
    let rules = list_rules(
        &rig.store,
        Some(CEDAR),
        NeedsCheck::LeftOut,
        now_ms(),
        RuleDateZone::Utc,
    )
    .unwrap();
    let shared = rules.iter().find(|row| row.is_shared()).unwrap();
    assert_eq!(shared.stopped_by(), Some(here.as_str()));
    let email = list_shared_email(&rig.store, Some(CEDAR), now_ms()).unwrap();
    assert_eq!(email[0].to_wire(None)["stopped_by"], json!(here));
}

#[test]
fn an_unproven_paused_or_foreign_record_counts_for_nothing() {
    let rig = Rig::new();
    let row = || vec![rig.tool(CEDAR, "save_issue")];
    let spec = |number| GrantSpec::new(number, row(), now() - 1_000);
    assert_eq!(
        rig.deliver(&spec(1).sign_with(&stranger())),
        "waiting signer_unknown"
    );
    assert!(!rig.cedar_runs("save_issue"));
    assert!(rig.listed().is_empty());
    let mut ending = spec(2);
    ending.expires_at_ms = Some(now_ms() + 60_000);
    assert_eq!(rig.deliver(&ending.sign()), "refused row_unsupported");
    assert!(!rig.cedar_runs("save_issue"));

    // A store from a backup lacks removals, so nothing counts until it has heard them all.
    assert_eq!(rig.deliver(&spec(3).sign()), "applied");
    assert!(rig.cedar_runs("save_issue"));
    let rig = rig.restored();
    assert!(!rig.cedar_runs("save_issue"));
    rig.caught_up();
    assert!(rig.cedar_runs("save_issue"));
}

#[test]
fn a_document_that_cant_be_read_ends_every_permission() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sql(r#"UPDATE fleet_guard SET state_json='{"format":2,"anything":[]}'"#);
    rig.step(FleetCall::Opened {
        machine_id: Some(HERE),
    });
    assert!(!rig.cedar_runs("save_issue"));
}

#[test]
fn a_retired_fonso_and_a_fonso_after_the_group_have_nothing() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.email(ME, "exact:anna@example.com")]);
    rig.store.set_fleet_agent_retired(CEDAR, true).unwrap();
    rig.step(FleetCall::Recheck);
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sends(ME, &[ANNA]), None);
    rig.store.set_fleet_agent_retired(CEDAR, false).unwrap();
    rig.step(FleetCall::Recheck);
    assert!(rig.cedar_runs("save_issue"));

    rig.join(None);
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sends(ME, &[ANNA]), None);
    assert!(rig.listed().is_empty());
}

#[test]
fn it_gives_no_access_and_turning_the_plugin_off_and_on_leaves_it() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    let has_access = || {
        let state = rig.store.catalog_plugin_access_state(CEDAR, DESK).unwrap();
        state == crate::storage::catalog_plugins::PluginAccessState::Granted
    };
    assert!(!has_access());

    let reach = crate::fleet_guard::reach_digest(&rig.manifest(), None, &BTreeSet::new()).unwrap();
    rig.sign(5, vec![may_use(CEDAR, DESK, &reach)]);
    assert!(has_access());
    // Both have the same row key, and the page must not name the tool's record for the access.
    let access = crate::permissions::list(&rig.store, Some(CEDAR), now_ms()).unwrap();
    assert_eq!(access[0].to_wire()["fleet"]["grant_id"], json!(id(5)));

    rig.store
        .revoke_catalog_plugin_access(CEDAR, DESK, "direct")
        .unwrap();
    assert!(!has_access());
    let named: Vec<_> = rig.removals().remove(0).cancels;
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(format!("{named:?}").contains(&id(5)));
    // The access check comes before any rule, so nothing runs meanwhile.
    assert!(rig.cedar_runs("save_issue"));

    rig.sign(6, vec![may_use(CEDAR, DESK, &reach)]);
    assert!(has_access());
    assert!(rig.cedar_runs("save_issue"));
}

#[test]
fn removing_it_here_takes_every_record_of_it_and_nothing_else() {
    let rig = Rig::new();
    let old = always_tool(CEDAR, DESK, "save_issue", &"0".repeat(64));
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.tool(CEDAR, "save_issue")]);
    // It was signed for the tool in another form, and would count again with that form.
    rig.sign(3, vec![old]);
    rig.sign(4, vec![rig.tool(CEDAR, "close_issue")]);
    rig.sign(5, vec![rig.tool(BIRCH, "save_issue")]);
    let row = rig.runs(&agent(CEDAR), "save_issue").unwrap();
    assert_eq!(rig.listed().len(), 3, "one row for each permission");

    assert_eq!(
        revoke(&rig.store, "direct", &row, now_ms()).unwrap(),
        RevokeOutcome::RuleRevoked
    );
    assert!(!rig.cedar_runs("save_issue"));
    assert!(rig.cedar_runs("close_issue"));
    assert!(rig.runs(&agent(BIRCH), "save_issue").is_some());
    let removal = rig.removals().remove(0);
    assert_eq!(removal.computers, Computers::Listed(vec![HERE.into()]));
    let named = format!("{:?}", removal.cancels);
    for number in 1..=5 {
        assert_eq!(named.contains(&id(number)), number <= 3, "{number}");
    }
    rig.step(FleetCall::Recheck);
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(
        revoke(&rig.store, "direct", &row, now_ms()).unwrap(),
        RevokeOutcome::NotFound
    );
}

#[test]
fn a_removal_that_waited_reaches_a_paused_permission_and_spares_a_later_one() {
    let rig = Rig::new();
    let mail = |number, issued| {
        let row = rig.email(ME, "exact:anna@example.com");
        GrantSpec::new(number, vec![row], issued).sign()
    };
    rig.deliver(&mail(1, now() - 60_000));
    let row = rig.sends(ME, &[ANNA]).unwrap();
    let asked = now_ms() - 30_000;
    rig.deliver(&mail(2, now() - 1_000));
    let rig = rig.restored();
    assert_eq!(rig.sends(ME, &[ANNA]), None);

    let remove = || {
        let outcome = apply_durable_revoke(&rig.store, &row, asked, now_ms(), false, |_, _| {});
        outcome.unwrap()
    };
    assert_eq!(remove(), DurableRevokeOutcome::Revoked);
    assert_eq!(remove(), DurableRevokeOutcome::NotFound);
    rig.caught_up();
    let left = rig.sends(ME, &[ANNA]).unwrap();
    assert!(left.contains(&id(2)), "{left}");
}

/// Catches a second record that stays because its date lies ahead, though the person had it when
/// they took the permission away.
#[test]
fn a_removal_that_waited_also_takes_a_record_from_the_future() {
    let rig = Rig::new();
    let mail = |number, issued| {
        let row = rig.email(ME, "exact:anna@example.com");
        GrantSpec::new(number, vec![row], issued).sign()
    };
    rig.deliver(&mail(1, now() - 60_000));
    let row = rig.sends(ME, &[ANNA]).unwrap();
    rig.deliver(&mail(2, now() + 120_000));
    let (asked, now) = (now_ms() - 1_000, now_ms());
    let outcome = apply_durable_revoke(&rig.store, &row, asked, now, false, |_, _| {});
    assert_eq!(outcome.unwrap(), DurableRevokeOutcome::Revoked);
    assert_eq!(rig.sends(ME, &[ANNA]), None);
}

#[test]
fn removing_it_everywhere_names_its_grant_and_row() {
    let rig = Rig::new();
    let spec = GrantSpec::new(1, vec![rig.tool(CEDAR, "save_issue")], now() - 1_000);
    rig.deliver(&spec.sign());
    rig.sign(2, vec![rig.tool(CEDAR, "close_issue")]);
    let rules = list_rules(
        &rig.store,
        None,
        NeedsCheck::LeftOut,
        now_ms(),
        RuleDateZone::Utc,
    )
    .unwrap();
    let row = rules
        .iter()
        .find(|row| row.rule().rule.action == "save_issue")
        .unwrap()
        .to_wire(Some("Cedar"), None);
    assert_eq!(
        row["fleet"],
        json!({"grant_id": id(1), "record_digest": spec.digest(),
               "row_key": row_key(CEDAR, DESK), "computers": [HERE, ELSEWHERE]})
    );
    assert_eq!(row["granted_at_ms"], json!(spec.issued_at_ms));

    let (outcome, record) =
        rig.remove_everywhere(row["id"].as_str().unwrap(), 1, &row_key(CEDAR, DESK));
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    assert!(!rig.cedar_runs("save_issue"));
    // Its row key is the same, and only the grant tells the two apart.
    assert!(rig.cedar_runs("close_issue"));
    let removal = rig.removals().remove(0);
    assert_eq!(removal.id, record.unwrap().id);
    assert_eq!(removal.computers, Computers::Fleet);
}

#[test]
fn removing_one_of_two_records_everywhere_leaves_the_other_in_sight() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.tool(CEDAR, "save_issue")]);
    let row = rig.listed().remove(0);
    assert!(row.contains(&id(1)));
    let (outcome, _) = rig.remove_everywhere(&row, 1, &row_key(CEDAR, DESK));
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    assert!(rig.cedar_runs("save_issue"));
    let left = rig.listed();
    assert!(
        matches!(left.as_slice(), [row] if row.contains(&id(2))),
        "{left:?}"
    );
}

#[test]
fn the_same_permission_of_this_computer_goes_and_stays_gone() {
    let rig = Rig::new();
    let same = rig.allow_here("save_issue");
    let other = rig.allow_here("close_issue");
    rig.sql(&format!(
        "INSERT INTO email_rules (owner,connection_id,agent_id,credential_id,account_id,address,
             actions_json,recipient_kind,recipient_value,effect,rule_id,created_at_ms) VALUES
         ('{OWNER}','{CONNECTION}','{CEDAR}','oauth:google-workspace','account','Me@example.com',
             '[\"send_message\"]','exact','{ANNA}','allow','plxe_same',1),
         ('{OWNER}','{CONNECTION}','{CEDAR}','oauth:google-workspace','b','other@example.com',
             '[\"send_message\"]','exact','{ANNA}','allow','plxe_other',1),
         ('{OWNER}','{CONNECTION}','{CEDAR}','oauth:google-workspace','account','{ME}',
             '[\"send_message\"]','exact','ben@example.com','allow','plxe_ben',1);"
    ));
    // One that doesn't count here must not take the person's own permission away.
    rig.sign(
        9,
        vec![always_tool(CEDAR, DESK, "save_issue", &"0".repeat(64))],
    );
    assert_eq!(
        rig.runs(&agent(CEDAR), "save_issue").as_deref(),
        Some(same.as_str())
    );

    let tool = GrantSpec::new(1, vec![rig.tool(CEDAR, "save_issue")], now() - 1_000);
    let mail = rig.email(ME, "exact:anna@example.com");
    let mail = GrantSpec::new(2, vec![mail], now() - 1_000);
    rig.deliver(&tool.sign());
    rig.deliver(&mail.sign());
    let live = || {
        let rules = rig.store.list_target_rules(OWNER, None).unwrap();
        let email = rig.store.list_email_rules(OWNER, None).unwrap();
        let mut ids: Vec<_> = rules
            .into_iter()
            .map(|rule| rule.rule_id)
            .chain(email.into_iter().map(|rule| rule.rule_id))
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(
        live(),
        ["plxe_ben".to_owned(), "plxe_other".into(), other.clone()]
    );
    let reasons: Vec<String> = rig.store.sql_for_test(|conn| {
        conn.prepare(
            "SELECT reason_code FROM audit_journal WHERE action='rule_revoke' ORDER BY journal_id",
        )?
        .query_map([], |row| row.get(0))?
        .collect()
    });
    assert_eq!(reasons, ["became_shared", "became_shared"]);

    // The person says the same here again before the removal on another computer arrives.
    rig.allow_here("save_issue");
    let (outcome, _) = rig.remove_everywhere("plx_any", 1, &row_key(CEDAR, DESK));
    assert_eq!(outcome, DurableRevokeOutcome::Revoked);
    rig.deliver(&removal(90, &[2], now()));
    rig.step(FleetCall::Recheck);
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sends(ME, &[ANNA]), None);

    // A database from before is told again that the rule is gone.
    rig.sql(&format!(
        "UPDATE target_rules SET revoked_at_ms=NULL WHERE rule_id='{same}'"
    ));
    let Rig { store, path, .. } = rig;
    drop(store);
    let left = open(&path).list_target_rules(OWNER, None).unwrap();
    assert_eq!(
        left.iter().map(|rule| &rule.rule_id).collect::<Vec<_>>(),
        [&other]
    );
}

#[test]
fn the_record_behind_a_row_comes_with_the_account_by_name() {
    let rig = Rig::new();
    let mail = rig.email(ME, "exact:anna@example.com");
    let container = GrantSpec::new(1, vec![mail], now() - 1_000).sign();
    rig.deliver(&container);
    let row = &list_shared_email(&rig.store, None, now_ms()).unwrap()[0];
    let wire = row.to_wire(Some("Cedar"));
    assert_eq!(
        wire["scope_label"],
        "Cedar may send email from me@example.com to anna@example.com"
    );
    assert_eq!(wire["subject_label"], "Desk");
    assert!(wire.get("email_scope").is_none());
    let signed = signed_row(&rig.store, &row.id(), now_ms())
        .unwrap()
        .unwrap();
    assert_eq!(signed.container, container);
    assert_eq!(
        json!(signed.subject_names),
        json!({format!("{DESK}:{ME}"): "Desk (me@example.com)"})
    );
}

/// Catches a permission that a person can neither see nor remove after a restore, and one that
/// looks as if it counted.
#[test]
fn a_permission_that_is_catching_up_stays_on_the_page_and_says_so() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.email(ME, "exact:anna@example.com")]);
    rig.sign(3, vec![rig.tool(CEDAR, "close_issue")]);
    rig.sign(4, vec![rig.may_use(CEDAR)]);
    // The same permission twice is one row.
    rig.sign(5, vec![rig.tool(CEDAR, "save_issue")]);
    // These don't count here, and wouldn't once the records count again.
    rig.sign(6, vec![rig.tool(BIRCH, "save_issue")]);
    rig.sign(7, vec![rig.may_use(BIRCH)]);
    rig.sign(8, vec![rig.tool(CEDAR, "open_page")]);
    rig.store.set_fleet_agent_retired(BIRCH, true).unwrap();
    rig.list_tool("open_page", "sha256:second", false);
    let no = ("tool:close_issue", "Use close_issue");
    rig.deliver(&deny(11, vec![may_not(None, DESK, no, None)], now()));
    rig.step(FleetCall::Recheck);
    let before = rig.page();
    assert_eq!(before.len(), 5, "{before:#?}");
    let fingerprint = rig.page_fingerprint();
    assert_eq!(
        rig_access(&rig.store),
        crate::storage::catalog_plugins::PluginAccessState::Granted
    );

    let rig = rig.restored();
    let problem = json!({
        "reason": "catching_up",
        "text": "Doesn't count yet: this computer is still catching up with your other \
                 computers. Until then, you're asked.",
    });
    let mut expected = before.clone();
    for row in expected.iter_mut().filter(|row| row["effect"] != "deny") {
        row["problem"] = problem.clone();
    }
    assert_eq!(rig.page(), expected);
    let stopped = before.iter().filter(|row| row.get("stopped_by").is_some());
    assert_eq!(stopped.count(), 1);
    for tool in ["save_issue", "close_issue"] {
        assert!(!rig.cedar_runs(tool), "{tool}");
    }
    assert_eq!(rig.sends(ME, &[ANNA]), None);
    assert_eq!(
        rig_access(&rig.store),
        crate::storage::catalog_plugins::PluginAccessState::None
    );
    // The page of the plugin has no place for it.
    let rules = crate::permissions::list_connection_rules(
        &rig.store,
        CONNECTION,
        now_ms(),
        RuleDateZone::Utc,
    );
    assert!(rules.unwrap().is_empty());
    for row in &before {
        let id = row["id"].as_str().unwrap();
        assert!(
            signed_row(&rig.store, id, now_ms()).unwrap().is_some(),
            "{id}"
        );
    }
    assert_ne!(rig.page_fingerprint(), fingerprint);

    rig.caught_up();
    assert_eq!(rig.page(), before);
    assert_eq!(rig.page_fingerprint(), fingerprint);
    assert!(rig.cedar_runs("save_issue"));
}

fn rig_access(store: &PlexusStore) -> crate::storage::catalog_plugins::PluginAccessState {
    store.catalog_plugin_access_state(CEDAR, DESK).unwrap()
}

/// Catches a page that goes on showing what a person took away, and a removal that is forgotten
/// when the records count again.
#[test]
fn a_permission_that_is_catching_up_can_be_removed() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.tool(CEDAR, "save_issue")]);
    rig.sign(2, vec![rig.email(ME, "exact:anna@example.com")]);
    rig.sign(3, vec![rig.may_use(CEDAR)]);
    rig.sign(4, vec![rig.tool(BIRCH, "save_issue")]);
    let rig = rig.restored();
    let mut changes = rig.store.subscribe_connections_overview();
    let mut fingerprint = rig.page_fingerprint();
    let mut moved = |what: &str| {
        assert!(changes.has_changed().unwrap(), "{what}");
        changes.borrow_and_update();
        let now = rig.page_fingerprint();
        assert_ne!(now, fingerprint, "{what}");
        fingerprint = now;
    };
    let rows = rig.page();
    assert_eq!(rows.len(), 4);
    for row in rows.iter().filter(|row| row["agent_id"] == CEDAR) {
        let id = row["id"].as_str().unwrap();
        let outcome = revoke(&rig.store, "direct", id, now_ms()).unwrap();
        assert!(
            matches!(
                outcome,
                RevokeOutcome::RuleRevoked | RevokeOutcome::Revoked(_)
            ),
            "{outcome:?} {row}"
        );
        moved(id);
        assert_eq!(
            revoke(&rig.store, "direct", id, now_ms()).unwrap(),
            RevokeOutcome::NotFound
        );
    }
    assert_eq!(rig.page().len(), 1);
    rig.store.set_fleet_agent_retired(BIRCH, true).unwrap();
    moved("a retired Fonso");
    assert!(rig.page().is_empty());

    rig.caught_up();
    assert!(rig.page().is_empty());
    assert!(!rig.cedar_runs("save_issue"));
    assert_eq!(rig.sends(ME, &[ANNA]), None);
}

/// The person can say yes on this computer alone while it catches up. That counts, so the row
/// doesn't say that it doesn't.
#[test]
fn access_given_here_while_catching_up_is_an_ordinary_row() {
    let rig = Rig::new();
    rig.sign(1, vec![rig.may_use(CEDAR)]);
    let rig = rig.restored();
    // Only a plugin with a name for people can be given on its page.
    rig.sql("UPDATE catalog_plugin_installs SET capability_tag='desk', capability_title='Desk'");
    let install = rig.store.catalog_plugin_installs().unwrap().remove(0);
    rig.store
        .grant_catalog_plugin_access(CEDAR, DESK, &install.manifest_sha256, "request")
        .unwrap();
    assert_eq!(
        rig_access(&rig.store),
        crate::storage::catalog_plugins::PluginAccessState::Granted
    );
    let page = rig.page();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].get("problem"), None);
    assert_eq!(page[0].get("fleet"), None);
}
