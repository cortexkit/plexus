use super::*;
use crate::catalog::CatalogReconciler;
use crate::email::{Account, Recipients, SignIn};
use crate::governance::Denial;
use crate::manifest::{ingest_value, TargetKind};
use crate::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
use crate::scope::{CallScope, ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use crate::storage::catalog_plugins::{
    AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth, OWNER, PLUGIN_CARRIER,
};
use crate::storage::email_rules::ReviewedAccount;
use crate::storage::target_rules::{
    NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget, TargetRuleMatches,
};
use crate::targets::{Target, TargetScope};
use crate::test_scratch::Scratch;
use crate::{AuthorizationRequest, GovernanceEngine, MockTransport, StubCredentialSource};
use serde_json::json;
use std::fs;
use std::sync::Arc;

const AGENT: &str = "agent-a";
const MAIL: &str = "mail";
const CREDENTIAL: &str = "oauth:google-workspace";
/// A tool its service calls read-only, so an unrestricted call runs unasked.
const LOOK: &str = "look";
const FRIEND: &str = "friend@example.org";

struct LiveHead;

fn head() -> CallScope {
    CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "head-1".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(AGENT.into()),
        delegates: true,
        owner_authorized: true,
        flow_id: None,
    }
}

impl ScopeReader for LiveHead {
    fn describe(&self, _: &str, _: &str) -> Result<ScopeDescription, ScopeReadError> {
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: ScopeStatus::Live,
            owner_synced: true,
            owner_configured: true,
            live: Some(head()),
        })
    }
}

fn tool(name: &str, annotations: Value) -> DiscoveredAction {
    DiscoveredAction {
        name: name.into(),
        title: None,
        description: None,
        input_schema: json!({"type": "object"}),
        annotations: annotations.as_object().cloned(),
        output_schema: None,
    }
}

fn sign_in() -> SignIn {
    SignIn {
        credential_id: Some(CREDENTIAL.into()),
        account_id: Some("account".into()),
        address: Some("me@example.com".into()),
    }
}

fn account() -> Account {
    sign_in().account().unwrap()
}

/// One computer's store and the journals beside it.
struct Computer {
    database: Scratch,
    store: Option<Arc<PlexusStore>>,
    service: String,
    manifest: AppManifest,
}

impl Computer {
    fn new() -> Self {
        let database = Scratch::database("restrictions");
        let store =
            crate::test_scratch::open_store(&plexus_store_descriptor(database.to_str().unwrap()))
                .unwrap();
        let outcome = store
            .add_mcp(
                AddedMcpManifest::new("Linear", "http://127.0.0.1/mcp", McpAuth::None).unwrap(),
                None,
                InstallPicks {
                    review_id: "added".into(),
                    agent_ids: BTreeSet::from([AGENT.into()]),
                },
                |package| {
                    Some(format!(
                        "plugin:local.{}/v1",
                        package.strip_prefix("@local/plugin-")?
                    ))
                },
            )
            .unwrap();
        let AddMcpOutcome::Added(applied) = outcome else {
            panic!("expected a new server");
        };
        let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
        let manifest = store.sql_for_test(|conn| {
            crate::storage::catalog_plugins::installed_manifest(conn, &install)
        });
        store
            .upsert_manifest("system", &ingest_value(mail_manifest()).unwrap())
            .unwrap();
        let computer = Self {
            database,
            store: Some(Arc::new(store)),
            service: applied.changed_connections[0].clone(),
            manifest,
        };
        computer.list_tools();
        computer.add_mail();
        computer
    }

    fn store(&self) -> &Arc<PlexusStore> {
        self.store.as_ref().unwrap()
    }

    fn list_tools(&self) {
        CatalogReconciler::new(
            Arc::clone(self.store()),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        )
        .reconcile(
            OWNER,
            &McpConnection::new(&self.service, &self.manifest.transport.url),
            &self.manifest,
            &[
                tool(LOOK, json!({"readOnlyHint": true})),
                tool("wipe", json!({"destructiveHint": true})),
            ],
        )
        .unwrap();
    }

    fn add_mail(&self) {
        let store = self.store();
        store
            .insert_connection(OWNER, MAIL, "gmail", "active", &json!({}))
            .unwrap();
        store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE connections SET credential_binding=?1 WHERE connection_id=?2",
                (encode_reference_binding(CREDENTIAL).unwrap(), MAIL),
            )
        });
        let schema = json!({"type": "object"});
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: MAIL.into(),
                principal: OWNER.into(),
                name: "send_message".into(),
                title: None,
                schema_hash: crate::jcs::jcs_sha256(&schema).unwrap(),
                schema,
                risk: "write".into(),
                severity: "S1".into(),
                ask_first: true,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.database.with_file_name(name)
    }

    fn journal(&self) -> String {
        fs::read_to_string(self.path(journal::NAME)).unwrap()
    }

    fn descriptor(&self) -> StorageDescriptor {
        plexus_store_descriptor(self.database.to_str().unwrap())
    }

    fn restart(&mut self) {
        self.store = None;
        self.store = Some(Arc::new(PlexusStore::open(&self.descriptor()).unwrap()));
    }

    fn copy_store(&self) -> Scratch {
        let copy = Scratch::database("restrictions-copy");
        Connection::open(self.database.path())
            .unwrap()
            .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
            .unwrap();
        copy
    }

    /// Put an older database in place and start, with today's journals.
    fn restore(&mut self, copy: &Scratch) {
        self.store = None;
        for name in ["store.db", "store.db-wal", "store.db-shm"] {
            let _ = fs::remove_file(self.path(name));
        }
        fs::copy(copy.path(), self.database.path()).unwrap();
        self.restart();
    }

    fn call(&self, action: &str) -> String {
        let engine = GovernanceEngine::new(
            Arc::clone(self.store()),
            Arc::new(StubCredentialSource::default()),
            Arc::new(MockTransport::default()),
        )
        .with_scope_reader(Arc::new(LiveHead));
        let request = AuthorizationRequest::new(PLUGIN_CARRIER, &self.service, action, json!({}))
            .with_scope(head())
            .with_attributed_agent(AGENT);
        match engine.authorize(request) {
            Ok(_) => "runs".into(),
            Err(Denial::ActionRequestCreated { .. }) => "asks".into(),
            Err(denial) => denial.reason_code().into(),
        }
    }

    fn mail_blocked(&self) -> bool {
        self.store()
            .match_email_rules(
                OWNER,
                MAIL,
                "send_message",
                Some(AGENT),
                &account(),
                &[Target {
                    kind: TargetKind::Email,
                    value: FRIEND.into(),
                }],
                None,
            )
            .unwrap()
            .first_deny()
            .is_some()
    }

    fn policy(&self, selector: &str, effect: &str, expires_at: Option<i64>) -> Outcome {
        self.store()
            .set_policy(OWNER, &self.service, selector, effect, expires_at)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    fn deny(&self, target: RuleTarget) -> Outcome {
        self.store()
            .add_target_rule(
                OWNER,
                &self.service,
                &NewTargetRule {
                    holder: RuleHolder::AnyLocal,
                    action: "*".into(),
                    target,
                    effect: RuleEffect::Deny,
                    made_by: RuleOrigin::App,
                },
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    fn choose(&self, name: &str, off: Option<bool>, label: Option<ToolChoiceLabel>) -> Outcome {
        let revision = self
            .store()
            .server_tools(OWNER, &self.service)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|row| row.name == name)
            .unwrap()
            .revision;
        self.store()
            .set_server_tool(
                OWNER,
                &self.service,
                ToolChoice {
                    name,
                    off,
                    label,
                    revision: Some(&revision),
                },
                "desktop",
            )
            .map(|outcome| outcome.unwrap())
            .map_err(|error| error.to_string())
    }

    fn count(&self, sql: &str) -> i64 {
        Connection::open(self.database.path())
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// Everything a replay could touch.
    fn contents(&self) -> String {
        Connection::open(self.database.path())
            .unwrap()
            .query_row(
                "SELECT json_array(
                    (SELECT json_group_array(json_array(policy_id,effect,expires_at,generation)) FROM policies),
                    (SELECT json_group_array(json_array(rule_id,revoked_at_ms)) FROM target_rules),
                    (SELECT json_group_array(json_array(rule_id,revoked_at_ms)) FROM email_rules),
                    (SELECT json_group_array(json_array(action,off,label_override,set_at_ms)) FROM connection_tool_choices),
                    (SELECT json_group_array(json_array(connection_id,generation)) FROM connections),
                    (SELECT json_group_array(json_array(name,tool_label,generation)) FROM catalog_actions))",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }
}

type Outcome = Result<(), String>;

struct Kind {
    name: &'static str,
    set: fn(&Computer) -> Outcome,
    lift: fn(&Computer) -> Outcome,
    in_force: fn(&Computer) -> bool,
    /// Counts the restriction's rows, for a connection nobody can call yet.
    rows: &'static str,
}

const KINDS: &[Kind] = &[
    Kind {
        name: "blocking policy",
        set: |c| c.policy(LOOK, "block", None),
        lift: |c| c.policy(LOOK, "allow", None),
        in_force: |c| c.call(LOOK) == "policy_blocked",
        rows: "SELECT count(*) FROM policies WHERE effect<>'allow'",
    },
    Kind {
        name: "ask-first policy for every action, removed",
        set: |c| c.policy("*", "ask_first", None),
        lift: |c| {
            for policy in c.store().list_policies(OWNER, None).unwrap() {
                c.store()
                    .remove_policy(OWNER, &policy.policy_id)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        },
        in_force: |c| c.call(LOOK) == "asks",
        rows: "SELECT count(*) FROM policies WHERE effect<>'allow'",
    },
    Kind {
        name: "deny rule",
        set: |c| c.deny(RuleTarget::Action),
        lift: |c| {
            for rule in c.store().list_target_rules(OWNER, None).unwrap() {
                c.store()
                    .revoke_target_rule(OWNER, &rule.rule_id)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        },
        in_force: |c| c.call(LOOK) == "target_denied",
        rows: "SELECT count(*) FROM target_rules WHERE revoked_at_ms IS NULL",
    },
    Kind {
        name: "email block",
        set: |c| {
            c.store()
                .add_email_rules(
                    OWNER,
                    &[ReviewedAccount::new(MAIL, &account())],
                    &[sign_in()],
                    AGENT,
                    &Recipients::Exact(FRIEND.into()),
                    RuleEffect::Deny,
                    target_rules::owner_rule_actor(OWNER),
                    None,
                )
                .map(|outcome| assert_eq!(outcome.unwrap().rules.len(), 1))
                .map_err(|error| error.to_string())
        },
        lift: |c| {
            for rule in c.store().list_email_rules(OWNER, None).unwrap() {
                c.store()
                    .revoke_email_rule_audited(
                        OWNER,
                        &rule.rule_id,
                        target_rules::owner_rule_actor(OWNER),
                    )
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        },
        in_force: Computer::mail_blocked,
        rows: "SELECT count(*) FROM email_rules WHERE revoked_at_ms IS NULL",
    },
    Kind {
        name: "switched-off tool",
        set: |c| c.choose(LOOK, Some(true), None),
        lift: |c| c.choose(LOOK, Some(false), None),
        in_force: |c| c.call(LOOK) == "catalog_action_disabled",
        rows: "SELECT count(*) FROM connection_tool_choices WHERE off=1",
    },
    Kind {
        name: "stricter label",
        set: |c| c.choose(LOOK, None, Some(ToolChoiceLabel::Write)),
        lift: |c| c.choose(LOOK, None, Some(ToolChoiceLabel::Read)),
        in_force: |c| c.call(LOOK) == "asks",
        rows: "SELECT count(*) FROM connection_tool_choices WHERE label_override='write'",
    },
];

fn mail_manifest() -> Value {
    json!({"schema_version": 1, "key": "gmail", "name": "Gmail", "description": "Fixture",
        "tier": "S1", "reuse_path": "mcp_direct", "reuse_rationale": "Fixture", "tools": "from_server",
        "transport": {"kind": "mcp_remote", "url": "https://example.test/mcp"},
        "auth": {"mode": "oauth", "oauth": {"profile_id": "google-workspace"}},
        "credential_bindings": [{"key": "Authorization", "prefix": "Bearer ", "placement": "header",
            "ref_role": "primary", "required": true}],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": [{"name": "send_message", "risk": "write", "ask_first": true,
            "email_send": true, "words": {"to": "send email to", "does": "sends email"},
            "args_allowed": ["to", "cc", "bcc", "subject", "body"]}],
        "defaults": {"ask_first_risk": ["write"]}, "availability": "ga"})
}

#[test]
fn a_restriction_the_restored_store_lacks_refuses_the_call_again() {
    for kind in KINDS {
        let mut computer = Computer::new();
        assert!(!(kind.in_force)(&computer), "{}", kind.name);
        let before = computer.copy_store();
        (kind.set)(&computer).unwrap();
        assert!((kind.in_force)(&computer), "{}", kind.name);
        let recorded = computer.journal();

        computer.restore(&before);
        assert!((kind.in_force)(&computer), "{}", kind.name);
        assert_eq!(computer.journal(), recorded, "{}", kind.name);

        // The next start finds nothing to do.
        let contents = computer.contents();
        computer.restart();
        assert_eq!(computer.contents(), contents, "{}", kind.name);
        assert_eq!(computer.journal(), recorded, "{}", kind.name);
    }
}

#[test]
fn a_lifted_restriction_stays_lifted_unless_the_restored_store_still_has_it() {
    for kind in KINDS {
        let mut computer = Computer::new();
        let before = computer.copy_store();
        (kind.set)(&computer).unwrap();
        let set = computer.copy_store();
        (kind.lift)(&computer).unwrap();
        assert!(!(kind.in_force)(&computer), "{}", kind.name);
        let recorded = computer.journal();

        computer.restore(&before);
        assert!(!(kind.in_force)(&computer), "{}", kind.name);
        computer.restore(&set);
        assert!((kind.in_force)(&computer), "{}", kind.name);
        assert_eq!(computer.journal(), recorded, "{}", kind.name);

        // Setting it again is the person's last word, although the store
        // already had it.
        (kind.set)(&computer).unwrap();
        computer.restore(&before);
        assert!((kind.in_force)(&computer), "{}", kind.name);
    }
}

#[test]
fn a_connection_made_again_under_the_same_id_starts_without_old_restrictions() {
    for kind in KINDS {
        let mut computer = Computer::new();
        (kind.set)(&computer).unwrap();
        let store = computer.store();
        for id in [computer.service.as_str(), MAIL] {
            for grant in store.list_grants(OWNER, id).unwrap() {
                store.revoke_grant(OWNER, &grant.grant_id).unwrap();
            }
            assert!(
                matches!(
                    store.delete_connection(OWNER, id, true).unwrap(),
                    DeleteConnectionOutcome::Deleted { .. }
                ),
                "{id}"
            );
        }
        // The time a connection was made tells it from the earlier one.
        std::thread::sleep(std::time::Duration::from_millis(3));
        store
            .insert_connection(
                OWNER,
                &computer.service,
                &computer.manifest.key,
                "active",
                &json!({}),
            )
            .unwrap();
        computer.list_tools();
        computer.add_mail();
        let made_again = computer.copy_store();
        computer.restart();
        assert_eq!(computer.count(kind.rows), 0, "{}", kind.name);
        computer.restore(&made_again);
        assert_eq!(computer.count(kind.rows), 0, "{}", kind.name);
    }
}

#[test]
fn a_policy_set_before_its_connection_ends_with_it() {
    let mut computer = Computer::new();
    let store = computer.store();
    let make = |store: &PlexusStore| {
        store
            .insert_connection(OWNER, "later", "gmail", "active", &json!({}))
            .unwrap()
    };
    let before = computer.copy_store();
    store
        .set_policy(OWNER, "later", "*", "block", None)
        .unwrap();
    let policies = "SELECT count(*) FROM policies WHERE connection_id='later'";
    computer.restore(&before);
    assert_eq!(computer.count(policies), 1);

    make(computer.store());
    computer
        .store()
        .delete_connection(OWNER, "later", true)
        .unwrap();
    computer.restart();
    assert_eq!(computer.count(policies), 0);
}

#[test]
fn a_temporary_restriction_keeps_its_end() {
    let mut computer = Computer::new();
    let before = computer.copy_store();
    let later = now_ms() + 3_600_000;
    computer.policy(LOOK, "block", Some(later)).unwrap();
    computer.restore(&before);
    assert_eq!(computer.call(LOOK), "policy_blocked");
    assert_eq!(computer.count("SELECT expires_at FROM policies"), later);

    let soon = now_ms() + 20;
    computer.policy(LOOK, "block", Some(soon)).unwrap();
    while now_ms() <= soon {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    computer.restore(&before);
    assert_eq!(computer.call(LOOK), "runs");
    assert_eq!(computer.count("SELECT count(*) FROM policies"), 0);
}

#[test]
fn the_first_start_records_what_an_existing_store_restricts() {
    let mut computer = Computer::new();
    let before = computer.copy_store();
    // An ask-first policy for everything and one for the tool would share the
    // tool's call, so every other kind goes in.
    computer.policy(LOOK, "block", None).unwrap();
    computer
        .policy("wipe", "block", Some(now_ms() - 1))
        .unwrap();
    for kind in KINDS.iter().skip(2) {
        (kind.set)(&computer).unwrap();
    }
    // Written by Plexus when it imported a bot, so nobody's restriction.
    for (id, selector) in [
        ("github-import:app:agent-policy:close", "close"),
        ("agent-move:cut:import-policy:0", "reopen"),
    ] {
        computer
            .store()
            .insert_policy(&PolicyInput {
                policy_id: id.into(),
                principal: OWNER.into(),
                connection_id: computer.service.clone(),
                action_selector: selector.into(),
                effect: "block".into(),
                expires_at: None,
            })
            .unwrap();
    }
    computer.store = None;
    fs::remove_file(computer.path(journal::NAME)).unwrap();
    computer.restart();

    let kinds: Vec<String> = computer
        .journal()
        .lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).unwrap();
            assert!(line["restriction"].is_object(), "{line}");
            line["kind"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "policy",
            "deny_rule",
            "email_block",
            "tool_off",
            "tool_label"
        ]
    );
    let recorded = computer.journal();
    computer.restart();
    assert_eq!(computer.journal(), recorded);

    computer.restore(&before);
    for kind in KINDS.iter().skip(2) {
        assert_eq!(computer.count(kind.rows), 1, "{}", kind.name);
    }
    assert_ne!(computer.call(LOOK), "runs");

    // Once a person changes an import default, it is theirs.
    computer
        .policy("close", "ask_first", None)
        .expect("restrict the imported action");
    assert!(computer.journal().contains(r#""action_selector":"close""#));
}

#[test]
fn a_failed_append_fails_the_change_and_leaves_the_store_as_it_was() {
    for kind in KINDS {
        for lifting in [false, true] {
            let computer = Computer::new();
            if lifting {
                (kind.set)(&computer).unwrap();
            }
            let contents = computer.contents();
            let file = computer.path(journal::NAME);
            fs::remove_file(&file).unwrap();
            fs::create_dir(&file).unwrap();
            let change = if lifting { kind.lift } else { kind.set };
            assert!(change(&computer).is_err(), "{}", kind.name);
            assert_eq!(computer.contents(), contents, "{}", kind.name);
            assert_eq!((kind.in_force)(&computer), lifting, "{}", kind.name);
        }
    }
}

#[test]
fn putting_a_restriction_back_never_loosens_the_restored_store() {
    // The person let one action ask although everything is blocked. In the
    // restored store, only the block for everything exists yet.
    let mut computer = Computer::new();
    computer.policy("*", "block", None).unwrap();
    let blocked = computer.copy_store();
    computer.policy(LOOK, "ask_first", None).unwrap();
    assert_eq!(computer.call(LOOK), "asks");
    computer.restore(&blocked);
    assert_eq!(computer.call(LOOK), "policy_blocked");
    let contents = computer.contents();
    computer.restart();
    assert_eq!(computer.contents(), contents);

    // A stricter setting for the same subject stays, and one row covers the
    // longer of the two.
    let mut computer = Computer::new();
    computer
        .policy(LOOK, "block", Some(now_ms() + 3_600_000))
        .unwrap();
    let blocked = computer.copy_store();
    computer.policy(LOOK, "ask_first", None).unwrap();
    computer.restore(&blocked);
    assert_eq!(computer.call(LOOK), "policy_blocked");
    assert_eq!(
        computer.count("SELECT count(*) FROM policies WHERE effect='block' AND expires_at IS NULL"),
        1
    );

    let mut computer = Computer::new();
    computer
        .choose(LOOK, None, Some(ToolChoiceLabel::Destructive))
        .unwrap();
    let destructive = computer.copy_store();
    let contents = computer.contents();
    computer
        .choose(LOOK, None, Some(ToolChoiceLabel::Write))
        .unwrap();
    computer.restore(&destructive);
    assert_eq!(computer.contents(), contents);
}

#[test]
fn a_label_no_stricter_than_the_services_own_is_not_a_restriction() {
    let mut computer = Computer::new();
    let before = computer.copy_store();
    // The second choice must still be compared with the service's label, not
    // with the person's first one.
    for label in [ToolChoiceLabel::Read, ToolChoiceLabel::Write] {
        computer.choose("wipe", None, Some(label)).unwrap();
    }
    let recorded = computer.journal();
    assert_eq!(recorded.matches(r#""restriction":null"#).count(), 2);
    computer.restore(&before);
    assert_eq!(
        computer.count("SELECT count(*) FROM connection_tool_choices"),
        0
    );
    assert_eq!(computer.journal(), recorded);
}

#[test]
fn a_deny_rule_for_an_address_comes_back_whole() {
    let mut computer = Computer::new();
    let before = computer.copy_store();
    computer
        .deny(RuleTarget::Target {
            kind: TargetKind::Email,
            scope: TargetScope::Exact,
            value: FRIEND.into(),
        })
        .unwrap();
    let rules = computer.store().list_target_rules(OWNER, None).unwrap();
    assert_eq!(rules.len(), 1);
    computer.restore(&before);
    assert_eq!(
        computer.store().list_target_rules(OWNER, None).unwrap(),
        rules
    );
    let matches = computer
        .store()
        .match_target_rules(
            OWNER,
            &computer.service,
            LOOK,
            &RuleHolder::Agent(AGENT.into()),
            &[Target {
                kind: TargetKind::Email,
                value: FRIEND.into(),
            }],
        )
        .unwrap();
    assert!(matches!(&matches, TargetRuleMatches::Targets(_)));
    assert!(matches.first_deny().is_some());
}

/// A program from before this journal revokes rules without recording it.
#[test]
fn a_rule_an_older_program_revoked_stays_revoked() {
    let mut computer = Computer::new();
    computer.deny(RuleTarget::Action).unwrap();
    computer
        .store()
        .sql_for_test(|conn| conn.execute("UPDATE target_rules SET revoked_at_ms=9", []));
    computer.restart();
    assert_eq!(computer.call(LOOK), "runs");
}

/// The previous program reads four journals and refuses lines it doesn't know.
#[test]
fn the_previous_program_can_read_every_journal_it_knows() {
    fn readable<T>(path: &Path, parse: impl Fn(&[u8]) -> Result<T, String>) -> bool {
        crate::grant_journal::scan_records(path, parse, |_| Ok(())).is_ok()
    }
    let computer = Computer::new();
    for kind in KINDS {
        (kind.set)(&computer).unwrap();
        (kind.lift)(&computer).unwrap();
    }
    let mut names: Vec<String> = fs::read_dir(computer.database.owned_directory())
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".jsonl"))
        .collect();
    names.sort();
    let mut new = Vec::new();
    for name in names {
        let path = computer.path(&name);
        let ok = match name.as_str() {
            crate::grant_journal::NAME => readable(&path, crate::grant_journal::parse_record),
            crate::rule_journal::NAME => readable(&path, crate::rule_journal::parse_record),
            crate::label_journal::NAME => readable(&path, crate::label_journal::parse),
            crate::federated_journal::NAME => {
                readable(&path, crate::federated_journal::parse_record)
            }
            _ => {
                new.push(name);
                continue;
            }
        };
        assert!(ok, "{name}");
    }
    assert_eq!(new, [journal::NAME, crate::shared_deny_journal::NAME]);
}

#[test]
fn a_malformed_whole_line_refuses_the_start_and_a_torn_tail_does_not() {
    let mut computer = Computer::new();
    let before = computer.copy_store();
    computer.policy(LOOK, "block", None).unwrap();
    let whole = computer.journal();
    let file = computer.path(journal::NAME);
    let without_restriction =
        whole.replace(r#""restriction":{"effect":"block","expires_at":null},"#, "");
    assert_ne!(without_restriction, whole);
    for bad in [
        "not json\n",
        "{\"kind\":\"later_kind\"}\n",
        &without_restriction,
        &whole.replace("\"block\"", "\"allow\""),
    ] {
        computer.store = None;
        fs::write(&file, format!("{whole}{bad}")).unwrap();
        let Err(error) = PlexusStore::open(&computer.descriptor()) else {
            panic!("opened over {bad:?}");
        };
        assert!(
            error.to_string().contains("restrictions.jsonl line 2"),
            "{error}"
        );
        let issues = check_revocation_journals(computer.database.owned_directory());
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].path, file);
        assert_eq!(issues[0].malformed_line, Some(2));
    }
    fs::write(&file, format!("{whole}{{\"kind\":\"pol")).unwrap();
    computer.restore(&before);
    assert_eq!(computer.call(LOOK), "policy_blocked");
}

#[test]
fn an_import_carries_the_restrictions_to_the_new_store() {
    for kind in KINDS {
        let mut computer = Computer::new();
        let before = computer.copy_store();
        (kind.set)(&computer).unwrap();
        let recorded = computer.journal();
        computer.store = None;
        fs::copy(before.path(), computer.database.path()).unwrap();
        for name in ["store.db-wal", "store.db-shm"] {
            let _ = fs::remove_file(computer.path(name));
        }
        let destination = Scratch::database("restrictions-import");
        crate::import_store::import_store(computer.database.path(), destination.path()).unwrap();
        let journal = destination.with_file_name(journal::NAME);
        assert_eq!(fs::read_to_string(&journal).unwrap(), recorded);

        computer.database = destination;
        computer.restart();
        assert_eq!(computer.count(kind.rows), 1, "{}", kind.name);
        assert_eq!(computer.journal(), recorded, "{}", kind.name);
    }
}
