//! What happens to tools, permissions and open approvals when the service
//! behind a plugin changes its tool list.

use super::{ToolListChange, REMOVALS_FOR_CONNECTIONS};
use crate::catalog::CatalogReconciler;
use crate::consent_card::{
    ConsentCards, ElicitationCallError, ElicitationRoute, CONSENT_AWAIT, CONSENT_DETACH,
    CONSENT_REQUEST, CONSENT_WITHDRAW,
};
use crate::governance::{Denial, PolicyDenial};
use crate::manifest::{ingest_value, AppManifest, TargetKind};
use crate::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
use crate::scope::{CallScope, ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use crate::storage::catalog_plugins::{
    AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth, PluginCapability, PluginPackageAccess,
    ReviewedPlugin, OWNER, PLUGIN_CARRIER,
};
use crate::storage::target_rules::{NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget};
use crate::storage::{ServerToolRow, ToolChoice, ToolChoiceLabel};
use crate::targets::TargetScope;
use crate::test_scratch::Scratch;
use crate::{
    AuthorizationRequest, GovernanceEngine, GrantInput, MockTransport, PlexusStore, PolicyInput,
    StubCredentialSource,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const PACKAGE: &str = "@cortexkit/plugin-linear";
const ADDRESS: &str = "http://127.0.0.1/mcp";
const AGENT: &str = "agent-a";
const EDIT: &str = "edit_issue";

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

struct LiveHead;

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

fn manifest(address: &str, actions: Value) -> crate::manifest::IngestedManifest {
    ingest_value(json!({
        "schema_version": 1, "key": "cortexkit__linear", "name": "Linear", "description": "Fixture",
        "tier": "S2", "reuse_path": "mcp_direct", "reuse_rationale": "Fixture",
        "transport": {"kind": "mcp_remote", "url": address}, "auth": {"mode": "none"},
        "credential_bindings": [], "tools": "from_server", "actions_baseline": actions,
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "defaults": {"ask_first_risk": ["write", "destructive"]}, "availability": "ga"
    }))
    .unwrap()
}

struct Service {
    engine: GovernanceEngine<StubCredentialSource, MockTransport>,
    reconciler: CatalogReconciler,
    manifest: AppManifest,
    connection: String,
    scratch: Scratch,
}

impl Service {
    fn open() -> (Arc<PlexusStore>, Scratch) {
        let scratch = Scratch::database("service-tool-changes");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            scratch.path().to_str().unwrap(),
        ))
        .unwrap();
        (Arc::new(store), scratch)
    }

    fn over(
        store: Arc<PlexusStore>,
        scratch: Scratch,
        connection: String,
        manifest: AppManifest,
    ) -> Self {
        Self {
            engine: GovernanceEngine::new(
                Arc::clone(&store),
                Arc::new(StubCredentialSource::default()),
                Arc::new(MockTransport::default()),
            )
            .with_scope_reader(Arc::new(LiveHead)),
            reconciler: CatalogReconciler::new(
                store,
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            ),
            manifest,
            connection,
            scratch,
        }
    }

    /// A plugin installed from the catalog, granted to one Fonso.
    fn catalog_plugin(actions: Value) -> Self {
        let (store, scratch) = Self::open();
        let mut service = Self::over(
            store,
            scratch,
            "plugin-cortexkit__linear".into(),
            manifest(ADDRESS, actions.clone()).manifest,
        );
        service.install("1.0.0", ADDRESS, actions);
        service
            .store()
            .insert_grant(&GrantInput {
                grant_id: "admin".into(),
                principal: OWNER.into(),
                connection_id: service.connection.clone(),
                grantee_principal: OWNER.into(),
                risk_ceiling: "write".into(),
                action_selectors: vec!["*".into()],
                authority_kind: "connection_admin".into(),
                expires_at: None,
            })
            .unwrap();
        service
    }

    fn install(&mut self, version: &str, address: &str, actions: Value) {
        let manifest = manifest(address, actions);
        self.manifest = manifest.manifest.clone();
        self.store()
            .apply_catalog_plugins_with_access(
                version,
                &[ReviewedPlugin {
                    package: PACKAGE.into(),
                    version: version.into(),
                    manifest_sha256: format!("manifest-{version}"),
                    archive_sha256: format!("archive-{version}"),
                    key_provider: None,
                    scopes: Default::default(),
                    manifest,
                }],
                &BTreeSet::new(),
                &BTreeMap::from([(
                    PACKAGE.into(),
                    PluginPackageAccess {
                        capability: PluginCapability {
                            tag: "plugin:linear/v1".into(),
                            title: "Linear".into(),
                            summary: "Finds issues.".into(),
                            guide: "Guide".into(),
                        },
                        tool_names: BTreeSet::new(),
                        picks: Some(InstallPicks {
                            review_id: version.into(),
                            agent_ids: BTreeSet::from([AGENT.into()]),
                        }),
                    },
                )]),
            )
            .unwrap();
    }

    /// A server the person added by hand.
    fn added_server() -> Self {
        let (store, scratch) = Self::open();
        let outcome = store
            .add_mcp(
                AddedMcpManifest::new("Linear", ADDRESS, McpAuth::None).unwrap(),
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
        let manifest: AppManifest = store.sql_for_test(|conn| {
            crate::storage::catalog_plugins::installed_manifest(conn, &install)
        });
        let connection = applied.changed_connections[0].clone();
        Self::over(store, scratch, connection, manifest)
    }

    fn store(&self) -> &PlexusStore {
        self.engine.store()
    }

    fn try_lists(&self, tools: &[DiscoveredAction]) -> Result<(), crate::catalog::CatalogError> {
        self.reconciler.reconcile(
            OWNER,
            &McpConnection::new(&self.connection, &self.manifest.transport.url),
            &self.manifest,
            tools,
        )
    }

    /// The service answers a discovery with these tools.
    fn lists(&self, tools: &[DiscoveredAction]) {
        self.try_lists(tools).unwrap();
    }

    fn rows(&self) -> Vec<ServerToolRow> {
        self.store()
            .server_tools(OWNER, &self.connection)
            .unwrap()
            .unwrap()
    }

    fn row(&self, name: &str) -> ServerToolRow {
        self.rows()
            .into_iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("{name} is not listed"))
    }

    fn change(&self) -> Option<ToolListChange> {
        self.store()
            .latest_tool_list_change(OWNER, &self.connection)
            .unwrap()
    }

    fn changes(&self) -> i64 {
        self.count("SELECT count(*) FROM connection_tool_changes")
    }

    fn count(&self, sql: &str) -> i64 {
        self.store()
            .sql_for_test(|conn| conn.query_row(sql, [], |row| row.get(0)))
    }

    fn rule(&self, holder: RuleHolder, action: &str, target: RuleTarget, effect: RuleEffect) {
        self.store()
            .add_target_rule(
                OWNER,
                &self.connection,
                &NewTargetRule {
                    holder,
                    action: action.into(),
                    target,
                    effect,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
    }

    fn policy(&self, selector: &str, effect: &str) {
        self.store()
            .insert_policy(&PolicyInput {
                policy_id: format!("{selector}-{effect}"),
                principal: OWNER.into(),
                connection_id: self.connection.clone(),
                action_selector: selector.into(),
                effect: effect.into(),
                expires_at: None,
            })
            .unwrap();
    }

    fn choose(&self, name: &str, off: Option<bool>, label: Option<ToolChoiceLabel>) {
        let revision = self.row(name).revision;
        self.store()
            .set_server_tool(
                OWNER,
                &self.connection,
                ToolChoice {
                    name,
                    off,
                    label,
                    revision: Some(&revision),
                },
                "desktop",
            )
            .unwrap()
            .unwrap();
    }

    fn request(&self, action: &str) -> AuthorizationRequest {
        AuthorizationRequest::new(PLUGIN_CARRIER, &self.connection, action, json!({}))
            .with_scope(head())
            .with_attributed_agent(AGENT)
    }

    fn runs(&self, action: &str) -> bool {
        match self.engine.authorize(self.request(action)) {
            Ok(_) => true,
            Err(Denial::ActionRequestCreated { .. }) => false,
            Err(denial) => panic!("{action}: {denial:?}"),
        }
    }

    fn asks(&self, action: &str) -> String {
        match self.engine.authorize(self.request(action)) {
            Err(Denial::ActionRequestCreated { request_id }) => request_id,
            other => panic!("{action} should ask, got {:?}", other.map(|_| "a run")),
        }
    }

    fn refusal(&self, action: &str) -> String {
        self.engine
            .authorize(self.request(action))
            .map(|_| ())
            .unwrap_err()
            .reason_code()
            .to_owned()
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

fn read(name: &str) -> DiscoveredAction {
    tool(name, json!({"readOnlyHint": true}))
}

fn write(name: &str) -> DiscoveredAction {
    tool(name, json!({"readOnlyHint": false}))
}

fn destructive(name: &str) -> DiscoveredAction {
    tool(name, json!({"destructiveHint": true}))
}

/// The same tool with another input schema.
fn reshaped(mut tool: DiscoveredAction) -> DiscoveredAction {
    tool.input_schema = json!({"type": "object", "properties": {"team": {"type": "string"}}});
    tool
}

/// A service that replaced its whole list: 81 tools gone and 135 new, a
/// third of them read-only, a third writes and a third destructive.
fn linear_lists() -> (Vec<DiscoveredAction>, Vec<DiscoveredAction>) {
    let old = (0..81).map(|n| read(&format!("old_{n}"))).collect();
    let new = (0..135)
        .map(|n| match n % 3 {
            0 => read(&format!("new_{n}")),
            1 => write(&format!("new_{n}")),
            _ => destructive(&format!("new_{n}")),
        })
        .collect();
    (old, new)
}

#[test]
fn a_replaced_tool_list_is_usable_at_once_on_a_catalog_plugin() {
    let service = Service::catalog_plugin(json!([]));
    let (old, new) = linear_lists();
    service.lists(&old);
    assert_eq!(service.change(), None, "a first listing is not a change");

    let log = crate::test_log_capture::capture_logs(|| service.lists(&new));
    assert!(
        log.contains(
            "connection changed its tools connection_id=plugin-cortexkit__linear added_count=135 changed_count=0 removed_count=81"
        ),
        "{log}"
    );
    let rows = service.rows();
    assert_eq!(rows.len(), 135);
    assert!(rows.iter().all(|row| row.status == "active"), "{rows:?}");
    let change = service.change().unwrap();
    assert_eq!((change.added, change.changed, change.removed), (135, 0, 81));
    assert!(service.runs("new_0"), "a read runs");
    service.asks("new_1");
    service.asks("new_2");
    assert_eq!(service.refusal("old_0"), "catalog_action_disabled");

    // The same list again is not a change.
    service.lists(&new);
    assert_eq!(service.changes(), 1);
}

#[test]
fn the_same_replacement_is_held_on_an_added_server() {
    let service = Service::added_server();
    let (old, new) = linear_lists();
    service.lists(&old);
    assert!(service.rows().iter().all(|row| row.status == "active"));
    service.lists(&new);
    let rows = service.rows();
    assert_eq!(rows.len(), 135);
    assert!(
        rows.iter()
            .all(|row| row.held_reason.as_deref() == Some("new_tool_requires_approval")),
        "{rows:?}"
    );
    let change = service.change().unwrap();
    assert_eq!((change.added, change.changed, change.removed), (135, 0, 81));
    // Held tools are still listed, so finding them again is not a change.
    service.lists(&new);
    assert_eq!(service.changes(), 1);
}

#[test]
fn an_added_server_still_holds_a_changed_tool_and_keeps_its_rule() {
    let service = Service::added_server();
    service.lists(&[write(EDIT)]);
    service.rule(
        RuleHolder::AnyLocal,
        EDIT,
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    service.lists(&[reshaped(write(EDIT))]);
    assert_eq!(
        service.row(EDIT).held_reason.as_deref(),
        Some("tool_changed_requires_approval")
    );
    let change = service.change().unwrap();
    assert_eq!((change.added, change.changed, change.removed), (0, 1, 0));
    assert_eq!(
        service
            .store()
            .list_target_rules(OWNER, Some(&service.connection))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_changed_tool_asks_again_after_always_allow() {
    for holder in [RuleHolder::Agent(AGENT.into()), RuleHolder::AnyLocal] {
        for changed in [
            reshaped(write(EDIT)),
            tool(EDIT, json!({"readOnlyHint": false, "openWorldHint": true})),
        ] {
            let service = Service::catalog_plugin(json!([]));
            service.lists(&[read("other"), write(EDIT)]);
            service.rule(holder.clone(), EDIT, RuleTarget::Action, RuleEffect::Allow);
            assert!(service.runs(EDIT));
            let reserved = service.engine.authorize(service.request(EDIT)).unwrap();

            service.lists(&[read("other"), changed]);
            assert_eq!(service.row(EDIT).status, "active");
            service.asks(EDIT);
            assert!(service.runs("other"), "an unchanged read is unaffected");
            let outcome = service.engine.revalidate_and_dispatch(&reserved);
            assert_eq!(
                outcome.transmission,
                crate::TransmissionState::NotSent,
                "a call reserved under the rule is not sent: {outcome:?}"
            );
            assert_eq!(
                service.count(
                    "SELECT count(*) FROM audit_journal WHERE action='rule_revoke'
                        AND actor='plexus' AND reason_code='plugin_tool_changed'"
                ),
                1
            );
            let mut journaled = 0;
            crate::rule_journal::scan(
                &service
                    .scratch
                    .path()
                    .with_file_name(crate::rule_journal::NAME),
                |_| {
                    journaled += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(journaled, 1, "a restored store must not revive the rule");
        }
    }
}

#[test]
fn a_changed_tool_loses_its_exact_allow_policy() {
    let service = Service::catalog_plugin(json!([]));
    // A policy for every tool asks first; the person exempted this read.
    service.lists(&[read("search"), read("other")]);
    service.policy("*", "ask_first");
    service.policy("search", "allow");
    service.policy("other", "allow");
    assert!(service.runs("search"));

    service.lists(&[write("search"), read("other")]);
    assert_eq!(service.row("search").status, "active");
    service.asks("search");
    assert!(service.runs("other"), "an unchanged tool keeps its policy");
    assert_eq!(
        service.count(
            "SELECT count(*) FROM audit_journal WHERE action='remove_policy'
                AND actor='plexus' AND reason_code='plugin_tool_changed'"
        ),
        1
    );
    // The tool changing back does not bring the exemption back.
    service.lists(&[read("search"), read("other")]);
    service.asks("search");
}

/// "Let Fonsos ... without asking" for one tool that changes data. The person
/// allowed that tool as it was, so any change of it withdraws the setting.
#[test]
fn an_allowed_write_runs_without_a_card_until_the_tool_changes() {
    let service = Service::catalog_plugin(json!([]));
    let names = ["edit", "send", "remove", "other"];
    service.lists(&[
        write("edit"),
        write("send"),
        destructive("remove"),
        write("other"),
    ]);
    for name in names {
        service.asks(name);
    }
    for name in ["edit", "send", "remove"] {
        service.policy(name, "allow");
    }
    assert!(service.runs("edit"));
    assert!(service.runs("send"));
    service.asks("remove");
    service.asks("other");

    // One tool takes other input now, the other can delete.
    service.lists(&[
        reshaped(write("edit")),
        destructive("send"),
        destructive("remove"),
        write("other"),
    ]);
    service.asks("edit");
    service.asks("send");

    // A setting for every tool doesn't stop a change from asking.
    service.policy("*", "allow");
    for name in names {
        service.asks(name);
    }
}

#[test]
fn refusals_and_rules_for_every_tool_survive_a_change() {
    let names = ["denied", "blocked", "wildcard", "hidden"];
    let service = Service::catalog_plugin(json!([]));
    service.lists(&names.map(write));
    service.rule(
        RuleHolder::Agent(AGENT.into()),
        "denied",
        RuleTarget::Action,
        RuleEffect::Deny,
    );
    service.policy("blocked", "block");
    service.rule(
        RuleHolder::AnyLocal,
        "*",
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    service.choose("hidden", Some(true), None);

    service.lists(&names.map(|name| reshaped(write(name))));
    assert_eq!(service.refusal("denied"), "target_denied");
    assert_eq!(service.refusal("blocked"), "policy_blocked");
    assert!(service.runs("wildcard"));
    assert_eq!(service.row("hidden").status, "off");
    assert_eq!(service.refusal("hidden"), "catalog_action_disabled");

    // No wildcard rule speaks for a tool its server calls destructive.
    service.lists(&names.map(|name| reshaped(destructive(name))));
    service.asks("wildcard");
}

#[test]
fn a_changed_tool_keeps_only_a_label_at_least_as_strict_as_its_servers() {
    let service = Service::catalog_plugin(json!([]));
    let names = ["loosened", "equal", "tightened", "unclassified"];
    let tools = || {
        [
            write("loosened"),
            write("equal"),
            write("tightened"),
            tool("unclassified", Value::Null),
        ]
    };
    service.lists(&tools());
    service.choose("loosened", None, Some(ToolChoiceLabel::Read));
    service.choose("equal", None, Some(ToolChoiceLabel::Write));
    service.choose("tightened", None, Some(ToolChoiceLabel::Destructive));
    service.choose("unclassified", None, Some(ToolChoiceLabel::Read));
    assert!(service.runs("loosened"));

    // The same list again changes nothing the person chose.
    service.lists(&tools());
    assert_eq!(service.row("loosened").label, "read");

    service.lists(&tools().map(reshaped));
    let labels = names.map(|name| {
        let row = service.row(name);
        (row.label, row.label_source)
    });
    let label = |label: &str, source: &str| (label.to_owned(), source.to_owned());
    assert_eq!(
        labels,
        [
            label("write", "server"),
            label("write", "you"),
            label("destructive", "you"),
            label("unclassified", "server"),
        ]
    );
    service.asks("loosened");
}

#[test]
fn a_tool_relabelled_from_destructive_to_read_follows_its_new_label() {
    let service = Service::catalog_plugin(json!([]));
    service.lists(&[destructive("plain"), destructive("marked")]);
    service.choose("marked", None, Some(ToolChoiceLabel::Destructive));
    service.asks("plain");
    service.lists(&[read("plain"), read("marked")]);
    assert!(service.runs("plain"));
    assert_eq!(service.row("marked").label, "destructive");
    service.asks("marked");
}

#[test]
fn credential_and_unreviewable_mail_tools_stay_held() {
    let mail = |schema: Value| {
        let mut tool = write("send_mail");
        tool.input_schema = schema;
        tool
    };
    let reviewed = json!({"type": "object", "required": ["to"],
        "properties": {"to": {"type": "string"}, "body": {"type": "string"}}});
    let renamed = json!({"type": "object", "required": ["recipient"],
        "properties": {"recipient": {"type": "string"}, "body": {"type": "string"}}});
    let mut reworded = reviewed.clone();
    reworded["properties"]["subject"] = json!({"type": "string"});

    let service = Service::catalog_plugin(json!([
        {"name": "send_mail", "risk": "write", "targets": [{"pointer": "/to", "kind": "email"}],
         "words": {"to": "send mail to", "does": "sends mail"}},
        {"name": "export_key", "risk": "write", "returns_credentials": true}
    ]));
    service.lists(&[mail(reviewed)]);
    assert_eq!(service.row("send_mail").status, "active");
    service.rule(
        RuleHolder::AnyLocal,
        "send_mail",
        RuleTarget::Target {
            kind: TargetKind::Email,
            scope: TargetScope::Exact,
            value: "zoe@example.com".into(),
        },
        RuleEffect::Allow,
    );
    let send = || {
        let mut request = service.request("send_mail");
        request.args = json!({"to": "zoe@example.com"});
        service.engine.authorize(request)
    };
    assert!(send().is_ok());

    service.lists(&[
        mail(renamed),
        read("export_key"),
        read("get_connection_string"),
    ]);
    for (name, reason) in [
        ("send_mail", "recipient_schema_requires_review"),
        ("export_key", "credential_returning_tool"),
        ("get_connection_string", "credential_returning_tool"),
    ] {
        assert_eq!(service.row(name).held_reason.as_deref(), Some(reason));
        assert_eq!(service.refusal(name), "catalog_action_quarantined");
    }

    // Once the recipients can be reviewed again the tool is usable, but in a
    // form the person never allowed.
    service.lists(&[mail(reworded), read("export_key")]);
    assert_eq!(service.row("send_mail").status, "active");
    assert_eq!(service.row("export_key").status, "held");
    assert!(matches!(send(), Err(Denial::ActionRequestCreated { .. })));
}

/// A request pins the tool's input schema only, so neither a change to the
/// annotations nor a new server address would invalidate it on its own.
#[test]
fn an_approval_for_the_earlier_tool_cannot_run_the_changed_one() {
    let relabelled = destructive(EDIT);
    assert_eq!(relabelled.input_schema, write(EDIT).input_schema);
    for approved_first in [false, true] {
        for moved in [false, true] {
            let mut service = Service::catalog_plugin(json!([]));
            service.lists(&[write(EDIT)]);
            let id = service.asks(EDIT);
            if approved_first {
                assert!(service
                    .store()
                    .decide_action_request(OWNER, &id, true, "test")
                    .unwrap());
            }
            if moved {
                service.install("2.0.0", "http://127.0.0.1:81/mcp", json!([]));
                assert_eq!(service.row(EDIT).status, "held", "until it is listed again");
                assert_eq!(service.refusal(EDIT), "catalog_action_quarantined");
                service.lists(&[write(EDIT)]);
            } else {
                service.lists(std::slice::from_ref(&relabelled));
            }
            assert_eq!(service.row(EDIT).status, "active");
            let refused = if approved_first {
                service
                    .engine
                    .authorize(service.request(EDIT).approved_from(id.clone()))
                    .map(|_| ())
                    .unwrap_err()
            } else {
                service
                    .engine
                    .approve_request(OWNER, &id, OWNER)
                    .map(|_| ())
                    .unwrap_err()
            };
            assert!(
                matches!(refused, Denial::Policy(PolicyDenial::ApprovalWithdrawn)),
                "{refused:?}"
            );
            assert!(service.engine.transport().requests().is_empty());
            assert_ne!(service.asks(EDIT), id, "the call asks afresh");
        }
    }
}

#[test]
fn tools_held_by_the_earlier_behavior_become_active_at_the_next_discovery() {
    let service = Service::catalog_plugin(json!([]));
    let tools = [
        read("first"),
        read("held_new"),
        write("held_changed"),
        read("held_off"),
    ];
    service.lists(&tools);
    service.choose("held_off", Some(true), None);
    service.rule(
        RuleHolder::AnyLocal,
        "held_changed",
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    service.store().sql_for_test(|conn| {
        conn.execute_batch(
            "UPDATE catalog_actions SET status='quarantined',
                quarantine_reason='new_tool_requires_approval',
                tool_pinned_schema_hash=NULL, tool_pinned_annotations_hash=NULL
             WHERE name IN ('held_new','held_off');
             UPDATE catalog_actions SET status='quarantined',
                quarantine_reason='tool_changed_requires_approval',
                tool_pinned_schema_hash='sha256:earlier' WHERE name='held_changed';",
        )
    });
    assert_eq!(service.refusal("held_new"), "catalog_action_quarantined");

    service.lists(&tools);
    assert!(service.runs("held_new"));
    assert_eq!(service.row("held_off").status, "off");
    assert_eq!(service.row("held_changed").status, "active");
    service.asks("held_changed");
    let held = service.count("SELECT count(*) FROM catalog_actions WHERE status<>'active'");
    assert_eq!(held, 0);
}

#[test]
fn a_connection_without_a_readable_catalog_install_holds() {
    for damage in [
        "DELETE FROM catalog_plugin_installs",
        "UPDATE catalog_plugin_installs SET package='@local/plugin-linear'",
        "UPDATE catalog_plugin_installs SET package=CAST('@cortexkit/plugin-linear' AS BLOB)",
        "UPDATE catalog_plugin_installs SET key='another'",
        "UPDATE app_manifests SET plugin_package=NULL",
    ] {
        let service = Service::catalog_plugin(json!([]));
        service.lists(&[read("search")]);
        service
            .store()
            .sql_for_test(|conn| conn.execute_batch(damage));
        service.lists(&[reshaped(read("search")), read("added")]);
        assert_eq!(
            service.row("search").held_reason.as_deref(),
            Some("tool_changed_requires_approval"),
            "{damage}"
        );
        assert_eq!(
            service.row("added").held_reason.as_deref(),
            Some("new_tool_requires_approval"),
            "{damage}"
        );
    }
}

#[test]
fn a_returning_tool_keeps_its_permissions_only_when_it_is_unchanged() {
    for changed in [false, true] {
        let service = Service::catalog_plugin(json!([]));
        service.lists(&[read("other"), write(EDIT)]);
        service.choose(EDIT, None, Some(ToolChoiceLabel::Read));
        service.lists(&[read("other")]);
        assert_eq!(service.refusal(EDIT), "catalog_action_disabled");
        let returned = if changed {
            reshaped(write(EDIT))
        } else {
            write(EDIT)
        };
        service.lists(&[read("other"), returned]);
        let change = service.change().unwrap();
        assert_eq!((change.added, change.changed, change.removed), (1, 0, 0));
        assert_eq!(service.row(EDIT).status, "active");
        assert_eq!(service.runs(EDIT), !changed);
    }
}

#[test]
fn a_removed_tool_names_the_day_until_it_returns() {
    // 21 December 2026, 12:00 UTC.
    const REMOVED: i64 = 1_797_854_400_000;
    const DAY: i64 = 86_400_000;
    let service = Service::catalog_plugin(json!([]));
    let removal = |now| {
        service
            .store()
            .tool_removal(OWNER, &service.connection, "search", now, "utc")
            .unwrap()
    };
    service.lists(&[read("search"), read("other")]);
    assert_eq!(removal(REMOVED), None);
    service.lists(&[read("other")]);
    service.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE connection_tool_changes SET changed_at_ms=?1",
            [REMOVED],
        )
    });
    let found = removal(REMOVED + DAY).unwrap();
    assert_eq!(found.at_ms, REMOVED);
    assert_eq!(found.day, "21 December");
    assert_eq!(removal(REMOVED + 30 * DAY).unwrap().day, "21 December 2026");
    service.lists(&[read("search"), read("other")]);
    assert_eq!(removal(REMOVED + DAY), None);
}

#[test]
fn catalog_removed_history_uses_connection_indexes_and_only_lists_still_missing_tools() {
    let service = Service::catalog_plugin(json!([]));
    service.lists(&[read("keep"), read("older"), read("newer"), read("off")]);
    service.choose("off", Some(true), None);
    service.lists(&[read("keep"), read("newer")]);
    service.lists(&[read("keep")]);
    service.store().sql_for_test(|conn| {
        conn.execute("UPDATE connection_tool_changes SET changed_at_ms=change_id * 86400000", [])?;
        let query = format!("EXPLAIN QUERY PLAN {REMOVALS_FOR_CONNECTIONS}");
        let mut stmt = conn.prepare(&query)?;
        let plan = stmt.query_map((OWNER, "[]", 0, "utc"), |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        println!("{}", plan.join("\n"));
        assert!(plan.iter().any(|step| step.contains("SEARCH c USING INDEX connection_tool_changes_newest (principal=? AND connection_id=?)")), "{plan:?}");
        assert!(plan.iter().any(|step| step.starts_with("SEARCH catalog_actions USING INDEX")), "{plan:?}");
        Ok(())
    });
    let removals = |eligible: &[&str]| {
        service
            .store()
            .tool_removals_for_connections(OWNER, eligible, 0, "utc")
            .unwrap()
    };
    let all = removals(&["neighbour", &service.connection]);
    let names: Vec<_> = all.iter().map(|(_, action, _)| action.as_str()).collect();
    assert_eq!(names, ["newer", "older"]);
    assert!(all[0].2.at_ms > all[1].2.at_ms);
    assert!(removals(&["neighbour"]).is_empty());

    service.lists(&[read("keep"), read("newer")]);
    let all = removals(&[&service.connection]);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].1, "older");
}

#[test]
fn only_the_newest_twenty_changes_of_each_connection_are_kept() {
    let service = Service::catalog_plugin(json!([]));
    service.store().sql_for_test(|conn| {
        conn.execute_batch(
            "INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
             VALUES ('direct','neighbour','cortexkit__linear','active',1,1);
             INSERT INTO connection_tool_changes
                (principal,connection_id,changed_at_ms,added,changed,removed)
             VALUES ('direct','neighbour',1,'[\"a\"]','[]','[]');",
        )
    });
    service.lists(&[read("base")]);
    for n in 0..25 {
        service.lists(&[read("base"), read(&format!("tool_{n}"))]);
    }
    assert_eq!(
        service
            .count("SELECT count(*) FROM connection_tool_changes WHERE connection_id<>'neighbour'"),
        20
    );
    assert_eq!(
        service
            .count("SELECT count(*) FROM connection_tool_changes WHERE connection_id='neighbour'"),
        1
    );
    let newest: String = service.store().sql_for_test(|conn| {
        conn.query_row(
            "SELECT added FROM connection_tool_changes WHERE connection_id<>'neighbour'
             ORDER BY change_id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(newest, r#"["tool_24"]"#);
}

#[test]
fn a_reconcile_that_fails_halfway_changes_nothing() {
    let service = Service::catalog_plugin(json!([]));
    service.lists(&[write(EDIT), read("old")]);
    service.choose(EDIT, None, Some(ToolChoiceLabel::Read));
    service.rule(
        RuleHolder::AnyLocal,
        EDIT,
        RuleTarget::Action,
        RuleEffect::Allow,
    );
    service.policy(EDIT, "allow");
    let state = || {
        service.store().sql_for_test(|conn| {
            [
                "SELECT json_group_array(json_array(name,status,schema_hash,generation,tool_label,
                    tool_pinned_schema_hash)) FROM catalog_actions",
                "SELECT json_group_array(json_array(rule_id,revoked_at_ms)) FROM target_rules",
                "SELECT json_group_array(policy_id) FROM policies",
                "SELECT json_group_array(json_array(action,label_override)) FROM connection_tool_choices",
                "SELECT json_group_array(json_array(status,generation)) FROM connections",
                "SELECT json_group_array(change_id) FROM connection_tool_changes",
                "SELECT json_group_array(journal_id) FROM audit_journal",
            ]
            .into_iter()
            .map(|sql| conn.query_row(sql, [], |row| row.get::<_, String>(0)))
            .collect::<rusqlite::Result<Vec<_>>>()
        })
    };
    let before = state();
    // Revoking the rule is the last write of all.
    service.store().sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER refuse_revoke BEFORE UPDATE OF revoked_at_ms ON target_rules
             BEGIN SELECT RAISE(ABORT,'test failure'); END;",
        )
    });
    let changed = [reshaped(write(EDIT)), read("new")];
    assert!(service.try_lists(&changed).is_err());
    assert_eq!(state(), before);

    service
        .store()
        .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER refuse_revoke"));
    service.lists(&changed);
    assert_ne!(state(), before);
    service.asks(EDIT);
}

#[test]
fn a_label_dropped_with_the_tools_earlier_form_is_recorded_as_lifted() {
    let service = Service::catalog_plugin(json!([]));
    service.lists(&[read("other"), read(EDIT)]);
    service.choose(EDIT, None, Some(ToolChoiceLabel::Write));
    service.lists(&[read("other"), reshaped(destructive(EDIT))]);
    let row = service.row(EDIT);
    assert_eq!(
        (row.label.as_str(), row.label_source.as_str()),
        ("destructive", "server")
    );
    let journal = std::fs::read_to_string(
        service
            .scratch
            .with_file_name(crate::restriction_journal::NAME),
    )
    .unwrap();
    let restrictions: Vec<Value> = journal
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["restriction"].take())
        .collect();
    assert_eq!(
        restrictions,
        [json!({"label": "write", "set_by": "desktop"}), Value::Null]
    );
}

impl Service {
    fn total_changes(&self) -> u64 {
        self.store().sql_for_test(|conn| Ok(conn.total_changes()))
    }

    fn overview_signal(&self) -> u64 {
        self.store()
            .subscribe_connections_overview()
            .borrow()
            .structure
    }

    fn last_seen(&self) -> Option<i64> {
        self.store()
            .catalog_last_seen_at(OWNER, &self.connection)
            .unwrap()
    }

    fn age(&self, to: i64) {
        self.store().sql_for_test(|conn| {
            conn.execute("UPDATE catalog_actions SET last_seen_at_ms=?1", [to])
        });
    }

    fn reservations(&self, status: &str) -> i64 {
        self.count(&format!(
            "SELECT count(*) FROM reservations WHERE status='{status}'"
        ))
    }
}

/// Tools that use every column a server's list can fill.
fn described_tools() -> Vec<DiscoveredAction> {
    let mut search = tool(
        "search",
        json!({"readOnlyHint": true, "openWorldHint": true}),
    );
    search.title = Some("Search".into());
    search.description = Some("Finds issues.".into());
    search.output_schema = Some(json!({"type": "object"}));
    vec![
        search,
        write(EDIT),
        destructive("remove"),
        tool("unclassified", Value::Null),
        read("export_key"),
        read("hidden"),
    ]
}

#[test]
fn listing_a_plugins_same_tools_again_writes_nothing_and_wakes_nobody() {
    let service = Service::catalog_plugin(json!([
        {"name": "export_key", "risk": "write", "returns_credentials": true}
    ]));
    let mut tools = described_tools();
    service.lists(&tools);
    service.choose("hidden", Some(true), None);
    service.choose(EDIT, None, Some(ToolChoiceLabel::Read));
    assert_eq!(service.row("export_key").status, "held");
    // Rows as an earlier run of the program left them.
    service.age(1);
    assert_eq!(
        service.last_seen(),
        Some(1),
        "the rows count, not the memory"
    );

    let mut woken = service.store().subscribe_connections_overview();
    woken.borrow_and_update();
    let before = service.total_changes();
    let listed_from = crate::storage::now_ms();
    service.lists(&tools);
    assert_eq!(service.total_changes(), before);
    assert!(!woken.has_changed().unwrap());
    assert!(service.last_seen().unwrap() >= listed_from);

    // One tool of the six is described in other words.
    let generation = "SELECT generation FROM catalog_actions WHERE name='search'";
    let earlier = service.count(generation);
    tools[0].description = Some("Finds issues and projects.".into());
    let signal = service.overview_signal();
    service.lists(&tools);
    assert_eq!(service.total_changes(), before + 1);
    assert_eq!(service.overview_signal(), signal + 1);
    assert_eq!(service.count(generation), earlier, "calls pin no wording");
    assert_eq!(
        service.row("search").description.as_deref(),
        Some("Finds issues and projects.")
    );
    let written = format!(
        "SELECT count(*) FROM catalog_actions WHERE last_seen_at_ms>={listed_from} AND name='search'"
    );
    assert_eq!(service.count(&written), 1);
    assert_eq!(
        service.count("SELECT count(*) FROM catalog_actions WHERE last_seen_at_ms=1"),
        5
    );
}

#[test]
fn a_failed_listing_of_a_plugin_leaves_the_time_of_the_last_one() {
    let service = Service::catalog_plugin(json!([]));
    service.lists(&[write(EDIT)]);
    service.age(1);
    assert!(service.try_lists(&[]).is_err());
    let moved = manifest("http://127.0.0.1:81/mcp", json!([])).manifest;
    assert!(service
        .reconciler
        .reconcile(
            OWNER,
            &McpConnection::new(&service.connection, &moved.transport.url),
            &moved,
            &[write(EDIT)],
        )
        .is_err());
    assert_eq!(service.last_seen(), Some(1), "the list was refused");

    service.store().sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER refuse_history BEFORE INSERT ON connection_tool_changes
             BEGIN SELECT RAISE(ABORT,'test failure'); END;",
        )
    });
    assert!(service.try_lists(&[write(EDIT), read("new")]).is_err());
    assert_eq!(service.last_seen(), Some(1), "nothing was committed");
}

/// Neither tool's row changes, but a call was reserved since it was written.
#[test]
fn an_unchanged_listing_still_withdraws_reservations_of_tools_nobody_may_use() {
    let off = Service::catalog_plugin(json!([]));
    off.lists(&[read("search")]);
    off.engine.authorize(off.request("search")).unwrap();
    off.choose("search", Some(true), None);

    let held = Service::added_server();
    held.lists(&[read("search")]);
    held.engine.authorize(held.request("search")).unwrap();
    held.lists(&[reshaped(read("search"))]);
    assert_eq!(held.row("search").status, "held");

    for (service, tool) in [(off, read("search")), (held, reshaped(read("search")))] {
        assert_eq!(service.reservations("invalidated"), 1);
        service
            .store()
            .sql_for_test(|conn| conn.execute("UPDATE reservations SET status='reserved'", []));
        let status = service.row("search").status;
        let before = service.total_changes();
        service.lists(std::slice::from_ref(&tool));
        assert_eq!(service.reservations("invalidated"), 1, "{status}");
        assert_eq!(service.total_changes(), before + 1, "only the reservation");
        assert_eq!(service.row("search").status, status);

        // The same for a watch that runs although nobody may use the tool.
        service.store().sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO trigger_subscriptions (subscription_id,principal,connection_id,action,
                    schema_hash,cadence_s,cursor_kind,status,created_at_ms)
                 SELECT 'watch',principal,connection_id,name,schema_hash,60,'sync_token','active',1
                 FROM catalog_actions",
                [],
            )
        });
        service.lists(&[tool]);
        let stopped = service.count(
            "SELECT count(*) FROM trigger_subscriptions
             WHERE status='suspended' AND suspended_reason IN ('disabled','quarantined')",
        );
        assert_eq!(stopped, 1, "{status}");
    }
}

#[test]
fn one_active_tool_is_read_as_the_whole_list_shows_it() {
    let service = Service::added_server();
    service.lists(&[read("find"), read("open"), read("search")]);
    service.lists(&[reshaped(read("find")), read("open"), read("search")]);
    service.choose("open", Some(true), None);
    let store = service.store();
    let listed = store
        .list_catalog_actions(OWNER, &service.connection)
        .unwrap();
    let names: Vec<_> = listed.iter().map(|action| action.name.as_str()).collect();
    assert_eq!(names, ["search"]);
    for name in ["find", "open", "search", "unknown"] {
        assert_eq!(
            store
                .active_catalog_action(OWNER, &service.connection, name)
                .unwrap()
                .as_ref(),
            listed.iter().find(|action| action.name == name),
            "{name}"
        );
    }
    let other = store.active_catalog_action("someone", &service.connection, "search");
    assert_eq!(other.unwrap(), None);
}

/// A watch can be resumed while its tool is held. The next listing stops it
/// again, although it finds the same tools.
#[test]
fn an_unchanged_listing_stops_each_watch_of_a_held_tool_once() {
    let service = Service::added_server();
    let first = [read("find"), read("open"), read("search")];
    service.lists(&first);
    let tools = [
        reshaped(read("find")),
        reshaped(read("open")),
        read("search"),
    ];
    service.lists(&tools);
    assert_eq!(service.row("find").status, "held");
    assert_eq!(service.row("search").status, "active");
    // A probe names the first of its actions, and reads the others as well.
    service.store().sql_for_test(|conn| {
        conn.execute_batch(
            r#"INSERT INTO trigger_subscriptions (subscription_id,principal,connection_id,action,
                 schema_hash,cadence_s,cursor_kind,status,created_at_ms)
               SELECT w.id, a.principal, a.connection_id, a.name,
                 CASE WHEN w.pin='' THEN a.schema_hash ELSE w.pin END, 60, w.kind, 'active', 7
               FROM catalog_actions a JOIN (
                 SELECT 'held' id, 'find' tool, 'sync_token' kind, '' pin
                 UNION ALL SELECT 'moved', 'search', 'sync_token', 'sha256:earlier'
                 UNION ALL SELECT 'running', 'search', 'sync_token', ''
                 UNION ALL SELECT 'probe-held', 'search', 'probe', 'sha256:probe'
                 UNION ALL SELECT 'probe-running', 'search', 'probe', 'sha256:probe'
               ) w ON w.tool=a.name;
               INSERT INTO probe_subscriptions
                 (subscription_id,name,actions,script_source,return_schema,rearm,registered_by)
               VALUES ('probe-held','a','["search","find","open"]','return 1','{}','always','person'),
                      ('probe-running','b','["search"]','return 1','{}','always','person');"#,
        )
    });
    for _ in 0..2 {
        service.lists(&tools);
        let watches: Vec<(String, String, Option<String>)> = service.store().sql_for_test(|conn| {
            conn.prepare(
                "SELECT subscription_id, status, suspended_reason FROM trigger_subscriptions
                     ORDER BY subscription_id",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
        });
        let watches: Vec<_> = watches
            .iter()
            .map(|(id, status, reason)| (id.as_str(), status.as_str(), reason.as_deref()))
            .collect();
        assert_eq!(
            watches,
            [
                ("held", "suspended", Some("quarantined")),
                ("moved", "suspended", Some("schema_changed")),
                ("probe-held", "suspended", Some("quarantined")),
                ("probe-running", "active", None),
                ("running", "active", None),
            ]
        );
        // One gap for each stopped watch, from the last time it was covered.
        assert_eq!(
            service.count("SELECT count(*) FROM trigger_events WHERE kind='gap'"),
            3
        );
        assert_eq!(
            service.count("SELECT count(*) FROM trigger_events WHERE kind='gap' AND gap_from_ms=7"),
            3
        );
    }
}

/// A local program that isn't the one the person reviewed is reported again at
/// every listing until the person decides.
#[test]
fn a_changed_local_server_is_marked_once() {
    let service = Service::catalog_plugin(json!([]));
    let input = read(EDIT);
    let observations = [crate::storage::ServerObservation {
        action: crate::storage::CatalogActionInput {
            connection_id: service.connection.clone(),
            principal: OWNER.into(),
            name: input.name,
            title: None,
            schema_hash: crate::jcs_sha256(&input.input_schema).unwrap(),
            schema: input.input_schema,
            risk: "read".into(),
            severity: "S2".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        },
        description: None,
        output_schema: None,
        annotations: Value::Null,
        annotations_hash: "sha256:none".into(),
        label: "read",
        label_source: "server",
        tags: Vec::new(),
        read_ask_first: false,
        policy_hold: Some(crate::storage::CHANGED_TOOL_HOLD),
    }];
    let list = || {
        service
            .store()
            .reconcile_server_tools(
                OWNER,
                &service.connection,
                ADDRESS,
                None,
                &observations,
                true,
            )
            .unwrap()
    };
    list();
    let state = || {
        service.store().sql_for_test(|conn| {
            conn.query_row("SELECT status, health_state FROM connections", [], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
        })
    };
    let marked = state();
    assert_eq!(marked.0, "degraded");
    assert!(marked.1.contains("server_changed"), "{}", marked.1);
    let before = service.total_changes();
    list();
    assert_eq!(service.total_changes(), before);
    assert_eq!(state(), marked);
}

/// Approvals that goes on showing its card as open, whatever happens here. The
/// service changes its tool while Approvals serves the call `at`.
struct StubbornApprovals {
    at: &'static str,
    change: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    args_digest: Mutex<Value>,
    withdrawn: Mutex<Vec<(String, Value)>>,
}

impl ElicitationRoute for StubbornApprovals {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn call_scoped(
        &self,
        scope: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        if operation == self.at {
            let change = self.change.lock().unwrap().take();
            change.expect("the tool changes once")();
        }
        match operation {
            CONSENT_REQUEST => {
                *self.args_digest.lock().unwrap() = params["args_digest"].clone();
                Ok(json!({"elicitation_id": "card-1"}))
            }
            CONSENT_AWAIT => Err(ElicitationCallError::NotSent),
            CONSENT_DETACH => Ok(json!({"elicitation_id": "card-1", "kind": "consent",
                "args_digest": *self.args_digest.lock().unwrap(), "state": "pending"})),
            CONSENT_WITHDRAW => {
                let entry = (scope.scope_ref.clone(), params);
                self.withdrawn.lock().unwrap().push(entry);
                Ok(Value::Null)
            }
            other => panic!("unexpected call {other}"),
        }
    }
}

/// The person would answer a card for nothing, and the Fonso would be told to
/// wait for that answer.
#[test]
fn a_changed_tool_closes_the_card_and_ends_the_waiting_call() {
    for at in [CONSENT_REQUEST, CONSENT_AWAIT] {
        let service = Service::catalog_plugin(json!([]));
        service.lists(&[write(EDIT)]);

        let engine = Arc::new(OnceLock::new());
        let change = {
            let (engine, store) = (engine.clone(), service.engine.store().clone());
            let (connection, manifest) = (service.connection.clone(), service.manifest.clone());
            move || {
                CatalogReconciler::new(
                    store,
                    Arc::new(McpRemoteTransport::default()),
                    Default::default(),
                )
                .reconcile(
                    OWNER,
                    &McpConnection::new(&connection, &manifest.transport.url),
                    &manifest,
                    &[destructive(EDIT)],
                )
                .unwrap();
                // The scheduler's next pass comes while the call still waits.
                let engine: &GovernanceEngine<StubCredentialSource, MockTransport> =
                    engine.get().unwrap();
                engine.retry_waiting_approvals(10);
            }
        };
        let approvals = Arc::new(StubbornApprovals {
            at,
            change: Mutex::new(Some(Box::new(change))),
            args_digest: Mutex::default(),
            withdrawn: Mutex::default(),
        });
        let cards = Arc::new(ConsentCards::new(approvals.clone()));
        let engine = engine.get_or_init(|| service.engine.clone().with_consent_cards(cards));

        let refused = engine
            .invoke_held(
                service.request(EDIT),
                Instant::now() + Duration::from_secs(8),
            )
            .unwrap_err();
        assert_eq!(refused.reason_code(), "consent_withdrawn", "{at}");
        assert_eq!(
            *approvals.withdrawn.lock().unwrap(),
            [("head-1".to_owned(), json!({"elicitation_id": "card-1"}))],
            "{at}"
        );
        assert!(engine.transport().requests().is_empty(), "{at}");
        // A repeat is a new call that asks about the changed tool.
        service.asks(EDIT);
    }
}
