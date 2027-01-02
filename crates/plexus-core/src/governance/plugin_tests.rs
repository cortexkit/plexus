use super::*;
use crate::scope::{ScopeDescription, ScopeStatus};
use crate::storage::catalog_plugins::{
    InstallPicks, PluginAccessState, PluginCapability, PluginPackageAccess, ReviewedPlugin, OWNER,
    PLUGIN_CARRIER as CALLER,
};
use crate::test_scratch::Scratch;
use crate::{
    CatalogActionInput, GrantInput, MockTransport, StubCredentialSource, TransportOutcome,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const PACKAGE: &str = "@cortexkit/plugin-alpha";
const CONNECTION: &str = "plugin-ck__alpha";
const AGENT: &str = "agent-a";
const UPDATE: &str = "update";
const SEARCH: &str = "search";
const SIGN_IN: &str = "oauth:alpha";
const SCOPE_OWNER: &str = crate::github::PREFRONTAL_PRINCIPAL;

fn head(agent_id: &str) -> CallScope {
    CallScope {
        owner: SCOPE_OWNER.into(),
        scope_ref: "head-1".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(agent_id.into()),
        delegates: true,
        owner_authorized: true,
        flow_id: None,
    }
}

struct LiveHead;

impl ScopeReader for LiveHead {
    fn describe(&self, owner: &str, scope_ref: &str) -> Result<ScopeDescription, ScopeReadError> {
        assert_eq!((owner, scope_ref), (SCOPE_OWNER, "head-1"));
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: ScopeStatus::Live,
            owner_synced: true,
            owner_configured: true,
            live: Some(head(AGENT)),
        })
    }
}

struct Fixture {
    engine: GovernanceEngine<StubCredentialSource, MockTransport>,
    _scratch: Scratch,
}

impl Fixture {
    fn new() -> Self {
        Self::with_auth(json!({"mode": "none"}), json!([]))
    }

    /// The plugin with a sign-in that the vault keeps as [`SIGN_IN`].
    fn signed_in() -> Self {
        let f = Self::with_auth(
            json!({"mode": "oauth", "oauth": {"profile_id": "alpha"}}),
            json!([{"ref_role": "access_token", "placement": "header", "key": "Authorization",
                "prefix": "Bearer ", "required": true}]),
        );
        f.set_sign_in(Some(SIGN_IN));
        f
    }

    fn set_sign_in(&self, id: Option<&str>) {
        let install = self.store().catalog_plugin_installs().unwrap().remove(0);
        assert!(self
            .store()
            .set_catalog_plugin_credential(&install, id)
            .unwrap());
    }

    fn with_auth(auth: Value, bindings: Value) -> Self {
        let scratch = Scratch::database("plugin-governance");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            scratch.path().to_str().unwrap(),
        ))
        .unwrap();
        let schema = json!({"type": "object", "properties": {"page": {"type": "string"}}});
        let manifest = crate::manifest::ingest_value(json!({
            "schema_version": 1, "key": "ck__alpha", "name": "Alpha", "description": "Fixture", "tier": "S2",
            "reuse_path": "mcp_direct", "reuse_rationale": "Fixture",
            "transport": {"kind": "mcp_remote", "url": "https://example.test/mcp"},
            "auth": auth, "credential_bindings": bindings,
            "resource_filters": {"required": [], "optional": [], "write_enabling": ["page"]},
            "actions_baseline": [
                {"name": SEARCH, "risk": "read", "input_schema": schema},
                {"name": UPDATE, "risk": "write", "input_schema": schema}
            ],
            "defaults": {"ask_first_risk": ["write"]}, "availability": "ga"
        }))
        .unwrap();
        store
            .apply_catalog_plugins_with_access(
                "install",
                &[ReviewedPlugin {
                    package: PACKAGE.into(),
                    version: "1.0.0".into(),
                    manifest_sha256: "manifest".into(),
                    archive_sha256: "archive".into(),
                    key_provider: None,
                    scopes: Default::default(),
                    manifest,
                }],
                &BTreeSet::new(),
                &BTreeMap::from([(
                    PACKAGE.into(),
                    PluginPackageAccess {
                        capability: PluginCapability {
                            tag: "plugin:alpha".into(),
                            title: "Alpha".into(),
                            summary: "Finds pages in a workspace.".into(),
                            guide: "Guide".into(),
                        },
                        tool_names: BTreeSet::from(["alpha_search".into(), "alpha_update".into()]),
                        picks: Some(InstallPicks {
                            review_id: "install".into(),
                            agent_ids: BTreeSet::from([AGENT.into(), "agent-b".into()]),
                        }),
                    },
                )]),
            )
            .unwrap();
        store
            .insert_grant(&GrantInput {
                grant_id: "admin".into(),
                principal: OWNER.into(),
                connection_id: CONNECTION.into(),
                grantee_principal: OWNER.into(),
                risk_ceiling: "write".into(),
                action_selectors: vec![UPDATE.into()],
                authority_kind: "connection_admin".into(),
                expires_at: None,
            })
            .unwrap();
        Self {
            engine: GovernanceEngine::new(
                Arc::new(store),
                Arc::new(StubCredentialSource::default()),
                Arc::new(MockTransport::default()),
            )
            .with_scope_reader(Arc::new(LiveHead)),
            _scratch: scratch,
        }
    }

    fn store(&self) -> &PlexusStore {
        self.engine.store()
    }

    fn access(&self) -> PluginAccessState {
        self.store()
            .catalog_plugin_access_state(AGENT, PACKAGE)
            .unwrap()
    }

    fn sent(&self) -> usize {
        self.engine.transport().requests().len()
    }

    fn park_write(&self) -> String {
        let denial = self.engine.authorize(request(UPDATE)).unwrap_err();
        assert_eq!(self.sent(), 0);
        match denial {
            Denial::ActionRequestCreated { request_id } => request_id,
            other => panic!("ask-first write should park an approval, got {other:?}"),
        }
    }

    fn revoke_module_grant(&self) {
        let id: String = self.store().sql_for_test(|conn| {
            conn.query_row(
                "SELECT grant_id FROM grants WHERE connection_id=?1 AND grantee_principal=?2
                 AND authority_kind='invoke' AND agent_id IS NULL",
                (CONNECTION, CALLER),
                |row| row.get(0),
            )
        });
        assert!(self.store().revoke_grant(OWNER, &id).unwrap());
    }
}

fn request(action: &str) -> AuthorizationRequest {
    let args = if action == UPDATE {
        json!({"page": "fixture"})
    } else {
        json!({})
    };
    AuthorizationRequest::new(CALLER, CONNECTION, action, args)
        .with_scope(head(AGENT))
        .with_attributed_agent(AGENT)
}

fn assert_plugin_grant_absent(denial: Denial, agent: &str, action: &str) {
    assert_eq!(denial.reason_code(), "agent_grant_absent");
    let Denial::PluginAgentGrantAbsent(refusal) = denial else {
        panic!("expected a plugin grant refusal, got {denial:?}");
    };
    let detail = refusal.detail();
    assert_eq!(detail.layer, crate::grant_refusal::Layer::Agent);
    assert_eq!(detail.cause, crate::grant_refusal::Cause::Missing);
    assert_eq!(detail.connection.as_deref(), Some(CONNECTION));
    assert_eq!(detail.action, action);
    let target = crate::grant_refusal::GrantTarget::decode(&detail.grant).unwrap();
    assert_eq!(target.grantee, agent);
}

#[test]
fn plugin_read_requires_an_acting_agent_and_a_complete_pair() {
    let f = Fixture::new();
    let attributed_only = request(SEARCH).with_scope_attribution_only(head(AGENT));
    assert_eq!(
        f.engine
            .authorize(attributed_only)
            .unwrap_err()
            .reason_code(),
        "agent_scope_required"
    );
    assert_plugin_grant_absent(
        f.engine
            .authorize(request(SEARCH).with_scope(head("ungranted")))
            .unwrap_err(),
        "ungranted",
        SEARCH,
    );
    assert_eq!(f.sent(), 0);

    let reservation = f.engine.authorize(request(SEARCH)).unwrap();
    let outcome = f.engine.revalidate_and_dispatch(&reservation);
    assert!(
        matches!(outcome.outcome, TransportOutcome::Completed { .. }),
        "{outcome:?}"
    );
    assert_eq!(f.sent(), 1);

    f.revoke_module_grant();
    assert_eq!(f.access(), PluginAccessState::None);
    assert_plugin_grant_absent(
        f.engine.authorize(request(SEARCH)).unwrap_err(),
        AGENT,
        SEARCH,
    );
    assert_eq!(f.sent(), 1);
}

#[test]
fn generic_invoke_dispatches_an_ordinary_direct_connection_but_refuses_a_plugin() {
    let f = Fixture::new();
    let ordinary = "ordinary-connector";
    f.store()
        .insert_connection(OWNER, ordinary, "ck__alpha", "active", &json!({}))
        .unwrap();
    let schema = json!({"type":"object"});
    f.store()
        .upsert_catalog_action(&CatalogActionInput {
            connection_id: ordinary.into(),
            principal: OWNER.into(),
            name: SEARCH.into(),
            title: None,
            schema_hash: jcs::jcs_sha256(&schema).unwrap(),
            schema,
            risk: "read".into(),
            severity: "S2".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    f.store()
        .insert_grant(&GrantInput {
            grant_id: "ordinary-read".into(),
            principal: OWNER.into(),
            connection_id: ordinary.into(),
            grantee_principal: OWNER.into(),
            risk_ceiling: "read".into(),
            action_selectors: vec![SEARCH.into()],
            authority_kind: AUTHORITY_INVOKE.into(),
            expires_at: None,
        })
        .unwrap();
    let generic = |connection| {
        AuthorizationRequest::new(OWNER, connection, SEARCH, json!({})).without_plugin_connections()
    };
    let reservation = f.engine.authorize(generic(ordinary)).unwrap();
    let outcome = f.engine.revalidate_and_dispatch(&reservation);
    assert!(
        matches!(outcome.outcome, TransportOutcome::Completed { .. }),
        "{outcome:?}"
    );
    assert!(matches!(
        f.engine.authorize(generic(CONNECTION)),
        Err(Denial::PluginToolUnavailable)
    ));
    assert!(matches!(
        f.engine
            .authorize(request(SEARCH).without_plugin_connections()),
        Err(Denial::PluginToolUnavailable)
    ));
    assert_eq!(f.sent(), 1);
}

#[test]
fn fresh_plugin_write_asks_first_and_only_sends_after_allow() {
    let f = Fixture::new();
    let id = f.park_write();
    let outcome = f.engine.approve_request(OWNER, &id, OWNER).unwrap();
    assert!(
        matches!(outcome.outcome, TransportOutcome::Completed { .. }),
        "{outcome:?}"
    );
    assert_eq!(f.sent(), 1);
}

/// The same tool of the same server, once in a plugin that can send email, move money or write in
/// the person's chats.
#[test]
fn a_plugin_that_sends_messages_or_moves_money_asks_for_every_change() {
    let f = Fixture::new();
    let may_skip = |connection: &str| {
        f.store()
            .insert_connection(OWNER, connection, "ck__alpha", "active", &json!({}))
            .unwrap();
        f.store().sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO catalog_actions (connection_id, principal, name, schema_json,
                   schema_hash, risk, severity, ask_first, status, first_seen_at_ms,
                   last_seen_at_ms, tool_label, tool_label_source, tool_read_ask_first)
                 SELECT ?1, principal, name, schema_json, schema_hash, risk, severity, ask_first,
                   status, first_seen_at_ms, last_seen_at_ms, 'write', 'you', 0
                 FROM catalog_actions WHERE connection_id=?2 AND name=?3",
                (connection, CONNECTION, UPDATE),
            )
        });
        !f.store()
            .tools_that_may_skip_asking(OWNER, connection)
            .unwrap()
            .is_empty()
    };
    assert!(may_skip("plugin-cortexkit__calculator"));
    assert!(!may_skip("plugin-cortexkit__constant_contact"));
    assert!(!may_skip("plugin-cortexkit__stripe"));
    assert!(!may_skip("plugin-cortexkit__slack"));
    // Somebody else's plugin of the same name is another service.
    assert!(may_skip("plugin-other__constant_contact"));
}

/// Which changes run without a card with the safety level Open, and which ask all the same.
#[test]
fn the_setting_for_changes_covers_a_plugin_but_never_what_may_delete() {
    // Label, who gave it, what the server says about deleting, whether the package wants a
    // question, the person's own setting for the tool, and whether the call runs.
    type Case = (
        &'static str,
        &'static str,
        Value,
        Option<bool>,
        Option<&'static str>,
        bool,
    );
    let keeps = json!({"destructiveHint": false});
    let cases: [Case; 11] = [
        ("write", "server", keeps.clone(), Some(false), None, true),
        ("write", "you", json!({}), Some(false), None, true),
        ("write", "server", json!({}), Some(false), None, false),
        (
            "write",
            "server",
            json!({"destructiveHint": true}),
            Some(false),
            None,
            false,
        ),
        ("write", "server", keeps.clone(), Some(true), None, false),
        ("write", "you", keeps.clone(), Some(true), None, false),
        ("write", "server", keeps.clone(), None, None, false),
        ("write", "reviewed", keeps.clone(), Some(false), None, false),
        (
            "destructive",
            "server",
            keeps.clone(),
            Some(false),
            None,
            false,
        ),
        (
            "unclassified",
            "server",
            Value::Null,
            Some(false),
            None,
            false,
        ),
        (
            "write",
            "server",
            keeps,
            Some(false),
            Some("ask_first"),
            false,
        ),
    ];
    for (label, source, annotations, package_asks, setting, runs) in cases {
        let case = format!("{label} {source} {annotations} {package_asks:?} {setting:?}");
        let f = Fixture::new();
        f.store().sql_for_test(|conn| {
            conn.execute(
                "UPDATE catalog_actions SET tool_label=?1, tool_label_source=?2,
                   tool_annotations_json=?3, tool_read_ask_first=?4 WHERE name=?5",
                (label, source, annotations.to_string(), package_asks, UPDATE),
            )
        });
        if let Some(effect) = setting {
            f.store()
                .set_policy(OWNER, CONNECTION, UPDATE, effect, None)
                .unwrap();
        }
        let open = |allow_ask_first_writes| {
            f.engine
                .safety_settings()
                .apply(crate::safety_settings::SafetyChoices {
                    allow_ask_first_writes,
                    ..Default::default()
                });
        };
        if runs {
            open(true);
            let reservation = f.engine.authorize(request(UPDATE)).unwrap();
            let outcome = f.engine.revalidate_and_dispatch(&reservation);
            assert_eq!(outcome.transmission, TransmissionState::Sent, "{case}");
            open(false);
            let denial = f.engine.authorize(request(UPDATE)).unwrap_err();
            assert!(
                matches!(denial, Denial::ActionRequestCreated { .. }),
                "{case}"
            );
            assert_eq!(f.sent(), 1, "{case}");
        } else {
            open(true);
            f.park_write();
        }
    }
}

#[test]
fn plugin_ask_first_write_sends_nothing_after_agent_revocation() {
    let f = Fixture::new();
    let id = f.park_write();
    f.store()
        .revoke_catalog_plugin_access(AGENT, PACKAGE, CALLER)
        .unwrap();
    assert_eq!(f.access(), PluginAccessState::None);
    assert_eq!(
        f.store()
            .catalog_plugin_access_state("agent-b", PACKAGE)
            .unwrap(),
        PluginAccessState::Granted
    );
    let denial = f.engine.approve_request(OWNER, &id, OWNER).unwrap_err();
    assert_plugin_grant_absent(denial, AGENT, UPDATE);
    assert_eq!(f.sent(), 0);
}

#[test]
fn plugin_ask_first_write_sends_nothing_after_partial_module_replacement() {
    let f = Fixture::new();
    let id = f.park_write();
    f.revoke_module_grant();
    // The replacement covers the approved action but not the other served
    // action. Per-action grant checks alone would allow the write.
    f.store()
        .insert_grant(&GrantInput {
            grant_id: "replacement".into(),
            principal: OWNER.into(),
            connection_id: CONNECTION.into(),
            grantee_principal: CALLER.into(),
            risk_ceiling: "write".into(),
            action_selectors: vec![UPDATE.into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    assert_eq!(f.access(), PluginAccessState::None);
    let denial = f.engine.approve_request(OWNER, &id, OWNER).unwrap_err();
    assert_plugin_grant_absent(denial, AGENT, UPDATE);
    assert_eq!(f.sent(), 0);
}

#[test]
fn plugin_awaiting_recovery_refuses_new_and_already_reserved_calls() {
    let f = Fixture::new();
    let reservation = f.engine.authorize(request(SEARCH)).unwrap();
    f.store().sql_for_test(|conn| conn.execute_batch(
        "CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_removal_commit AFTER DELETE ON catalog_plugin_installs
            BEGIN INSERT INTO test_child VALUES (7); END;",
    ));
    let error = f
        .store()
        .apply_catalog_plugins("remove", &[], &BTreeSet::new())
        .unwrap_err();
    assert!(error.to_string().contains("FOREIGN KEY"), "{error}");
    assert_eq!(f.access(), PluginAccessState::None);
    assert_eq!(
        f.engine
            .authorize(request(SEARCH))
            .unwrap_err()
            .reason_code(),
        "plugin_tool_unavailable"
    );
    let outcome = f.engine.revalidate_and_dispatch(&reservation);
    assert!(
        matches!(outcome.outcome, TransportOutcome::NotSent { ref code, .. }
        if code == "plugin_tool_unavailable"),
        "{outcome:?}"
    );
    assert_eq!(f.sent(), 0);
}

/// A tool that the service hides is judged like a listed one that changes
/// data, up to the permissions. Nothing is reserved, no approval is requested
/// and nothing is sent, and each attempt has its audit row.
#[test]
fn a_hidden_tool_passes_the_same_permissions_and_goes_no_further() {
    let f = Fixture::new();
    let journal = || -> Vec<(String, Option<String>, String)> {
        f.store().sql_for_test(|conn| {
            conn.prepare(
                "SELECT reason_code, risk, agent_id FROM audit_journal
                 WHERE action='update' ORDER BY journal_id",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
        })
    };
    let judged = |reason: &str| (reason.to_owned(), Some("write".into()), AGENT.to_owned());
    f.engine.check_unlisted_tool(request(UPDATE)).unwrap();
    assert_eq!(journal(), [judged("needs_more_access")]);

    f.store()
        .set_policy(OWNER, CONNECTION, UPDATE, "block", None)
        .unwrap();
    let denial = f.engine.check_unlisted_tool(request(UPDATE)).unwrap_err();
    assert_eq!(denial, Denial::Policy(PolicyDenial::Blocked));
    f.revoke_module_grant();
    let denial = f.engine.check_unlisted_tool(request(UPDATE)).unwrap_err();
    assert_eq!(
        journal(),
        [
            judged("needs_more_access"),
            judged("policy_blocked"),
            // Refused before anybody asks what the tool does.
            (denial.reason_code().into(), None, AGENT.into()),
        ]
    );
    // The module lost its permission, and a listed tool is refused alike.
    assert_eq!(f.engine.authorize(request(UPDATE)).unwrap_err(), denial);
    let kept: i64 = f.store().sql_for_test(|conn| {
        conn.query_row(
            "SELECT (SELECT COUNT(*) FROM reservations) + (SELECT COUNT(*) FROM action_requests)",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!((kept, f.sent()), (0, 0));
}

mod shared_denies {
    use super::*;
    use crate::storage::fleet_denies::tests::deliver;
    use crate::storage::fleet_guard::samples::{deny, id, lift, may_not};
    use crate::storage::now_ms;
    use crate::storage::target_rules::{
        AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    };

    /// A "Don't allow" for one tool, for this Fonso or for every one.
    fn no(number: u64, agent: Option<&str>, tool: &str) -> Vec<u8> {
        let action = format!("tool:{tool}");
        let row = may_not(agent, PACKAGE, (&action, "Use the tool"), None);
        deny(number, vec![row], now_ms() as u64 - 1_000)
    }

    fn lifted(number: u64, denied: &[u8]) -> Vec<u8> {
        lift(number, denied, now_ms() as u64)
    }

    fn denied_by(f: &Fixture, gate: &str) -> String {
        f.store().sql_for_test(|conn| {
            conn.query_row(
                "SELECT rule_id FROM audit_journal WHERE reason_code='target_denied' AND gate=?1
                 ORDER BY rowid DESC LIMIT 1",
                [gate],
                |row| row.get(0),
            )
        })
    }

    #[test]
    fn a_fonso_its_worker_and_its_program_are_refused_like_by_any_deny_until_the_lift() {
        let f = Fixture::new();
        let calls = || {
            let worker = CallScope {
                kind: Some("worker".into()),
                ..head(AGENT)
            };
            [
                request(SEARCH),
                request(SEARCH).with_scope(worker),
                request(SEARCH).with_plugin_run_scope(head(AGENT), "run-1".into()),
            ]
        };
        for call in calls() {
            f.engine.authorize(call).unwrap();
        }
        let one = no(1, Some(AGENT), SEARCH);
        deliver(f.store(), &one);
        for call in calls() {
            let denial = f.engine.authorize(call).unwrap_err();
            assert!(matches!(denial, Denial::Policy(PolicyDenial::TargetDenied)));
            let policy_gate = gate_for_denial(&denial);
            assert_eq!(denied_by(&f, policy_gate), format!("fleet-deny:{}", id(1)));
        }
        f.park_write();
        deliver(f.store(), &lifted(2, &one));
        for call in calls() {
            let reservation = f.engine.authorize(call).unwrap();
            let outcome = f.engine.revalidate_and_dispatch(&reservation);
            assert_eq!(outcome.transmission, TransmissionState::Sent, "{outcome:?}");
        }
    }

    #[test]
    fn one_that_arrives_after_the_checks_stops_the_call_when_it_is_claimed() {
        let f = Fixture::new();
        let reservation = f.engine.authorize(request(SEARCH)).unwrap();
        deliver(f.store(), &no(1, None, SEARCH));
        let outcome = f.engine.revalidate_and_dispatch(&reservation);
        assert!(
            matches!(&outcome.outcome, TransportOutcome::NotSent { code, message }
                if code == "target_denied" && message == TARGET_DENIED_MESSAGE),
            "{outcome:?}"
        );
        assert_eq!(f.sent(), 0);
    }

    /// Catches a "no" said here that only ends the card's question for later calls.
    #[test]
    fn one_that_is_said_here_while_a_card_is_open_stops_the_approved_call() {
        use crate::storage::fleet_guard::samples::{Book, FLEET, HERE};
        use crate::storage::fleet_guard::{FleetCall, FleetMoment, PlaceForDenies};

        let f = Fixture::new();
        let book = Book::new().read();
        let moment = FleetMoment {
            book: Some(&book),
            ..FleetMoment::at(now_ms())
        };
        for call in [
            FleetCall::KeyBook {
                machine_id: Some(HERE),
            },
            FleetCall::CaughtUp {
                through: 1,
                fleet_id: Some(FLEET),
            },
        ] {
            f.store().fleet_step(call, moment).unwrap().unwrap();
        }
        let held = f.park_write();
        let place = PlaceForDenies {
            fleet_id: FLEET.into(),
            machine_id: HERE.into(),
            now_ms: now_ms(),
            new_id: Box::new(crate::fleet_guard::new_record_id),
        };
        let rule = NewTargetRule {
            holder: RuleHolder::Agent(AGENT.into()),
            action: UPDATE.into(),
            target: RuleTarget::Action,
            effect: RuleEffect::Deny,
            made_by: RuleOrigin::App,
        };
        let actor = crate::storage::AuditActor {
            kind: "direct",
            principal: OWNER,
        };
        let outcome =
            f.store()
                .add_target_rule_audited(OWNER, CONNECTION, &rule, actor, Some(place));
        assert!(matches!(
            outcome.unwrap(),
            AddRuleOutcome::Shared { added: true, .. }
        ));
        let denial = f.engine.approve_request(OWNER, &held, OWNER).unwrap_err();
        assert!(
            matches!(denial, Denial::Policy(PolicyDenial::TargetDenied)),
            "{denial:?}"
        );
        assert_eq!(f.sent(), 0);
    }

    #[test]
    fn one_that_arrives_while_a_card_is_open_stops_the_approved_call() {
        let f = Fixture::new();
        let held = f.park_write();
        let one = no(1, Some(AGENT), UPDATE);
        deliver(f.store(), &one);
        let denial = f.engine.approve_request(OWNER, &held, OWNER).unwrap_err();
        assert!(
            matches!(denial, Denial::Policy(PolicyDenial::TargetDenied)),
            "{denial:?}"
        );
        assert_eq!(f.sent(), 0);

        deliver(f.store(), &lifted(2, &one));
        let held = f.park_write();
        f.engine.approve_request(OWNER, &held, OWNER).unwrap();
        assert_eq!(f.sent(), 1);
    }

    #[test]
    fn an_always_allow_does_not_win_and_cannot_be_added() {
        let f = Fixture::new();
        let rule = |holder| NewTargetRule {
            holder,
            action: UPDATE.into(),
            target: RuleTarget::Action,
            effect: RuleEffect::Allow,
            made_by: RuleOrigin::App,
        };
        let add = |rule: &NewTargetRule| f.store().add_target_rule(OWNER, CONNECTION, rule);
        let allow = rule(RuleHolder::Agent(AGENT.into()));
        assert!(matches!(add(&allow).unwrap(), AddRuleOutcome::Applied(_)));
        f.engine.authorize(request(UPDATE)).unwrap();

        let one = no(1, Some(AGENT), UPDATE);
        deliver(f.store(), &one);
        assert!(matches!(
            f.engine.authorize(request(UPDATE)),
            Err(Denial::Policy(PolicyDenial::TargetDenied))
        ));
        let AddRuleOutcome::StoppedByDeny(deny) = add(&allow).unwrap() else {
            panic!("a permission without any effect was saved");
        };
        assert_eq!(deny.rule_id, format!("fleet-deny:{}", id(1)));
        // One for every Fonso still helps the others.
        assert!(matches!(
            add(&rule(RuleHolder::AnyLocal)).unwrap(),
            AddRuleOutcome::Applied(_)
        ));
        deliver(f.store(), &lifted(2, &one));
        f.engine.authorize(request(UPDATE)).unwrap();
    }
}

mod shared_allows {
    use super::*;
    use crate::storage::fleet_guard::samples::{
        always_tool, removal, Book, GrantSpec, FLEET, HERE,
    };
    use crate::storage::fleet_guard::{FleetCall, FleetMoment};
    use crate::storage::now_ms;

    fn step(f: &Fixture, call: FleetCall<'_>) {
        let book = Book::new().read();
        let moment = FleetMoment {
            book: Some(&book),
            ..FleetMoment::at(now_ms())
        };
        f.store().fleet_step(call, moment).unwrap().unwrap();
    }

    /// A computer that has caught up, where `agent` may always use the tool that asks.
    fn allowed(agent: &str) -> Fixture {
        let f = Fixture::new();
        let marks = json!({"destructiveHint": false});
        let hash = jcs::jcs_sha256(&marks).unwrap();
        f.store().sql_for_test(|conn| {
            conn.execute(
                "UPDATE catalog_actions SET tool_annotations_json=?1, tool_annotations_hash=?2,
                     tool_label='write' WHERE name=?3",
                (marks.to_string(), &hash, UPDATE),
            )
        });
        let action = f.store().catalog_action(OWNER, CONNECTION, UPDATE).unwrap();
        let manifest = f.store().cached_manifest("ck__alpha").unwrap();
        let tool = crate::fleet_guard::unasked::ListedTool::new(
            &manifest,
            UPDATE,
            &action.unwrap().schema_hash,
            &hash,
            &marks,
            false,
        )
        .unwrap();
        for call in [
            FleetCall::KeyBook {
                machine_id: Some(HERE),
            },
            FleetCall::CaughtUp {
                through: 1,
                fleet_id: Some(FLEET),
            },
        ] {
            step(&f, call);
        }
        let row = always_tool(agent, PACKAGE, UPDATE, tool.digest());
        let container = GrantSpec::new(1, vec![row], now_ms() as u64 - 1_000).sign();
        step(
            &f,
            FleetCall::Deliver {
                container: &container,
            },
        );
        f
    }

    fn not_sent(f: &Fixture, reservation: &Reservation) {
        let outcome = f.engine.revalidate_and_dispatch(reservation);
        assert!(
            matches!(outcome.outcome, TransportOutcome::NotSent { .. }),
            "{outcome:?}"
        );
        assert_eq!(f.sent(), 0);
    }

    #[test]
    fn a_call_runs_without_a_card_and_without_the_plugin_it_is_refused() {
        let f = allowed(AGENT);
        let reservation = f.engine.authorize(request(UPDATE)).unwrap();
        let outcome = f.engine.revalidate_and_dispatch(&reservation);
        assert_eq!(outcome.transmission, TransmissionState::Sent, "{outcome:?}");

        let f = allowed("ungranted");
        assert_plugin_grant_absent(
            f.engine
                .authorize(request(UPDATE).with_scope(head("ungranted")))
                .unwrap_err(),
            "ungranted",
            UPDATE,
        );
        assert_eq!(f.sent(), 0);
    }

    /// Catches a permission that is read only when the call is checked and not again when it's
    /// claimed.
    #[test]
    fn a_removal_and_a_changed_tool_stop_a_call_that_was_checked_before() {
        let f = allowed(AGENT);
        let reservation = f.engine.authorize(request(UPDATE)).unwrap();
        step(
            &f,
            FleetCall::Deliver {
                container: &removal(2, &[1], now_ms() as u64),
            },
        );
        not_sent(&f, &reservation);
        f.park_write();

        let f = allowed(AGENT);
        let reservation = f.engine.authorize(request(UPDATE)).unwrap();
        f.store().sql_for_test(|conn| {
            conn.execute_batch("UPDATE catalog_actions SET tool_annotations_hash='sha256:other'")
        });
        not_sent(&f, &reservation);
        f.park_write();
    }
}

const NEEDS_SIGN_IN: &str = "Alpha needs a sign-in. The person can do it in Alfonso, on its page \
    in the Catalog. Don't repeat the call before that.";

#[test]
fn a_plugin_without_a_sign_in_is_refused_with_what_the_person_can_do() {
    let f = Fixture::signed_in();
    f.set_sign_in(None);
    let denial = f.engine.authorize(request(SEARCH)).unwrap_err();
    assert_eq!(
        denial,
        Denial::Connection(ConnectionDenial::SignInNeeded {
            text: NEEDS_SIGN_IN.into()
        })
    );
    assert_eq!(denial.reason_code(), "sign_in_needed");
    assert!(denial.terminal() && !denial.clears_by_waiting());
    assert_eq!(f.sent(), 0);
    let reason: String = f.store().sql_for_test(|conn| {
        conn.query_row(
            "SELECT reason_code FROM audit_journal ORDER BY journal_id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(reason, "sign_in_needed");

    // It works again as soon as the person has signed in.
    f.set_sign_in(Some(SIGN_IN));
    f.engine.authorize(request(SEARCH)).unwrap();
}

/// The same status on a connection that isn't a plugin, such as a GitHub key's.
#[test]
fn another_connection_that_waits_for_its_key_is_still_refused_as_disabled() {
    let f = Fixture::new();
    f.store()
        .insert_connection(OWNER, "ordinary", "ck__alpha", "active", &json!({}))
        .unwrap();
    f.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE connections SET status='auth_required' WHERE connection_id='ordinary'",
            [],
        )
    });
    let request = AuthorizationRequest::new(OWNER, "ordinary", SEARCH, json!({}));
    assert_eq!(
        f.engine.authorize(request).unwrap_err(),
        Denial::Connection(ConnectionDenial::Disabled)
    );
}

#[test]
fn a_call_without_a_credential_says_what_is_missing() {
    let f = Fixture::signed_in();
    let ends = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&ends);
    let engine = f
        .engine
        .clone()
        .with_call_observer(Arc::new(move |owner, connection, end| {
            seen.lock()
                .unwrap()
                .push((owner.to_owned(), connection.to_owned(), end));
        }));
    for (error, code, message, retryability) in [
        (
            CredentialError::AuthRequired,
            "credential_auth_required",
            NEEDS_SIGN_IN,
            Retryability::Terminal,
        ),
        (
            CredentialError::Transient(TransientCredentialError::HomeUnreachable),
            "credential_home_unreachable",
            "The sign-in for Alpha is kept on another of the person's computers, which can't be \
             reached now. It works again when that computer is on.",
            Retryability::AutoRetryable,
        ),
        (
            CredentialError::Transient(TransientCredentialError::VaultLocked),
            "credential_vault_locked",
            "credential could not be resolved",
            Retryability::AutoRetryable,
        ),
    ] {
        engine
            .credential_source()
            .set_error(SIGN_IN.as_bytes(), error);
        let reservation = engine.authorize(request(SEARCH)).unwrap();
        let outcome = engine.revalidate_and_dispatch(&reservation);
        assert_eq!(
            outcome.outcome,
            TransportOutcome::NotSent {
                code: code.into(),
                message: message.into(),
            }
        );
        assert_eq!(outcome.transmission, TransmissionState::NotSent);
        assert_eq!(outcome.retryability, retryability, "{code}");
    }
    assert_eq!(f.sent(), 0);
    // Only the unreachable computer has the connection checked again soon.
    assert_eq!(
        *ends.lock().unwrap(),
        vec![(OWNER.to_owned(), CONNECTION.to_owned(), CallEnd::NotSent)]
    );
}

/// The check before a write can be the first to need the credential.
#[test]
fn a_write_stopped_by_an_unreachable_computer_may_be_repeated() {
    let f = Fixture::new();
    for (code, retryability) in [
        (CREDENTIAL_HOME_UNREACHABLE, Retryability::AutoRetryable),
        ("catalog_stale_write", Retryability::Terminal),
    ] {
        let engine = f
            .engine
            .clone()
            .with_freshness_check(Arc::new(move |_| Err((code.into(), "why".into()))));
        let reservation = engine.authorize(request(SEARCH)).unwrap();
        let outcome = engine.dispatch_checked(&reservation);
        assert_eq!(
            outcome.outcome,
            TransportOutcome::NotSent {
                code: code.into(),
                message: "why".into(),
            }
        );
        assert_eq!(outcome.retryability, retryability, "{code}");
    }
    assert_eq!(f.sent(), 0);
}
