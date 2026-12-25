//! A shared "Don't allow" on the pages, in health, and in the replies for the apps.

use super::*;
use cortexkit_fleet_guard::cingulate_grant::ResourceKind;
use cortexkit_fleet_guard::cortexkit_fleet_records::Computers;
use plexus_core::permissions::RuleDateZone;
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::CatalogActionInput;

pub(super) const MAIL: &str = "@example/plugin-mail";
pub(super) const CONNECTION: &str = "plugin-example__mail";
pub(super) const CEDAR: &str = "agent_cedar";
pub(super) const BIRCH: &str = "agent_birch";
const SAVE: (&str, &str) = ("tool:save_note", "Use save_note");

fn fonsos() -> Value {
    json!({"agents": [{"agentId": CEDAR, "displayName": "Cedar"},
                      {"agentId": BIRCH, "displayName": "Birch"}]})
}

pub(super) fn mail_plugin() -> ReviewedPlugin {
    let mut manifest = super::plugin().manifest.json;
    manifest["key"] = json!("example__mail");
    manifest["name"] = json!("Mail");
    manifest["description"] = json!("Mail");
    manifest["transport"]["url"] = json!("https://mail.example.com/mcp");
    manifest["actions_baseline"] = json!([
        {"name": "send_message", "risk": "write", "ask_first": true, "email_send": true,
         "words": {"to": "send email to", "does": "sends email"},
         "args_allowed": ["to", "cc", "bcc", "subject", "body"]},
    ]);
    ReviewedPlugin {
        package: MAIL.into(),
        manifest: plexus_core::ingest_value(manifest).unwrap(),
        ..super::plugin()
    }
}

pub(super) fn permission(number: u64, agent: &str) -> GrantSpec {
    let plugin = mail_plugin();
    let digest =
        plexus_core::fleet_guard::reach_digest(&plugin.manifest.manifest, None, &plugin.scopes)
            .unwrap();
    GrantSpec::new(number, vec![may_use(agent, MAIL, &digest)], NOW - 9_000)
}

fn press() -> Vec<u8> {
    let place = Some((ResourceKind::Email, "exact:press@example.com"));
    let row = may_not(None, MAIL, ("email.send", "Send email"), place);
    deny(1, vec![row], NOW - 2_000)
}

/// On two computers only.
fn cedar_saves_nothing() -> Vec<u8> {
    let computers = Computers::Listed(vec![HERE.into(), ELSEWHERE.into()]);
    let row = may_not(Some(CEDAR), MAIL, SAVE, None);
    deny_on(2, vec![row], NOW - 1_000, computers)
}

/// A computer with the mail plugin.
pub(super) fn mail_rig(label: &str) -> SharingRig {
    let rig = SharingRig::new(label, fonsos());
    rig.for_samples();
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: "plugin:example.mail/v1".into(),
            title: "Mail".into(),
            summary: "Sends email.".into(),
            guide: "Guide".into(),
        },
        tool_names: Default::default(),
        picks: None,
    };
    let store = rig.state.store();
    store
        .apply_catalog_plugins_with_access(
            "mail",
            &[mail_plugin()],
            &Default::default(),
            &BTreeMap::from([(MAIL.to_owned(), access)]),
        )
        .unwrap();
    for name in ["send_message", "save_note"] {
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: CONNECTION.into(),
                principal: "direct".into(),
                name: name.into(),
                title: None,
                schema_hash: "schema".into(),
                schema: json!({"type": "object"}),
                risk: "write".into(),
                severity: "S2".into(),
                ask_first: true,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
    }
    // What the first tool list of the service leaves behind.
    let database = rusqlite::Connection::open(&*rig.database).unwrap();
    database
        .execute(
            "UPDATE catalog_actions SET tool_label='write' WHERE connection_id=?1",
            [CONNECTION],
        )
        .unwrap();
    rig
}

/// The same with the two "Don't allow" above.
fn rig(label: &str) -> SharingRig {
    let rig = mail_rig(label);
    rig.deliver(&press());
    rig.deliver(&cedar_saves_nothing());
    rig
}

fn allow_saving(agent: &str) -> NewTargetRule {
    NewTargetRule {
        holder: RuleHolder::Agent(agent.into()),
        action: "save_note".into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Allow,
        made_by: RuleOrigin::App,
    }
}

/// `permissions.list` with the Fonsos' names, which its route asks another program for.
pub(super) async fn listed(rig: &SharingRig, agent: Option<&str>) -> Value {
    let (writer, _) = mpsc::channel(1);
    crate::permissions::list_reply(
        &rig.state,
        agent,
        NOW as i64,
        RuleDateZone::Utc,
        &FixtureFleet::listing(fonsos()),
        crate::DaemonScopeReader::new(writer, 1, Arc::new(crate::PendingControlReplies::default())),
    )
    .await
}

pub(super) fn denies(list: &Value) -> Vec<&Value> {
    let rows = list["result"]["grants"].as_array().unwrap();
    rows.iter().filter(|row| row["effect"] == "deny").collect()
}

pub(super) async fn cingulate(rig: &SharingRig) -> Arc<RouteBindings> {
    let (_, routes) = bind(&rig.state, reserved("cingulate"), "test", surface()).await;
    routes
}

/// The local app, which may read and change a plugin's rules.
pub(super) async fn app(rig: &SharingRig) -> Arc<RouteBindings> {
    let routes = Arc::new(RouteBindings::new());
    let mut body = serde_json::to_value(ModuleControlRequest::RouteBind {
        route_channel: 17,
        epoch: 3,
        target: surface(),
        identity: BindIdentity::new("direct", "session"),
        principal: Some(Principal::Direct),
        scope: None,
        call_mode: None,
        role_versions: None,
        consumer_capabilities: None,
        admission_facts: None,
    })
    .unwrap();
    body["operator_app"] = json!({"app": "alfonso-desktop", "pid": 42});
    let body = serde_json::to_vec(&body).unwrap();
    let frame = Frame::build(FrameType::Request, wire::control_flags(), 0, 0, 1, body).unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    handle_control_request(frame, &writer, &rig.state, &routes)
        .await
        .unwrap();
    let reply = recv_within(replies.recv(), crate::bounded::HANG_GUARD, "route bind").await;
    assert_eq!(reply.header.ty, FrameType::Response);
    routes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_permissions_page_gets_a_row_only_when_it_can_lift_it() {
    let rig = rig("deny-list");
    let list = listed(&rig, None).await;
    let rows = denies(&list);
    assert_eq!(rows.len(), 2, "{list}");
    assert_eq!(rows[0]["fleet"]["deny_id"], id(1));
    assert_eq!(rows[0]["fleet"]["computers"], "fleet");
    assert_eq!(
        rows[0]["scope_label"],
        "No Fonso may send email with Mail to press@example.com"
    );
    assert_eq!(
        rows[1]["scope_label"],
        "Cedar may not use save_note with Mail"
    );
    assert_eq!(rows[1]["fleet"]["computers"], json!([HERE, ELSEWHERE]));
    // Another Fonso's page has only what stops that Fonso.
    let birch = listed(&rig, Some(BIRCH)).await;
    assert_eq!(denies(&birch).len(), 1);

    rig.approvals.now().lifts_denies = false;
    assert!(denies(&listed(&rig, None).await).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_names_the_row_that_stops_it_only_while_that_is_listed() {
    let rig = rig("deny-stopped-by");
    let store = rig.state.store();
    // A restored store can hold one that nobody could add now.
    rig.deliver(&lift(3, &cedar_saves_nothing(), NOW));
    let outcome = store.add_target_rule("direct", CONNECTION, &allow_saving(CEDAR));
    let AddRuleOutcome::Applied(rule) = outcome.unwrap() else {
        panic!("a new rule");
    };
    let row = may_not(None, MAIL, SAVE, None);
    rig.deliver(&deny(4, vec![row], NOW));
    let stopped_by = |list: Value| {
        let rows = list["result"]["grants"].as_array().unwrap().clone();
        let row = rows.iter().find(|row| row["id"] == rule.as_str()).unwrap();
        row.get("stopped_by").cloned()
    };
    let named = stopped_by(listed(&rig, None).await).unwrap();
    assert!(named
        .as_str()
        .unwrap()
        .starts_with(&format!("fleet-deny:{}:", id(4))));
    rig.approvals.now().lifts_denies = false;
    assert_eq!(stopped_by(listed(&rig, None).await), None);

    let routes = app(&rig).await;
    let request = json!({"method": "policies.list", "params": {"connection_id": CONNECTION}});
    let policies = ask(&rig.state, &routes, request).await;
    let rules = policies["rules"].as_array().unwrap();
    let row = rules.iter().find(|row| row["id"] == rule.as_str()).unwrap();
    assert_eq!(
        row["stopped_by"], named,
        "the plugin's page always lists it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_here_takes_a_shared_no_back() {
    let rig = rig("deny-revoke");
    let list = listed(&rig, None).await;
    let row = denies(&list)[0].clone();
    let row_id = row["id"].as_str().unwrap();
    let revoke = json!({"method": "permissions.revoke", "params": {"id": row_id}});
    for principal in [Principal::Direct, reserved("cingulate")] {
        let (_, routes) = bind(&rig.state, principal, "test", surface()).await;
        let reply = ask(&rig.state, &routes, revoke.clone()).await;
        assert_eq!(reply["error"]["code"], "lift_required", "{reply}");
    }
    for fleet in [
        None,
        Some(
            json!({"scope": "all_computers", "grant_id": row["fleet"]["deny_id"],
                    "row_key": row["fleet"]["row_key"]}),
        ),
    ] {
        let mut event = json!({"revoke_id": "revoke-example", "module": "plexus",
            "grant_id": row_id, "requested_at_ms": NOW, "check": "device"});
        if let Some(fleet) = fleet {
            event["fleet"] = fleet;
        }
        let event = serde_json::from_value(event).unwrap();
        let confirmation = crate::bus_revokes::apply_revoke(&rig.state, event)
            .await
            .unwrap();
        let confirmation = serde_json::to_value(confirmation).unwrap();
        assert_eq!(confirmation["outcome"], "lift_required");
        assert!(confirmation.get("fleet_revoke").is_none());
    }
    assert_eq!(listed(&rig, None).await, list);
    assert!(rig.removals().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_approvals_reads_the_signed_record_of_a_shared_row() {
    let rig = rig("deny-record");
    rig.deliver(&permission(5, BIRCH).sign());
    let list = listed(&rig, None).await;
    let rows = list["result"]["grants"].as_array().unwrap();
    let record = |id: &Value| json!({"method": "permissions.record", "params": {"id": id}});
    let routes = cingulate(&rig).await;
    for (shared, signed) in [
        (denies(&list)[0], press()),
        (
            rows.iter()
                .find(|row| row["scope"] == "plugin_access")
                .unwrap(),
            permission(5, BIRCH).sign(),
        ),
    ] {
        let reply = ask(&rig.state, &routes, record(&shared["id"])).await;
        assert_eq!(
            reply["result"],
            json!({"container_b64url": URL_SAFE_NO_PAD.encode(signed),
                   "subject_names": {MAIL: "Mail"}})
        );
    }
    let missing = json!({"result": {"outcome": "not_found"}});
    let local = rig
        .state
        .store()
        .add_target_rule("direct", CONNECTION, &allow_saving(BIRCH));
    let AddRuleOutcome::Applied(local) = local.unwrap() else {
        panic!("a new rule");
    };
    for id in [
        json!(local),
        json!("fleet-deny:unknown"),
        json!("plx_unknown"),
    ] {
        assert_eq!(ask(&rig.state, &routes, record(&id)).await, missing, "{id}");
    }
    let (_, direct) = bind(&rig.state, Principal::Direct, "test", surface()).await;
    let reply = ask(&rig.state, &direct, record(&denies(&list)[0]["id"])).await;
    assert_eq!(reply["error"]["code"], "permissions_operator_required");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_that_this_version_cannot_read_degrades_the_module() {
    let rig = rig("deny-unread");
    let health = || {
        crate::background::refresh_store_health(&rig.state, &[]);
        serde_json::to_value(crate::background::health_report(&rig.state)).unwrap()
    };
    let before = health();
    assert_eq!(before["metrics"]["sharedPermissions"]["unread_denies"], 0);
    assert!(!before.to_string().contains(UNREAD_DENY));
    let unread = unread_deny(6, MAIL, NOW);
    rig.deliver(&unread);
    let after = health();
    assert_eq!(after["status"], "degraded", "{after}");
    assert_eq!(
        after["summary"],
        "A Don't allow from another computer needs a newer version of Service Connections."
    );
    assert!(after["detail"].as_str().unwrap().contains(UNREAD_DENY));
    // It stops nothing, because nobody here knows what it forbids.
    assert_eq!(denies(&listed(&rig, None).await).len(), 2);
    rig.deliver(&lift(7, &unread, NOW));
    assert!(!health().to_string().contains(UNREAD_DENY));
}

/// The replies for the apps. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_dont_allow_samples_are_recorded() {
    let rig = rig("deny-samples");
    rig.deliver(&permission(5, BIRCH).sign());
    let store = rig.state.store();
    rig.deliver(&lift(3, &cedar_saves_nothing(), NOW - 900));
    let outcome = store.add_target_rule("direct", CONNECTION, &allow_saving(CEDAR));
    let AddRuleOutcome::Applied(rule) = outcome.unwrap() else {
        panic!("a new rule");
    };
    let row = may_not(Some(CEDAR), MAIL, SAVE, None);
    let computers = Computers::Listed(vec![HERE.into(), ELSEWHERE.into()]);
    rig.deliver(&deny_on(4, vec![row], NOW - 800, computers));

    // Rules of this computer have random ids and are dated by the real clock.
    let stable = |mut reply: Value| {
        for list in ["/result/grants", "/rules"] {
            for row in reply
                .pointer_mut(list)
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                if row["id"] == rule.as_str() {
                    row["id"] = json!("plxr_fixture");
                    if row.get("granted_at_ms").is_some() {
                        row["granted_at_ms"] = json!(NOW);
                    }
                }
            }
        }
        reply
    };
    let mut samples = Vec::new();
    let mut record = |name: &'static str, request: Value, reply: Value| {
        samples.push((name, json!({"request": request, "reply": reply})));
    };
    let list = json!({"method": "permissions.list", "params": {}});
    let page = listed(&rig, None).await;
    let rows = page["result"]["grants"].as_array().unwrap();
    let id_of = |scope: &str| {
        let row = rows.iter().find(|row| row["scope"] == scope).unwrap();
        row["id"].clone()
    };
    let (shared_no, shared_permission) = (id_of("target_rule"), id_of("plugin_access"));
    record("permissions-list.json", list.clone(), stable(page.clone()));
    rig.approvals.now().lifts_denies = false;
    let older = listed(&rig, None).await;
    record("permissions-list-older-approvals.json", list, stable(older));

    let desktop = app(&rig).await;
    let request = json!({"method": "policies.list", "params": {"connection_id": CONNECTION}});
    let reply = ask(&rig.state, &desktop, request.clone()).await;
    record("policies-list.json", request, stable(reply));
    let request = json!({"method": "rules.add", "params": {
        "connection_id": CONNECTION, "action": "save_note", "effect": "allow",
        "holder": {"kind": "agent", "agent_id": CEDAR}}});
    let reply = ask(&rig.state, &desktop, request.clone()).await;
    record("rules-add-stopped.json", request, reply);

    let approvals = cingulate(&rig).await;
    for (name, method, id) in [
        (
            "permissions-record-deny.json",
            "permissions.record",
            &shared_no,
        ),
        (
            "permissions-record-permission.json",
            "permissions.record",
            &shared_permission,
        ),
        (
            "permissions-record-not-found.json",
            "permissions.record",
            &json!("plxr_fixture"),
        ),
        (
            "permissions-revoke-lift-required.json",
            "permissions.revoke",
            &shared_no,
        ),
    ] {
        let request = json!({"method": method, "params": {"id": id}});
        let reply = ask(&rig.state, &approvals, request.clone()).await;
        record(name, request, reply);
    }
    crate::test_fixtures::check_captured_samples(
        "shared-dont-allow-v1",
        "PLEXUS_REGENERATE_SHARED_DONT_ALLOW",
        samples,
    );
}
