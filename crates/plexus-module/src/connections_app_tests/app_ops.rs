use super::*;

mod reasons;
use subc_protocol::session::{OperatorConfirmKind, OperatorConfirmReply, OperatorConfirmRequest};

mod audit_pairing;
mod paired_owner;
mod policy_rules;
mod samples;
mod unavailable_action;

const ADD: &str = "rules.add";
const LIST: &str = "policies.list";
const SET: &str = "policies.set";
const AUDIT: &str = "audit.list";
const SHARED: &str = "shared";
const SEND: &str = "send";

fn seed_app(store: &PlexusStore, owner: &str, connection: &str) {
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":"app_ops", "name":"Test Mail", "description":"Test connector",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":"https://example.test/mcp"}, "auth":{"mode":"none"},
        "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "actions_baseline":[
            {"name":"inspect", "risk":"read", "input_schema":{"type":"object"}},
            {"name":"send", "risk":"write", "words":{"to":"send mail to","does":"sends mail"},
             "input_schema":{"type":"object","properties":{"to":{"type":"string"}}, "required":["to"]},
             "targets":[{"kind":"email","pointer":"/to"}]},
            {"name":"navigate", "risk":"write", "words":{"to":"navigate to","does":"navigates"},
             "input_schema":{"type":"object","properties":{"url":{"type":"string"}}, "required":["url"]},
             "targets":[{"kind":"web.host","pointer":"/url"}]}
        ],
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga"
    })).unwrap();
    store.upsert_manifest("system", &manifest).unwrap();
    store
        .insert_connection(owner, connection, "app_ops", "active", &json!({}))
        .unwrap();
    assert_eq!(
        store
            .seed_catalog_from_manifest(owner, connection, "app_ops")
            .unwrap(),
        3
    );
}

fn attach_work_account(store: &PlexusStore) {
    let connection = store.connection("direct", SHARED).unwrap().unwrap();
    assert!(store
        .rebind_credential_reference("direct", SHARED, connection.generation, "oauth:gmail:work")
        .unwrap());
}

fn add_params(action: &str, kind: &str, scope: &str, value: &str, effect: &str) -> Value {
    json!({"connection_id":SHARED,"action":action,"holder":{"kind":"any_local"},
           "target":{"kind":kind,"scope":scope,"value":value},"effect":effect})
}

fn policy(action: &str, effect: &str) -> Value {
    json!({"connection_id":SHARED,"action":action,"effect":effect})
}

async fn bind_owner(rig: &mut Rig, bind: Value) -> String {
    let reply = rig.bind_wire(bind).await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    let binding = rig.routes.binding(17, 3).unwrap().unwrap();
    principal::principal_key(&binding.principal)
}

pub(super) async fn begin_check(rig: &mut Rig, method: &str, params: Value) -> (u64, Frame, Value) {
    begin_check_as(rig, method, method, params).await
}

/// Like `begin_check`, for a request whose confirmation names another
/// operation, such as removing a denial, which asks under
/// `permissions.unblock`.
pub(super) async fn begin_check_as(
    rig: &mut Rig,
    method: &str,
    operation: &str,
    params: Value,
) -> (u64, Frame, Value) {
    let id = rig
        .request(17, 3, json!({"method":method,"params":params}))
        .await;
    let check = bounded::recv_within(
        rig.replies.recv(),
        crate::bounded::HANG_GUARD,
        "app operation confirmation",
    )
    .await;
    assert_eq!(
        (check.header.channel, check.header.ty),
        (0, FrameType::Request),
        "{}",
        body(&check)
    );
    let request: OperatorConfirmRequest = serde_json::from_slice(&check.body).unwrap();
    assert_eq!(request.kind, Some(OperatorConfirmKind::Operation));
    assert_eq!(request.operation.as_deref(), Some(operation));
    assert_eq!((request.route_channel, request.route_epoch), (17, 3));
    let wire = body(&check);
    (id, check, wire)
}

pub(super) async fn answer_check(
    rig: &mut Rig,
    id: u64,
    check: &Frame,
    refusal: Option<&str>,
) -> Frame {
    let (ty, response) = match refusal {
        Some(code) => (
            FrameType::Error,
            serde_json::to_value(ErrorBody::new(code, "fixture check refusal")).unwrap(),
        ),
        None => (
            FrameType::Response,
            serde_json::to_value(OperatorConfirmReply::confirmed()).unwrap(),
        ),
    };
    let frame = Frame::build_with_version(
        check.header.ver,
        ty,
        wire::control_flags(),
        0,
        0,
        check.header.corr,
        serde_json::to_vec(&response).unwrap(),
    )
    .unwrap();
    assert!(rig.routes.control_replies.complete(frame));
    rig.frame(id).await
}

#[tokio::test]
async fn route_admission_uses_only_the_daemon_app_stamp_and_phone_production_proof() {
    let mut rig = Rig::new();
    let direct = bind_owner(&mut rig, local_bind(Some("alfonso-desktop"))).await;
    let paired = bind_owner(&mut rig, paired_bind("fed-app", "app")).await;
    assert_ne!(direct, paired);
    seed_app(rig.state.store(), &direct, SHARED);
    for (bind, reads, writes) in [
        (local_bind(None), false, false),
        (local_bind(Some("alfonso-desktop")), true, true),
        (paired_bind("fed-app", "app"), true, true),
        (phone_bind(Some("production")), true, true),
        (phone_bind(None), true, false),
        (phone_bind(Some("development")), true, false),
        (scoped_bind(false), false, false),
        (paired_bind("fed-computer", "computer"), false, false),
    ] {
        bind_owner(&mut rig, bind).await;
        for (method, params) in [(LIST, json!({"connection_id":SHARED})), (AUDIT, json!({}))] {
            let reply = rig.call(method, params).await;
            if reads {
                assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
            } else {
                refused(&reply, "caller_not_allowed");
            }
        }
        let reply = rig.call(SET, policy(SEND, "block")).await;
        if writes {
            assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
        } else {
            refused(&reply, "caller_not_allowed");
        }
        let params = add_params(SEND, "email", "exact", "Bob <BOB@example.com>", "allow");
        let reply = rig.call("rules.prepare", params.clone()).await;
        if writes {
            assert_eq!(
                body(&reply),
                json!({"result":{"records":[],"reason":"this_computer_only"}})
            );
            let (id, check, request) = begin_check(&mut rig, ADD, params).await;
            assert!(request["summary"]
                .as_str()
                .unwrap()
                .contains("bob@example.com"));
            assert_eq!(
                body(
                    &answer_check(
                        &mut rig,
                        id,
                        &check,
                        Some(subc_protocol::error_codes::OPERATOR_DECLINED)
                    )
                    .await
                ),
                json!({"outcome":"declined"})
            );
        } else {
            refused(&reply, "caller_not_allowed");
            refused(&rig.call(ADD, params).await, "caller_not_allowed");
        }
    }
}

#[tokio::test]
async fn every_paired_phone_can_read_and_watch_the_overview_but_not_set_search_limits() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let desktop = rig.call(OVERVIEW, json!({})).await;
    assert_eq!(desktop.header.ty, FrameType::Response);
    for proof in [Some("production"), None, Some("development")] {
        bind_owner(&mut rig, phone_bind(proof)).await;
        let overview = rig.call(OVERVIEW, json!({})).await;
        assert_eq!(
            overview.header.ty,
            FrameType::Response,
            "{proof:?}: {}",
            body(&overview)
        );
        assert_eq!(body(&overview), body(&desktop), "{proof:?}");
        let watch = rig
            .request(17, 3, json!({"method":WATCH,"params":{"digest":"stale"}}))
            .await;
        let notice = rig.frame(watch).await;
        assert_eq!(notice.header.ty, FrameType::StreamData, "{proof:?}");
        assert_eq!(
            body(&notice),
            json!({"digest":body(&overview)["digest"]}),
            "{proof:?}"
        );
        assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
        refused(
            &rig.call(LIMIT, json!({"provider":"brave","limit":5})).await,
            "caller_not_allowed",
        );
    }
}

#[tokio::test]
async fn every_allow_checks_the_canonical_rule_before_writing() {
    use plexus_core::storage::target_rules::{RuleEffect, RuleTarget};
    let mut rig = Rig::new();
    bind_owner(&mut rig, phone_bind(Some("production"))).await;
    let owner = "direct";
    seed_app(rig.state.store(), owner, SHARED);
    let params = add_params(SEND, "email", "exact", "Bob <BOB@example.com>", "allow");
    for code in [
        subc_protocol::error_codes::OPERATOR_DECLINED,
        "OPERATOR_UNAVAILABLE",
    ] {
        let (id, check, request) = begin_check(&mut rig, ADD, params.clone()).await;
        assert_eq!(
            request["summary"],
            "Let any Fonso send mail to bob@example.com with Test Mail without asking"
        );
        let reply = answer_check(&mut rig, id, &check, Some(code)).await;
        if code == subc_protocol::error_codes::OPERATOR_DECLINED {
            assert_eq!(body(&reply), json!({"outcome":"declined"}));
        } else {
            refused(&reply, "operator_confirmation_unavailable");
        }
        assert!(rig
            .state
            .store()
            .list_target_rules(owner, None)
            .unwrap()
            .is_empty());
    }
    let (id, check, _) = begin_check(&mut rig, ADD, params.clone()).await;
    let added = body(&answer_check(&mut rig, id, &check, None).await);
    assert_eq!(added["outcome"], "added");
    assert!(added["rule_id"].as_str().unwrap().starts_with("plxr_"));
    let report = crate::history_reports::take_test_report(
        rig.state.store(),
        plexus_core::storage::history_reports::ReportKind::Given,
    )
    .expect("the allow rule was reported");
    assert_eq!(report["pressed"], "rule_added");
    assert_eq!(report["by"]["verified"], true);
    let rules = rig.state.store().list_target_rules(owner, None).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].rule.effect, RuleEffect::Allow);
    assert!(
        matches!(&rules[0].rule.target, RuleTarget::Target { value, .. } if value == "bob@example.com")
    );
    let (id, check, _) = begin_check(&mut rig, ADD, params.clone()).await;
    assert_eq!(
        body(&answer_check(&mut rig, id, &check, None).await),
        json!({"outcome":"unchanged","rule_id":added["rule_id"]})
    );

    let (id, check, request) = begin_check(
        &mut rig,
        ADD,
        add_params(SEND, "email", "domain", "example.com", "allow"),
    )
    .await;
    assert_eq!(
        request["summary"],
        "Let any Fonso send mail to anyone at example.com with Test Mail without asking"
    );
    let goodbye =
        Frame::build(FrameType::Goodbye, wire::control_flags(), 17, 3, 0, vec![]).unwrap();
    assert!(handle_frame(goodbye, &rig.writer, &rig.state, &rig.routes)
        .await
        .unwrap());
    refused(
        &answer_check(&mut rig, id, &check, None).await,
        "operator_confirmation_unavailable",
    );
    assert_eq!(
        rig.state.store().list_target_rules(owner, None).unwrap(),
        rules
    );
}

#[tokio::test]
async fn deny_rule_saves_without_sending_operator_confirmation() {
    let mut rig = Rig::new();
    bind_owner(&mut rig, phone_bind(Some("production"))).await;
    seed_app(rig.state.store(), "direct", SHARED);
    let params = add_params(SEND, "email", "exact", "Bob <BOB@example.com>", "deny");
    let id = rig
        .request(17, 3, json!({"method":ADD,"params":params}))
        .await;
    let first = bounded::recv_within(
        rig.replies.recv(),
        crate::bounded::HANG_GUARD,
        "deny rule reply",
    )
    .await;
    assert_eq!(
        (first.header.ty, first.header.channel, first.header.corr),
        (FrameType::Response, 17, id)
    );
    assert_eq!(body(&first)["outcome"], "added");
    let report = crate::history_reports::take_test_report(
        rig.state.store(),
        plexus_core::storage::history_reports::ReportKind::Given,
    )
    .expect("the deny rule was reported");
    assert_eq!(report["pressed"], "rule_added");
    assert!(report["by"].get("verified").is_none());
    let rules = rig
        .state
        .store()
        .list_target_rules("direct", Some(SHARED))
        .unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(
        rules[0].rule.effect,
        plexus_core::storage::target_rules::RuleEffect::Deny
    );
}

#[tokio::test]
async fn invalid_rule_inputs_and_foreign_connections_are_refused_before_checking() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    seed_app(rig.state.store(), "reserved:callosum", "foreign");
    for (action, kind, scope, value, code, field) in [
        (
            SEND,
            "unknown",
            "exact",
            "bob@example.com",
            "invalid_request",
            None,
        ),
        (
            SEND,
            "email",
            "unknown",
            "bob@example.com",
            "invalid_request",
            None,
        ),
        (
            SEND,
            "email",
            "exact",
            "not an address",
            "invalid_target_value",
            Some("target.value"),
        ),
        (
            SEND,
            "web.host",
            "exact",
            "example.com",
            "target_kind_not_declared",
            Some("target.kind"),
        ),
        (
            SEND,
            "email",
            "domain",
            "mail.yahoo.com",
            "public_mail_domain",
            Some("target.value"),
        ),
    ] {
        let response = rig
            .call(ADD, add_params(action, kind, scope, value, "allow"))
            .await;
        refused(&response, code);
        if let Some(field) = field {
            let mut expected = json!({"field":field});
            match code {
                "invalid_target_value" => {
                    expected["causes"] = json!([
                        {"code":"destination_unusable","group":"input","started":"no","values":{"kind":kind}}
                    ])
                }
                "public_mail_domain" => {
                    expected["causes"] = json!([
                        {"code":"public_mail_domain","group":"input","started":"no","values":{"domain":value}}
                    ])
                }
                _ => {}
            }
            assert_eq!(body(&response)["detail"], expected);
        }
    }
    for (action, kind, scope, value) in [
        (SEND, "email", "domain", "co.uk"),
        (SEND, "email", "domain", "intranet"),
        ("navigate", "web.host", "domain", "github.io"),
        ("navigate", "web.host", "domain", "127.0.0.1"),
        ("navigate", "web.host", "domain", "localhost"),
        ("navigate", "web.host", "domain", "www.example.com"),
        ("navigate", "web.host", "exact", "https://example.com/"),
    ] {
        let response = rig
            .call(ADD, add_params(action, kind, scope, value, "allow"))
            .await;
        refused(&response, "invalid_target_value");
        // A cause names the choice in the form that all the lists use.
        let kind = kind.replace('.', "_");
        assert_eq!(
            body(&response)["detail"],
            json!({"field":"target.value","causes":[
                {"code":"destination_unusable","group":"input","started":"no","values":{"kind":kind}}
            ]})
        );
    }
    let valid = add_params(SEND, "email", "exact", "bob@example.com", "allow");
    for (key, value, code) in [
        ("connection_id", json!("foreign"), "unknown_connection"),
        ("connection_id", json!("missing"), "unknown_connection"),
        ("action", json!("missing"), "unknown_action"),
        ("holder", json!({"kind":"agent"}), "invalid_request"),
        (
            "holder",
            json!({"kind":"any_local","agent_id":"not-allowed"}),
            "invalid_request",
        ),
        ("holder", json!({"kind":"module"}), "invalid_request"),
        ("effect", json!("block"), "invalid_request"),
        ("owner", json!("reserved:callosum"), "invalid_request"),
    ] {
        let mut params = valid.clone();
        params[key] = value;
        refused(&rig.call(ADD, params).await, code);
    }
    let long = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60)
    );
    let (id, check, prompt) = begin_check(
        &mut rig,
        ADD,
        add_params(SEND, "email", "exact", &long, "allow"),
    )
    .await;
    let summary = prompt["summary"].as_str().unwrap();
    assert_eq!(summary.chars().count(), 200);
    assert!(summary.ends_with("… with Test Mail without asking"));
    assert!(prompt.get("words").is_none());
    answer_check(
        &mut rig,
        id,
        &check,
        Some(subc_protocol::error_codes::OPERATOR_DECLINED),
    )
    .await;
    assert!(rig
        .state
        .store()
        .list_target_rules("direct", None)
        .unwrap()
        .is_empty());

    crate::operator_question_tests::enable(&rig.routes);
    let (id, check, request) = begin_check(
        &mut rig,
        ADD,
        add_params("*", "web.host", "domain", "EXAMPLE.COM", "allow"),
    )
    .await;
    assert_eq!(
        request["summary"],
        "Let any Fonso use Test Mail with example.com and its subdomains without asking"
    );
    assert!(request.get("words").is_none());
    assert_eq!(
        body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
        "added"
    );
}

#[tokio::test]
async fn allow_check_summaries_use_the_reviewed_connection_label() {
    let mut rig = Rig::new();
    crate::operator_question_tests::enable(&rig.routes);
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    attach_work_account(rig.state.store());

    for (action, summary) in [
        (
            SEND,
            "let every Fonso that uses Test Mail (work) run Send mail without asking",
        ),
        (
            "inspect",
            "let every Fonso that uses Test Mail (work) run Inspect without asking",
        ),
        (
            "*",
            "Let Fonsos use Test Mail (work) for actions without their own setting without asking",
        ),
    ] {
        let (id, check, request) = begin_check(&mut rig, SET, policy(action, "allow")).await;
        assert_eq!(request["summary"], summary);
        match action {
            "inspect" => crate::operator_question_tests::record(&request, "ask_let_all_use_tool"),
            "*" => assert!(request.get("words").is_none()),
            _ => {
                crate::operator_question_tests::check(&request, "ask_let_all_use_tool");
            }
        }
        assert_eq!(
            body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
            "set"
        );
    }

    let whole_action = json!({
        "connection_id": SHARED, "action": SEND, "effect": "allow",
        "holder": {"kind": "agent", "agent_id": "agent-a"},
    });
    for (params, summary) in [
        (whole_action, "let the Fonso agent-a use the tool Send mail in Test Mail (work) without asking"),
        (add_params("navigate", "web.host", "domain", "EXAMPLE.COM", "allow"),
         "Let any Fonso navigate to example.com and its subdomains with Test Mail (work) without asking"),
    ] {
        let (id, check, request) = begin_check(&mut rig, ADD, params).await;
        assert_eq!(request["summary"], summary);
        if summary.starts_with("let the Fonso") {
            crate::operator_question_tests::record(&request, "ask_let_use_tool");
        } else {
            assert!(request.get("words").is_none());
        }
        assert_eq!(body(&answer_check(&mut rig, id, &check, None).await)["outcome"], "added");
    }
}

#[tokio::test]
async fn operator_question_for_one_fonso_to_email_an_exact_address() {
    let mut rig = Rig::new();
    crate::operator_question_tests::enable(&rig.routes);
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    let mut params = add_params(SEND, "email", "exact", "Cedar <CEDAR@example.com>", "allow");
    params["holder"] = json!({"kind":"agent", "agent_id":"agent-a"});
    let (id, check, request) = begin_check(&mut rig, ADD, params).await;
    assert_eq!(
        request["summary"],
        "let the Fonso agent-a email cedar@example.com with Test Mail without asking"
    );
    crate::operator_question_tests::record(&request, "ask_let_email");
    answer_check(
        &mut rig,
        id,
        &check,
        Some(subc_protocol::error_codes::OPERATOR_DECLINED),
    )
    .await;
}

#[tokio::test]
async fn whole_action_wildcard_rule_check_reads_all_tools() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    attach_work_account(rig.state.store());
    // A `*` rule covers every action, including actions with their own
    // setting, so its confirmation reads as all tools. The `*` policy
    // wording stays with `policies.set`.
    let params = json!({"connection_id": SHARED, "action": "*",
        "holder": {"kind": "any_local"}, "effect": "allow"});
    let (id, check, request) = begin_check(&mut rig, ADD, params).await;
    assert_eq!(
        request["summary"],
        "Let any Fonso use all tools in Test Mail (work) without asking"
    );
    assert_eq!(
        body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
        "added"
    );
    // Narrowing access asks nothing: a deny `*` rule is added with no check.
    let reply = rig
        .call(
            ADD,
            json!({"connection_id": SHARED, "action": "*",
        "holder": {"kind": "any_local"}, "effect": "deny"}),
        )
        .await;
    assert_eq!(body(&reply)["outcome"], "added");

    // The history hears about both.
    use plexus_core::storage::{history_reports::ReportKind::Given, now_ms};
    let store = rig.state.store();
    for effect in [Value::Null, json!("deny")] {
        let pending = store
            .first_history_report(Given, now_ms())
            .unwrap()
            .unwrap();
        store.finish_history_report(Given, &pending.id).unwrap();
        let report: Value = serde_json::from_str(&pending.body).unwrap();
        assert_eq!(report["pressed"], "rule_added");
        assert_eq!(report["by"]["place"], "this_computer");
        assert_eq!(report["rows"][0]["effect"], effect);
    }
}

#[tokio::test]
async fn rule_check_uses_a_known_alfonsos_name() {
    use plexus_core::storage::target_rules::RuleHolder;

    struct NamedFleet;
    impl catalog_consumer::Fleet for NamedFleet {
        async fn identity(&self) -> Result<Value, catalog_consumer::Refusal> {
            Ok(json!({"agents":[{"agentId":"agent-a","displayName":"ALF"}]}))
        }
    }

    let holder = RuleHolder::Agent("agent-a".into());
    let names = crate::app_ops::holder_names(&holder, &NamedFleet).await;
    assert_eq!(crate::app_ops::rule_check_holder(&holder, &names), "ALF");
}

#[tokio::test]
async fn policies_show_stored_default_and_inherited_effect_and_check_only_new_allows() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    assert_eq!(
        body(&rig.call(SET, policy("*", "block")).await),
        json!({"outcome":"set"})
    );
    let pick = |list: &Value, action: &str| {
        list["policies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action"] == action)
            .unwrap()
            .clone()
    };
    let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    assert_eq!(list["policies"].as_array().unwrap().len(), 4);
    let wildcard = pick(&list, "*");
    assert_eq!(
        wildcard,
        json!({"action":"*","action_label":"*","title":"Actions without their own setting","targets":[],"setting":"block","default":null,"in_force":null,
        "label":"the setting for actions without their own"})
    );
    let send = pick(&list, SEND);
    assert_eq!(
        (
            send.get("setting").cloned(),
            send["default"].clone(),
            send["in_force"].clone()
        ),
        (Some(Value::Null), json!("ask_first"), json!("block"))
    );
    assert!(send.get("effect").is_none());
    assert!(send.get("baseline").is_none());
    assert_eq!(send["action_label"], "send");
    assert_eq!(
        send["words"],
        json!({"to":"send mail to","does":"sends mail"})
    );
    assert_eq!(send["targets"], json!(["email"]));
    assert_eq!(send["title"], "Send mail");
    assert_eq!(pick(&list, "navigate")["title"], "Navigate");
    assert_eq!(pick(&list, "inspect")["title"], "Inspect");
    assert_eq!(pick(&list, "inspect")["targets"], json!([]));
    assert!(pick(&list, "inspect").get("words").is_none());
    assert_eq!(
        send["label"],
        "The connection setting blocks calls to send mail with “Test Mail”"
    );
    assert_eq!(pick(&list, "inspect")["default"], "allow");

    rig.state
        .store()
        .disable_catalog_action("direct", SHARED, "inspect")
        .unwrap();
    let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    assert!(list["policies"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["action"] != "inspect"));

    for answer in [
        Some(subc_protocol::error_codes::OPERATOR_DECLINED),
        Some("OPERATOR_UNAVAILABLE"),
        None,
    ] {
        let (id, check, _) = begin_check(&mut rig, SET, policy(SEND, "allow")).await;
        let reply = answer_check(&mut rig, id, &check, answer).await;
        match answer {
            Some(subc_protocol::error_codes::OPERATOR_DECLINED) => {
                assert_eq!(body(&reply), json!({"outcome":"declined"}))
            }
            Some(_) => refused(&reply, "operator_confirmation_unavailable"),
            None => assert_eq!(body(&reply), json!({"outcome":"set"})),
        }
        let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
        assert_eq!(
            pick(&list, SEND)["in_force"],
            if answer.is_none() { "allow" } else { "block" }
        );
    }
    assert_eq!(
        body(&rig.call(SET, policy(SEND, "allow")).await),
        json!({"outcome":"unchanged"})
    );
    assert_eq!(
        body(&rig.call(SET, policy(SEND, "ask_first")).await),
        json!({"outcome":"set"})
    );
    assert_eq!(
        body(&rig.call(SET, policy(SEND, "ask_first")).await),
        json!({"outcome":"unchanged"})
    );
    rig.state
        .store()
        .set_policy("direct", SHARED, SEND, "allow", Some(1))
        .unwrap();
    let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    assert_eq!(pick(&list, SEND)["setting"], "allow");
    assert_eq!(pick(&list, SEND)["in_force"], "block");
    let (id, check, _) = begin_check(&mut rig, SET, policy(SEND, "allow")).await;
    assert_eq!(
        body(&answer_check(&mut rig, id, &check, None).await),
        json!({"outcome":"set"})
    );
}

/// The same rule as in the terminal, on every route that may set a policy.
#[tokio::test]
async fn asking_first_where_calls_are_blocked_needs_the_person() {
    let mut rig = Rig::new();
    crate::operator_question_tests::enable(&rig.routes);
    let direct = bind_owner(&mut rig, local_bind(Some("alfonso-desktop"))).await;
    seed_app(rig.state.store(), &direct, SHARED);
    let stored = |rig: &Rig, action: &str| {
        let rows = rig.state.store().list_policies("direct", Some(SHARED));
        let mut rows = rows.unwrap().into_iter();
        rows.find(|row| row.action_selector == action)
            .map(|row| row.effect)
    };
    for bind in [
        local_bind(Some("alfonso-desktop")),
        paired_bind("fed-app", "app"),
        phone_bind(Some("production")),
    ] {
        bind_owner(&mut rig, bind).await;
        // Blocking asks nobody.
        assert_eq!(
            body(&rig.call(SET, policy(SEND, "block")).await)["outcome"],
            "set"
        );
        for answer in [
            Some(subc_protocol::error_codes::OPERATOR_DECLINED),
            Some("OPERATOR_UNAVAILABLE"),
            None,
        ] {
            let (id, check, request) = begin_check(&mut rig, SET, policy(SEND, "ask_first")).await;
            assert_eq!(
                request["summary"],
                "stop blocking Send mail in Test Mail. It asks you first then, unless you always allowed it"
            );
            crate::operator_question_tests::record(&request, "ask_unblock_tool");
            let reply = answer_check(&mut rig, id, &check, answer).await;
            match answer {
                Some(subc_protocol::error_codes::OPERATOR_DECLINED) => {
                    assert_eq!(body(&reply), json!({"outcome":"declined"}))
                }
                Some(_) => refused(&reply, "operator_confirmation_unavailable"),
                None => assert_eq!(body(&reply), json!({"outcome":"set"})),
            }
            let expected = if answer.is_none() {
                "ask_first"
            } else {
                "block"
            };
            assert_eq!(stored(&rig, SEND).as_deref(), Some(expected));
        }
    }

    // A block of every action counts, too, and one set while the person answers
    // stays.
    rig.call(SET, policy("*", "block")).await;
    let (id, check, _) = begin_check(&mut rig, SET, policy("navigate", "ask_first")).await;
    rig.state
        .store()
        .set_policy("direct", SHARED, "navigate", "block", None)
        .unwrap();
    let late = answer_check(&mut rig, id, &check, None).await;
    refused(&late, "operator_confirmation_unavailable");
    assert_eq!(stored(&rig, "navigate").as_deref(), Some("block"));
}

fn decision(store: &PlexusStore, owner: &str, connection: &str, agent: &str, key: &str) {
    let allowed = ("allow", "credential_resolved");
    decided(store, owner, connection, agent, key, allowed);
}

/// A call's row in the history, with the decision and its reason code.
fn decided(
    store: &PlexusStore,
    owner: &str,
    connection: &str,
    agent: &str,
    key: &str,
    (decision, reason): (&str, &str),
) {
    let mut row = AuditRecord::ceremony(owner, None, Some(connection), SEND, "", None);
    row.agent_id = Some(agent.into());
    row.gate = Some("policy".into());
    row.outcome = None;
    row.decision = decision.into();
    row.reason_code = reason.into();
    row.args_redaction_summary = Some(format!(
        "args_hash:fixture targets:{}",
        json!([{"kind":"email","value":key,"rule_id":null}])
    ));
    store.append_audit(&row).unwrap();
}

#[tokio::test]
async fn a_description_kept_as_title_never_stands_in_for_an_actions_name() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    let schema = json!({"type":"object"});
    rig.state
        .store()
        .upsert_catalog_action(&plexus_core::CatalogActionInput {
            connection_id: SHARED.into(),
            principal: "direct".into(),
            name: "inspect".into(),
            title: Some("Look at one item.\n\n**IMPORTANT:** pass its id.".into()),
            schema_hash: plexus_core::jcs::jcs_sha256(&schema).unwrap(),
            schema,
            risk: "read".into(),
            severity: "S2".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
    let row = list["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["action"] == "inspect")
        .unwrap();
    assert_eq!(row["action_label"], "inspect");
    assert_eq!(row["title"], "Inspect");
    assert_eq!(
        row["label"],
        "The connection setting allows calls to use “Test Mail” for inspect"
    );
}

#[tokio::test]
async fn apps_ignore_non_operator_data_even_when_connection_ids_collide() {
    let mut rig = Rig::new();
    let direct = bind_owner(&mut rig, local_bind(Some("alfonso-desktop"))).await;
    let paired = bind_owner(&mut rig, paired_bind("fed-app", "app")).await;
    seed_app(rig.state.store(), &direct, SHARED);
    seed_app(rig.state.store(), &paired, SHARED);
    seed_app(rig.state.store(), &paired, "foreign_only");
    rig.state
        .store()
        .set_policy(&paired, SHARED, SEND, "block", None)
        .unwrap();
    decision(rig.state.store(), &direct, SHARED, "agent-a", "direct-old");
    decision(rig.state.store(), &paired, SHARED, "agent-a", "paired-old");
    decision(rig.state.store(), &direct, SHARED, "agent-a", "direct-new");
    decision(rig.state.store(), &paired, SHARED, "agent-a", "paired-new");
    decision(rig.state.store(), &direct, SHARED, "agent-b", "other-agent");
    decision(
        rig.state.store(),
        &paired,
        "foreign_only",
        "agent-a",
        "other-connection",
    );
    for (bind, actor) in [
        (local_bind(Some("alfonso-desktop")), &direct),
        (paired_bind("fed-app", "app"), &paired),
        (phone_bind(Some("production")), &paired),
        (phone_bind(None), &paired),
    ] {
        assert_eq!(bind_owner(&mut rig, bind).await, *actor);
        let list = body(&rig.call(LIST, json!({"connection_id":SHARED})).await);
        assert_eq!(
            list["policies"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["action"] == SEND)
                .unwrap()["in_force"],
            "ask_first"
        );
        let params = json!({"connection_id":SHARED,"agent_id":"agent-a","limit":1});
        let first = body(&rig.call(AUDIT, params.clone()).await);
        assert_eq!(first["entries"][0]["targets"][0]["value"], "direct-new");
        assert_eq!(first["entries"][0]["holder_name"], "a Fonso (agent-a)");
        let mut params = params;
        params["cursor"] = first["next_cursor"].clone();
        let second = body(&rig.call(AUDIT, params).await);
        assert_eq!(second["entries"][0]["targets"][0]["value"], "direct-old");
        assert!(second["next_cursor"].is_null());
    }
    bind_owner(&mut rig, phone_bind(Some("production"))).await;
    let mut params = policy(SEND, "block");
    params["connection_id"] = json!("foreign_only");
    refused(&rig.call(SET, params).await, "unknown_connection");
    refused(
        &rig.call(LIST, json!({"connection_id":"foreign_only"}))
            .await,
        "unknown_connection",
    );
    assert_eq!(
        body(
            &rig.call(AUDIT, json!({"connection_id":"foreign_only"}))
                .await
        ),
        json!({"entries":[],"next_cursor":null})
    );
    let mut add = add_params(SEND, "email", "exact", "paired@example.com", "allow");
    add["holder"] = json!({"kind":"agent","agent_id":"agent-a"});
    let (id, check, _) = begin_check(&mut rig, ADD, add).await;
    assert_eq!(
        body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
        "added"
    );
    assert!(rig
        .state
        .store()
        .list_target_rules(&paired, None)
        .unwrap()
        .is_empty());
    assert_eq!(
        rig.state
            .store()
            .list_target_rules(&direct, None)
            .unwrap()
            .len(),
        1
    );
}
