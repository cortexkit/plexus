use super::*;
use std::{fs, path::Path};

#[tokio::test]
async fn app_operation_samples() {
    let mut rig = Rig::new();
    let mut samples = serde_json::Map::new();
    let valid = add_params(SEND, "email", "exact", "Bob <BOB@example.com>", "allow");
    rig.bind(None).await;
    let unadmitted = rig.call(ADD, valid.clone()).await;
    refused(&unadmitted, "caller_not_allowed");
    samples.insert("not_admitted".into(), sample_frame(&unadmitted));
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    seed_app(rig.state.store(), "reserved:callosum", "foreign");
    attach_work_account(rig.state.store());
    rig.state
        .store()
        .insert_connection(
            "direct",
            "uncatalogued",
            "missing_app",
            "active",
            &json!({}),
        )
        .unwrap();

    for (name, field, value, code) in [
        (
            "unknown_connection",
            "connection_id",
            json!("missing"),
            "unknown_connection",
        ),
        (
            "foreign_connection",
            "connection_id",
            json!("foreign"),
            "unknown_connection",
        ),
        (
            "unknown_action",
            "action",
            json!("missing"),
            "unknown_action",
        ),
        (
            "store_failure",
            "connection_id",
            json!("uncatalogued"),
            "store_failure",
        ),
    ] {
        let mut params = valid.clone();
        params[field] = value;
        let reply = rig.call(ADD, params).await;
        refused(&reply, code);
        samples.insert(name.into(), sample_frame(&reply));
    }
    for (name, kind, scope, value, code) in [
        (
            "invalid_kind",
            "unknown",
            "exact",
            "bob@example.com",
            "invalid_request",
        ),
        (
            "invalid_scope",
            "email",
            "unknown",
            "bob@example.com",
            "invalid_request",
        ),
        (
            "invalid_value",
            "email",
            "exact",
            "invalid",
            "invalid_target_value",
        ),
        (
            "public_mail_domain",
            "email",
            "domain",
            "yahoo.com",
            "public_mail_domain",
        ),
        (
            "target_kind_not_declared",
            "web.host",
            "exact",
            "example.com",
            "target_kind_not_declared",
        ),
    ] {
        let params = add_params(SEND, kind, scope, value, "allow");
        let reply = rig.call(ADD, params.clone()).await;
        refused(&reply, code);
        samples.insert(
            name.into(),
            json!({"request":{"method":ADD,"params":params},"reply":sample_frame(&reply)}),
        );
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
    assert!(operator_confirmation::valid_summary(summary));
    assert!(summary.contains('…'));
    let reply = answer_check(
        &mut rig,
        id,
        &check,
        Some(subc_protocol::error_codes::OPERATOR_DECLINED),
    )
    .await;
    assert_eq!(body(&reply), json!({"outcome":"declined"}));
    samples.insert(
        "check_with_shortened_target".into(),
        json!({"check":prompt,"reply":sample_frame(&reply)}),
    );
    for (name, answer) in [
        (
            "check_declined",
            Some(subc_protocol::error_codes::OPERATOR_DECLINED),
        ),
        ("check_unavailable", Some("OPERATOR_UNAVAILABLE")),
        ("rules_add", None),
        ("rules_add_unchanged", None),
    ] {
        let (id, check, prompt) = begin_check(&mut rig, ADD, valid.clone()).await;
        let reply = answer_check(&mut rig, id, &check, answer).await;
        let mut captured = sample_frame(&reply);
        if let Some(id) = captured["body"]["rule_id"].as_str() {
            assert!(id.starts_with("plxr_"));
            captured["body"]["rule_id"] = json!("plxr_fixture");
        }
        samples.insert(
            name.into(),
            json!({"request":{"method":ADD,"params":valid},"check":prompt,"reply":captured}),
        );
    }
    let params = add_params(SEND, "email", "domain", "example.com", "deny");
    let mut deny = sample_frame(&rig.call(ADD, params.clone()).await);
    assert_eq!(deny["body"]["outcome"], "added");
    let deny_id = deny["body"]["rule_id"].as_str().unwrap().to_owned();
    assert!(deny_id.starts_with("plxr_"));
    deny["body"]["rule_id"] = json!("plxr_fixture_deny");
    samples.insert(
        "rules_add_deny".into(),
        json!({"request":{"method":ADD,"params":params},"reply":deny}),
    );
    let refused_add = rig.call(ADD, valid.clone()).await;
    refused(&refused_add, "stopped_by_deny");
    let mut stopped = sample_frame(&refused_add);
    assert_eq!(stopped["body"]["detail"]["rule_id"], deny_id);
    stopped["body"]["detail"]["rule_id"] = json!("plxr_fixture_deny");
    samples.insert(
        "rules_add_stopped_by_deny".into(),
        json!({"request":{"method":ADD,"params":valid},"reply":stopped}),
    );
    let params = policy("*", "block");
    samples.insert(
        "policies_set".into(),
        json!({"request":{"method":SET,"params":params},"reply":sample_frame(&rig.call(SET, params.clone()).await)}),
    );
    let params = json!({"connection_id":SHARED});
    let mut list = sample_frame(&rig.call(LIST, params.clone()).await);
    let policies = list["body"]["policies"].as_array().unwrap();
    let title_of = |action: &str| {
        policies.iter().find(|row| row["action"] == action).unwrap()["title"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(title_of("send"), "Send mail");
    assert_eq!(title_of("navigate"), "Navigate");
    assert_eq!(title_of("inspect"), "Inspect");
    assert_eq!(title_of("*"), "Actions without their own setting");
    let rules = list["body"]["rules"].as_array_mut().unwrap();
    assert_eq!(rules.len(), 2);
    for rule in rules.iter() {
        assert_eq!(rule["title"], "Send mail");
    }
    for rule in rules.iter_mut() {
        if rule["effect"] == "allow" {
            assert_eq!(rule["stopped_by"], deny_id);
            rule["stopped_by"] = json!("plxr_fixture_deny");
            rule["id"] = json!("plxr_fixture");
        } else {
            assert_eq!(rule["id"], deny_id);
            assert!(rule.get("stopped_by").is_none());
            rule["id"] = json!("plxr_fixture_deny");
        }
    }
    samples.insert(
        "policies_list".into(),
        json!({"request":{"method":LIST,"params":params},"reply":list}),
    );
    decision(
        rig.state.store(),
        "direct",
        SHARED,
        "agent-a",
        "bob@example.com",
    );
    for reason in ["consent_expired", "consent_withdrawn"] {
        decided(
            rig.state.store(),
            "direct",
            SHARED,
            "agent-a",
            "bob@example.com",
            ("deny", reason),
        );
    }
    let mut audit = sample_frame(&rig.call(AUDIT, params.clone()).await);
    let entries = audit["body"]["entries"].as_array_mut().unwrap();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        assert!(entry["ts"].is_number());
        assert_eq!(entry["title"], "Send mail");
        entry["ts"] = json!(NOW_MS);
    }
    samples.insert(
        "audit_list".into(),
        json!({"request":{"method":AUDIT,"params":params},"reply":audit}),
    );
    for (name, answer) in [
        (
            "policies_set_check_declined",
            Some(subc_protocol::error_codes::OPERATOR_DECLINED),
        ),
        (
            "policies_set_check_unavailable",
            Some("OPERATOR_UNAVAILABLE"),
        ),
        ("policies_set_allow", None),
    ] {
        let params = policy(SEND, "allow");
        let (id, check, prompt) = begin_check(&mut rig, SET, params.clone()).await;
        let reply = answer_check(&mut rig, id, &check, answer).await;
        match answer {
            Some(subc_protocol::error_codes::OPERATOR_DECLINED) => {
                assert_eq!(body(&reply), json!({"outcome":"declined"}));
            }
            Some(_) => refused(&reply, "operator_confirmation_unavailable"),
            None => assert_eq!(body(&reply), json!({"outcome":"set"})),
        }
        samples.insert(
            name.into(),
            json!({"request":{"method":SET,"params":params},"check":prompt,"reply":sample_frame(&reply)}),
        );
    }
    // Where calls are blocked, "ask first" lifts something.
    let blocked = rig.call(SET, policy(SEND, "block")).await;
    assert_eq!(body(&blocked), json!({"outcome":"set"}));
    let params = policy(SEND, "ask_first");
    let (id, check, prompt) = begin_check(&mut rig, SET, params.clone()).await;
    let reply = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(body(&reply), json!({"outcome":"set"}));
    samples.insert(
        "policies_set_ask_first_where_blocked".into(),
        json!({"request":{"method":SET,"params":params},"check":prompt,"reply":sample_frame(&reply)}),
    );
    check_sample(Value::Object(samples));
}

fn check_sample(sample: Value) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/person-action-rules-v1");
    let file = "app-ops.json";
    let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    let hash = plexus_core::jcs::sha256_hex(bytes.as_bytes());
    let checksum = format!("{hash}  {file}");
    let sums_path = root.join("SHA256SUMS");
    if std::env::var("PLEXUS_REGENERATE_APP_OPS_FIXTURES").as_deref() == Ok("1") {
        fs::write(root.join(file), &bytes).unwrap();
        let prior = fs::read_to_string(&sums_path).unwrap();
        let mut sums = prior
            .lines()
            .filter(|line| !line.ends_with(&format!("  {file}")))
            .chain(std::iter::once(checksum.as_str()))
            .collect::<Vec<_>>();
        sums.sort_by_key(|line| line.split_once("  ").unwrap().1);
        fs::write(&sums_path, format!("{}\n", sums.join("\n"))).unwrap();
    }
    assert_eq!(fs::read_to_string(root.join(file)).unwrap(), bytes);
    assert!(fs::read_to_string(sums_path)
        .unwrap()
        .lines()
        .any(|line| line == checksum));
}

#[tokio::test]
async fn rule_id_join_samples() {
    use plexus_core::permissions::{
        LIST_METHOD as PERMISSIONS_LIST, REVOKE_METHOD as PERMISSIONS_REVOKE,
    };

    const AGENT_ID: &str = "plxr_fixture_join_agent";
    const ANY_ID: &str = "plxr_fixture_join_any_local";

    fn normalize_ids(value: &mut Value, agent_real: &str, any_real: &str) {
        match value {
            Value::String(text) => {
                if text == agent_real {
                    *text = AGENT_ID.to_owned();
                } else if text == any_real {
                    *text = ANY_ID.to_owned();
                }
            }
            Value::Array(items) => {
                for item in items {
                    normalize_ids(item, agent_real, any_real);
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    normalize_ids(item, agent_real, any_real);
                }
            }
            _ => {}
        }
    }

    fn normalize_granted_at(value: &mut Value) {
        match value {
            Value::Array(items) => {
                for item in items {
                    normalize_granted_at(item);
                }
            }
            Value::Object(map) => {
                for (key, item) in map.iter_mut() {
                    if key == "granted_at_ms" {
                        assert!(
                            item.is_number(),
                            "Permissions granted_at_ms must be a timestamp"
                        );
                        *item = json!(NOW_MS);
                    } else {
                        normalize_granted_at(item);
                    }
                }
            }
            _ => {}
        }
    }

    fn sort_grants_by_id(reply: &mut Value) {
        let grants = reply["body"]["result"]["grants"]
            .as_array_mut()
            .expect("grants array");
        grants.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    }

    // The Permissions page joins the connection page's rule ids to its own
    // rows. Policies show `any_local` where Permissions shows `any` for the
    // same holder, so the join compares them through that one mapping.
    fn permission_kind(policy_kind: &str) -> &str {
        match policy_kind {
            "any_local" => "any",
            other => other,
        }
    }

    fn assert_joined(policies: &Value, permissions: &Value) {
        let rules = policies["rules"].as_array().expect("policies rules array");
        let grants = permissions["result"]["grants"]
            .as_array()
            .expect("permissions grants array");
        assert_eq!(
            rules.len(),
            grants.len(),
            "every rule must have exactly one Permissions row"
        );
        for rule in rules {
            let id = rule["id"].as_str().expect("rule id");
            let matches: Vec<_> = grants.iter().filter(|row| row["id"] == id).collect();
            assert_eq!(
                matches.len(),
                1,
                "rule {id} must appear exactly once in Permissions"
            );
            let policy_kind = rule["holder"]["kind"].as_str().expect("policy holder kind");
            assert_eq!(
                matches[0]["holder"]["kind"]
                    .as_str()
                    .expect("permissions holder kind"),
                permission_kind(policy_kind),
                "rule {id} must keep its holder kind across the join"
            );
            if policy_kind == "agent" {
                assert_eq!(
                    rule["holder"]["agent_id"], matches[0]["holder"]["agent_id"],
                    "rule {id} must keep its agent across the join"
                );
            }
        }
    }

    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    attach_work_account(rig.state.store());

    let agent_params = json!({
        "connection_id": SHARED, "action": SEND,
        "holder": {"kind": "agent", "agent_id": "agent-a"},
        "target": {"kind": "email", "scope": "exact", "value": "join-agent@example.com"},
        "effect": "deny",
    });
    let any_params = json!({
        "connection_id": SHARED, "action": SEND,
        "holder": {"kind": "any_local"},
        "target": {"kind": "email", "scope": "exact", "value": "join-any@example.com"},
        "effect": "deny",
    });

    let mut samples = serde_json::Map::new();

    let agent_reply = rig.call(ADD, agent_params.clone()).await;
    assert_eq!(body(&agent_reply)["outcome"], "added");
    let agent_real = body(&agent_reply)["rule_id"]
        .as_str()
        .expect("agent rule id")
        .to_owned();
    assert!(agent_real.starts_with("plxr_"));
    let agent_sample = sample_frame(&agent_reply);
    samples.insert(
        "rules_add_agent".into(),
        json!({"request": {"method": ADD, "params": agent_params}, "reply": agent_sample}),
    );

    let any_reply = rig.call(ADD, any_params.clone()).await;
    assert_eq!(body(&any_reply)["outcome"], "added");
    let any_real = body(&any_reply)["rule_id"]
        .as_str()
        .expect("any rule id")
        .to_owned();
    assert!(any_real.starts_with("plxr_"));
    assert_ne!(agent_real, any_real);
    samples.insert(
        "rules_add_any_local".into(),
        json!({"request": {"method": ADD, "params": any_params}, "reply": sample_frame(&any_reply)}),
    );

    let policies_before_frame = rig.call(LIST, json!({"connection_id": SHARED})).await;
    let policies_before = body(&policies_before_frame);
    assert_eq!(policies_before["rules"].as_array().unwrap().len(), 2);
    let permissions_before_frame = rig.call(PERMISSIONS_LIST, json!({})).await;
    let permissions_before = body(&permissions_before_frame);
    assert_eq!(
        permissions_before["result"]["grants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_joined(&policies_before, &permissions_before);
    // Revoke through Permissions with the id the connection page showed, so
    // the sample proves the two lists name the same row.
    let revoke_id = policies_before["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["holder"]["kind"] == "agent")
        .expect("agent rule in policies.list")["id"]
        .as_str()
        .expect("revoked rule id")
        .to_owned();
    assert_eq!(revoke_id, agent_real);

    let revoke_params = json!({"id": revoke_id});
    // Both rules are denials, so removing one asks for the device check.
    let (id, check, prompt) = super::begin_check_as(
        &mut rig,
        PERMISSIONS_REVOKE,
        crate::permissions::UNBLOCK_OPERATION,
        revoke_params.clone(),
    )
    .await;
    let revoke_reply = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(body(&revoke_reply)["result"], json!({"outcome": "revoked"}));
    samples.insert(
        "permissions_revoke".into(),
        json!({
            "request": {"method": PERMISSIONS_REVOKE, "params": revoke_params},
            "check": prompt,
            "reply": sample_frame(&revoke_reply),
        }),
    );

    let policies_after_frame = rig.call(LIST, json!({"connection_id": SHARED})).await;
    let policies_after = body(&policies_after_frame);
    let permissions_after_frame = rig.call(PERMISSIONS_LIST, json!({})).await;
    let permissions_after = body(&permissions_after_frame);
    assert_eq!(policies_after["rules"].as_array().unwrap().len(), 1);
    assert_eq!(
        permissions_after["result"]["grants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        policies_after["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["id"] != revoke_id),
        "the revoked id must be gone from policies.list"
    );
    assert!(
        permissions_after["result"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != revoke_id),
        "the revoked id must be gone from permissions.list"
    );
    assert_joined(&policies_after, &permissions_after);

    // Record the same four list replies that the assertions above checked.
    let mut policies_before_value = json!({
        "request": {"method": LIST, "params": {"connection_id": SHARED}},
        "reply": sample_frame(&policies_before_frame),
    });
    let mut permissions_before_value = json!({
        "request": {"method": PERMISSIONS_LIST, "params": {}},
        "reply": sample_frame(&permissions_before_frame),
    });
    let mut policies_after_value = json!({
        "request": {"method": LIST, "params": {"connection_id": SHARED}},
        "reply": sample_frame(&policies_after_frame),
    });
    let mut permissions_after_value = json!({
        "request": {"method": PERMISSIONS_LIST, "params": {}},
        "reply": sample_frame(&permissions_after_frame),
    });
    for value in [
        &mut policies_before_value,
        &mut permissions_before_value,
        &mut policies_after_value,
        &mut permissions_after_value,
    ] {
        normalize_ids(value, &agent_real, &any_real);
        normalize_granted_at(value);
    }
    for key in [
        "rules_add_agent",
        "rules_add_any_local",
        "permissions_revoke",
    ] {
        let value = samples.get_mut(key).unwrap();
        normalize_ids(value, &agent_real, &any_real);
        normalize_granted_at(value);
    }
    sort_grants_by_id(&mut permissions_before_value["reply"]);
    sort_grants_by_id(&mut permissions_after_value["reply"]);
    samples.insert("policies_list_before".into(), policies_before_value);
    samples.insert("permissions_list_before".into(), permissions_before_value);
    samples.insert("policies_list_after".into(), policies_after_value);
    samples.insert("permissions_list_after".into(), permissions_after_value);

    check_rule_id_join_sample(Value::Object(samples));
}

fn check_rule_id_join_sample(sample: Value) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/person-action-rules-v1");
    let file = "rule-id-join.json";
    let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    let hash = plexus_core::jcs::sha256_hex(bytes.as_bytes());
    let checksum = format!("{hash}  {file}");
    let sums_path = root.join("SHA256SUMS");
    if std::env::var("PLEXUS_REGENERATE_RULE_ID_JOIN_FIXTURE").as_deref() == Ok("1") {
        fs::write(root.join(file), &bytes).unwrap();
        let prior = fs::read_to_string(&sums_path).unwrap();
        let mut sums = prior
            .lines()
            .filter(|line| !line.ends_with(&format!("  {file}")))
            .chain(std::iter::once(checksum.as_str()))
            .collect::<Vec<_>>();
        sums.sort_by_key(|line| line.split_once("  ").unwrap().1);
        fs::write(&sums_path, format!("{}\n", sums.join("\n"))).unwrap();
    }
    assert_eq!(fs::read_to_string(root.join(file)).unwrap(), bytes);
    assert!(fs::read_to_string(sums_path)
        .unwrap()
        .lines()
        .any(|line| line == checksum));
}
#[tokio::test]
async fn wildcard_action_rule_samples() {
    use plexus_core::permissions::LIST_METHOD as PERMISSIONS_LIST;

    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    attach_work_account(rig.state.store());

    // A whole-action `*` allow rule covers every action of its connection,
    // so its confirmation and titles read as all tools. The `*` policy
    // keeps its own wording.
    let params = json!({"connection_id": SHARED, "action": "*",
        "holder": {"kind": "any_local"}, "effect": "allow"});
    let (id, check, prompt) = begin_check(&mut rig, ADD, params.clone()).await;
    assert_eq!(
        prompt["summary"],
        "Let any Fonso use all tools in Test Mail (work) without asking"
    );
    let reply = answer_check(&mut rig, id, &check, None).await;
    let mut added = sample_frame(&reply);
    assert_eq!(added["body"]["outcome"], "added");
    let real = added["body"]["rule_id"]
        .as_str()
        .expect("rule id")
        .to_owned();
    assert!(real.starts_with("plxr_"));
    added["body"]["rule_id"] = json!("plxr_fixture_wildcard");
    let mut samples = serde_json::Map::new();
    samples.insert(
        "rules_add_wildcard".into(),
        json!({"request": {"method": ADD, "params": params}, "check": prompt, "reply": added}),
    );

    let list_frame = rig.call(LIST, json!({"connection_id": SHARED})).await;
    let mut list = sample_frame(&list_frame);
    let rules = list["body"]["rules"].as_array_mut().expect("rules array");
    assert_eq!(rules.len(), 1);
    let rule = &mut rules[0];
    assert_eq!(rule["action"], "*");
    assert_eq!(rule["title"], "All tools");
    assert_eq!(rule["id"].as_str().unwrap(), real.as_str());
    rule["id"] = json!("plxr_fixture_wildcard");
    samples.insert(
        "policies_list".into(),
        json!({"request": {"method": LIST, "params": {"connection_id": SHARED}}, "reply": list}),
    );

    let perms_frame = rig.call(PERMISSIONS_LIST, json!({})).await;
    let mut perms = sample_frame(&perms_frame);
    let grants = perms["body"]["result"]["grants"]
        .as_array_mut()
        .expect("grants array");
    assert_eq!(grants.len(), 1);
    let row = &mut grants[0];
    assert_eq!(row["id"].as_str().unwrap(), real.as_str());
    assert_eq!(row["subject_label"], "Test Mail (work): All tools");
    assert!(row["granted_at_ms"].is_number());
    row["id"] = json!("plxr_fixture_wildcard");
    row["granted_at_ms"] = json!(NOW_MS);
    samples.insert(
        "permissions_list".into(),
        json!({"request": {"method": PERMISSIONS_LIST, "params": {}}, "reply": perms}),
    );

    check_wildcard_action_rule_sample(Value::Object(samples));
}

fn check_wildcard_action_rule_sample(sample: Value) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/person-action-rules-v1");
    let file = "wildcard-action-rule.json";
    let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    let hash = plexus_core::jcs::sha256_hex(bytes.as_bytes());
    let checksum = format!("{hash}  {file}");
    let sums_path = root.join("SHA256SUMS");
    if std::env::var("PLEXUS_REGENERATE_WILDCARD_RULE_FIXTURE").as_deref() == Ok("1") {
        fs::write(root.join(file), &bytes).unwrap();
        let prior = fs::read_to_string(&sums_path).unwrap();
        let mut sums = prior
            .lines()
            .filter(|line| !line.ends_with(&format!("  {file}")))
            .chain(std::iter::once(checksum.as_str()))
            .collect::<Vec<_>>();
        sums.sort_by_key(|line| line.split_once("  ").unwrap().1);
        fs::write(&sums_path, format!("{}\n", sums.join("\n"))).unwrap();
    }
    assert_eq!(fs::read_to_string(root.join(file)).unwrap(), bytes);
    assert!(fs::read_to_string(sums_path)
        .unwrap()
        .lines()
        .any(|line| line == checksum));
}
