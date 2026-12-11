use super::*;
use std::{fs, path::Path};

#[tokio::test]
async fn app_operation_samples() {
    let mut rig = Rig::new();
    let mut samples = serde_json::Map::new();
    let valid = add_params(SEND, "email", "exact", "Bob <BOB@aab.com>", "allow");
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
            "bob@aab.com",
            "invalid_request",
        ),
        (
            "invalid_scope",
            "email",
            "unknown",
            "bob@aab.com",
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
            "aab.com",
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
    let too_long = rig
        .call(ADD, add_params(SEND, "email", "exact", &long, "allow"))
        .await;
    refused(&too_long, "operator_confirmation_unavailable");
    samples.insert("check_summary_too_long".into(), sample_frame(&too_long));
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
    let params = add_params(SEND, "email", "exact", "denied@aab.com", "deny");
    let mut deny = sample_frame(&rig.call(ADD, params.clone()).await);
    assert_eq!(deny["body"]["outcome"], "added");
    assert!(deny["body"]["rule_id"]
        .as_str()
        .unwrap()
        .starts_with("plxr_"));
    deny["body"]["rule_id"] = json!("plxr_fixture_deny");
    samples.insert(
        "rules_add_deny".into(),
        json!({"request":{"method":ADD,"params":params},"reply":deny}),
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
    for (rule, stable) in rules.iter_mut().zip(["plxr_fixture", "plxr_fixture_deny"]) {
        assert!(rule["id"].as_str().unwrap().starts_with("plxr_"));
        rule["id"] = json!(stable);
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
        "bob@aab.com",
    );
    let mut audit = sample_frame(&rig.call(AUDIT, params.clone()).await);
    assert!(audit["body"]["entries"][0]["ts"].is_number());
    assert_eq!(audit["body"]["entries"][0]["title"], "Send mail");
    audit["body"]["entries"][0]["ts"] = json!(NOW_MS);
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
