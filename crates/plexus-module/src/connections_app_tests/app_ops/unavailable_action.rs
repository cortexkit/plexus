use super::*;

const INSPECT: &str = "inspect";
const NAVIGATE: &str = "navigate";

async fn seeded_rig() -> Rig {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    rig
}

fn quarantine(rig: &Rig, action: &str) {
    rig.state
        .store()
        .quarantine_action("direct", SHARED, action, "schema_changed_requires_review")
        .unwrap();
}

async fn call_without_confirm(rig: &mut Rig, method: &str, params: Value) -> Frame {
    let id = rig
        .request(17, 3, json!({"method":method,"params":params}))
        .await;
    let reply = bounded::recv_within(
        rig.replies.recv(),
        crate::bounded::HANG_GUARD,
        "app operation reply",
    )
    .await;
    assert_eq!(
        reply.header.channel, 17,
        "{method} must reply without sending operator.confirm"
    );
    assert_eq!(reply.header.corr, id);
    assert!(matches!(
        rig.replies.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    reply
}

fn action_row<'a>(reply: &'a Value, action: &str) -> Option<&'a Value> {
    reply["policies"]
        .as_array()
        .expect("policy rows")
        .iter()
        .find(|row| row["action"] == action)
}

async fn list(rig: &mut Rig) -> Frame {
    let frame = rig.call(LIST, json!({"connection_id": SHARED})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    frame
}

fn save_allow(rig: &Rig, action: &str) {
    rig.state
        .store()
        .set_policy("direct", SHARED, action, "allow", None)
        .unwrap();
}

#[tokio::test]
async fn only_exact_allows_keep_unavailable_action_policy_rows() {
    let mut rig = seeded_rig().await;
    save_allow(&rig, "*");
    save_allow(&rig, SEND);
    let before = body(&list(&mut rig).await);
    quarantine(&rig, SEND);
    quarantine(&rig, NAVIGATE);
    let unavailable = body(&list(&mut rig).await);
    assert!(action_row(&unavailable, NAVIGATE).is_none());
    let mut send = action_row(&before, SEND).unwrap().clone();
    assert_eq!(send["setting"], "allow");
    send["available"] = json!(false);
    assert_eq!(action_row(&unavailable, SEND), Some(&send));
    for action in [INSPECT, "*"] {
        let original = action_row(&before, action).unwrap();
        assert!(original.get("available").is_none());
        assert_eq!(
            serde_json::to_vec(action_row(&unavailable, action).unwrap()).unwrap(),
            serde_json::to_vec(original).unwrap()
        );
    }

    for effect in ["ask_first", "block"] {
        let reply = call_without_confirm(&mut rig, SET, policy(SEND, effect)).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(body(&reply), json!({"outcome":"set"}));
        assert!(action_row(&body(&list(&mut rig).await), SEND).is_none());
    }
}

#[tokio::test]
async fn unavailable_action_with_a_live_allow_rule_has_a_policy_row_until_revoke() {
    let mut rig = seeded_rig().await;
    let params = add_params(SEND, "email", "exact", "allow@example.test", "allow");
    let (id, check, _) = begin_check(&mut rig, ADD, params).await;
    let allow = body(&answer_check(&mut rig, id, &check, None).await);
    assert_eq!(allow["outcome"], "added");
    quarantine(&rig, SEND);
    let params = add_params(SEND, "email", "exact", "deny@example.test", "deny");
    let deny = body(&call_without_confirm(&mut rig, ADD, params).await);
    assert_eq!(deny["outcome"], "added");

    let listed = body(&list(&mut rig).await);
    let row = action_row(&listed, SEND).unwrap();
    assert_eq!(row["available"], false);
    assert_eq!(row["setting"], Value::Null);
    let rules = listed["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["id"], allow["rule_id"]);
    assert_eq!(rules[0]["available"], false);
    assert_eq!(rules[1]["id"], deny["rule_id"]);
    assert_eq!(rules[1]["available"], false);

    let (id, check, _) = begin_check(
        &mut rig,
        plexus_core::permissions::REVOKE_METHOD,
        json!({"id":rules[0]["id"]}),
    )
    .await;
    let reply = body(&answer_check(&mut rig, id, &check, None).await);
    assert_eq!(reply["result"], json!({"outcome":"revoked"}));
    let after = body(&list(&mut rig).await);
    assert!(action_row(&after, SEND).is_none());
    assert_eq!(after["rules"], json!([rules[1]]));
}

#[tokio::test]
async fn unavailable_action_policy_allow_refuses_without_confirmation() {
    let mut rig = seeded_rig().await;
    quarantine(&rig, SEND);
    let reply = call_without_confirm(&mut rig, SET, policy(SEND, "allow")).await;
    refused(&reply, "action_unavailable");
}

#[tokio::test]
async fn unavailable_action_rule_allow_refuses_without_confirmation() {
    let mut rig = seeded_rig().await;
    quarantine(&rig, SEND);
    let params = add_params(SEND, "email", "exact", "bob@example.test", "allow");
    let reply = call_without_confirm(&mut rig, ADD, params).await;
    refused(&reply, "action_unavailable");
}

#[tokio::test]
async fn declined_app_confirmation_logs_only_method_selectors_and_outcome() {
    if crate::tests::diagnostic_child() {
        let mut rig = seeded_rig().await;
        let target = "private@example.test";
        let params = add_params(SEND, "email", "exact", target, "allow");
        let (id, check, prompt) = begin_check(&mut rig, ADD, params).await;
        assert!(prompt["summary"].as_str().unwrap().contains(target));
        let reply = answer_check(
            &mut rig,
            id,
            &check,
            Some(subc_protocol::error_codes::OPERATOR_DECLINED),
        )
        .await;
        assert_eq!(body(&reply), json!({"outcome":"declined"}));
        return;
    }
    let test = concat!(
        module_path!(),
        "::declined_app_confirmation_logs_only_method_selectors_and_outcome"
    );
    let output = crate::tests::module_diagnostic_output(test.split_once("::").unwrap().1);
    let lines: Vec<_> = output
        .lines()
        .filter(|line| line.contains("app confirmation"))
        .collect();
    assert_eq!(lines.len(), 1, "{output}");
    crate::test_logging::assert_diagnostic(
        lines[0],
        cortexkit_log::ParsedLevel::Info,
        "plexus.wire",
        "app confirmation method=rules.add connection_id=shared action=send outcome=declined",
    );
    assert!(!output.contains("private@example.test"));
}

#[tokio::test]
async fn unavailable_action_samples() {
    let mut rig = seeded_rig().await;
    save_allow(&rig, "*");
    save_allow(&rig, SEND);
    quarantine(&rig, SEND);
    quarantine(&rig, NAVIGATE);

    let deny_params = add_params(NAVIGATE, "web.host", "exact", "example.test", "deny");
    let deny = call_without_confirm(&mut rig, ADD, deny_params.clone()).await;
    let mut deny_reply = sample_frame(&deny);
    assert_eq!(deny_reply["body"]["outcome"], "added");
    let deny_id = deny_reply["body"]["rule_id"].as_str().unwrap().to_owned();
    assert!(deny_id.starts_with("plxr_"));
    let fixture_id = "plxr_fixture_unavailable_deny";
    deny_reply["body"]["rule_id"] = json!(fixture_id);

    let list_params = json!({"connection_id":SHARED});
    let listed = list(&mut rig).await;
    let listed_body = body(&listed);
    let saved = action_row(&listed_body, SEND).unwrap();
    assert_eq!(saved["setting"], "allow");
    assert_eq!(saved["available"], false);
    assert!(action_row(&listed_body, NAVIGATE).is_none());
    for action in [INSPECT, "*"] {
        assert!(action_row(&listed_body, action)
            .unwrap()
            .get("available")
            .is_none());
    }
    let mut listed_reply = sample_frame(&listed);
    let rule = &mut listed_reply["body"]["rules"][0];
    assert_eq!(rule["id"], deny_id);
    assert_eq!(rule["action"], NAVIGATE);
    assert_eq!(rule["effect"], "deny");
    assert_eq!(rule["available"], false);
    rule["id"] = json!(fixture_id);

    let allow_params = policy(SEND, "allow");
    let allow = call_without_confirm(&mut rig, SET, allow_params.clone()).await;
    refused(&allow, "action_unavailable");
    let rule_params = add_params(SEND, "email", "exact", "bob@example.test", "allow");
    let add = call_without_confirm(&mut rig, ADD, rule_params.clone()).await;
    refused(&add, "action_unavailable");
    for reply in [&allow, &add] {
        assert_eq!(
            body(reply)["detail"]["causes"],
            json!([
                {"code":"tool_changed","group":"other","started":"no","values":{"tool":SEND}}
            ])
        );
    }

    let clear_params = policy(SEND, "ask_first");
    let clear = call_without_confirm(&mut rig, SET, clear_params.clone()).await;
    assert_eq!(body(&clear), json!({"outcome":"set"}));
    let after = list(&mut rig).await;
    assert!(action_row(&body(&after), SEND).is_none());
    let mut after_reply = sample_frame(&after);
    assert_eq!(after_reply["body"]["rules"][0]["id"], deny_id);
    after_reply["body"]["rules"][0]["id"] = json!(fixture_id);
    assert_eq!(after_reply["body"]["rules"], listed_reply["body"]["rules"]);

    let pair =
        |method, params, reply| json!({"request":{"method":method,"params":params},"reply":reply});
    let sample = json!({
        "rules_add_deny": pair(ADD, deny_params, deny_reply),
        "policies_list": pair(LIST, list_params.clone(), listed_reply),
        "policies_set_unavailable": pair(SET, allow_params, sample_frame(&allow)),
        "rules_add_unavailable": pair(ADD, rule_params, sample_frame(&add)),
        "policies_set_ask_first": pair(SET, clear_params, sample_frame(&clear)),
        "policies_list_after_narrowing": pair(LIST, list_params, after_reply),
    });
    check_sample(sample);
}

fn check_sample(sample: Value) {
    use std::{fs, path::Path};

    // The person-action-rules samples share one folder and checksum list;
    // readers pin a tag of that folder, so this file joins it there.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/person-action-rules-v1");
    let file = "unavailable-actions.json";
    let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    let checksum = format!("{}  {file}", plexus_core::jcs::sha256_hex(bytes.as_bytes()));
    let sums_path = root.join("SHA256SUMS");
    if std::env::var("PLEXUS_REGENERATE_UNAVAILABLE_ACTION_FIXTURE").as_deref() == Ok("1") {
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
