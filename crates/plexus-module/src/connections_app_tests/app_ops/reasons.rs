use super::*;

fn assert_detail_cause(mut actual: Value, expected: Value, cause: Value) {
    let detail = actual["detail"].as_object_mut().unwrap();
    assert_eq!(detail.remove("causes"), Some(cause));
    if detail.is_empty() {
        actual.as_object_mut().unwrap().remove("detail");
    }
    assert_eq!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
}

async fn capture_app_refusals() -> Vec<(&'static str, Value)> {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);

    let allow = add_params(SEND, "email", "exact", "bob@example.com", "allow");
    let (id, check, prompt) = begin_check(&mut rig, ADD, allow.clone()).await;
    let upstream_error = ErrorBody::new("OPERATOR_UNAVAILABLE", "fixture check refusal")
        .with_detail(json!({"causes":[
            {"code":"no_prompt","group":"permission"},
            {"module":"example-service","code":"unavailable","group":"connection"}
        ]}));
    let response = Frame::build_with_version(
        check.header.ver,
        FrameType::Error,
        wire::control_flags(),
        0,
        0,
        check.header.corr,
        serde_json::to_vec(&upstream_error).unwrap(),
    )
    .unwrap();
    assert!(rig.routes.control_replies.complete(response));
    let incomplete = rig.frame(id).await;
    refused(&incomplete, "operator_confirmation_unavailable");
    assert_detail_cause(
        body(&incomplete),
        json!({"code":"operator_confirmation_unavailable","message":"Nothing changed. Verifying it's you didn't complete.",
              "detail":{"reason":"OPERATOR_UNAVAILABLE: fixture check refusal"}}),
        json!([
            {"code":"check_not_completed","group":"permission","started":"no"},
            {"module":"subc","code":"no_prompt","group":"permission"},
            {"module":"example-service","code":"unavailable","group":"connection"}
        ]),
    );

    let deny = add_params(SEND, "email", "domain", "example.com", "deny");
    let rule = body(&rig.call(ADD, deny).await);
    assert_eq!(rule["outcome"], "added");
    let stopped = rig.call(ADD, allow.clone()).await;
    refused(&stopped, "stopped_by_deny");
    assert_detail_cause(
        body(&stopped),
        json!({"code":"stopped_by_deny","message":"A \"Don't allow\" for example.com is in force. Remove it first.",
            "detail":{"rule_id":rule["rule_id"]}}),
        json!([{"code":"forbidden_here","group":"permission","started":"no","values":{"target":"example.com"}}]),
    );
    let mut stopped = sample_frame(&stopped);
    stopped["body"]["detail"]["rule_id"] = json!("plxr_fixture_deny");

    let malformed = rig.call(ADD, json!({})).await;
    refused(&malformed, "invalid_request");
    assert_eq!(
        body(&malformed),
        json!({"code":"invalid_request","message":"invalid operator app parameters"})
    );

    vec![
        (
            "rules-add-stopped.json",
            json!({"request":{"method":ADD,"params":allow},"reply":stopped}),
        ),
        (
            "rules-add-check-incomplete.json",
            json!({"request":{"method":ADD,"params":allow},"check":prompt,"reply":sample_frame(&incomplete)}),
        ),
    ]
}

async fn capture_plugin_access() -> Value {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let method = "plugin_access.grant";
    let params = json!({"agent_id":"agent_0123456789abcdef","package":"@example/plugin-demo"});
    let reply = rig.call(method, params.clone()).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_detail_cause(
        body(&reply)["error"].clone(),
        json!({"code":"plugin_not_installed","message":"the package does not have a reviewed plugin install"}),
        json!([{"code":"plugin_gone","group":"not_found","started":"no","values":{"plugin":{"id":"@example/plugin-demo"}}}]),
    );
    json!({"request":{"method":method,"params":params},"reply":sample_frame(&reply)})
}

async fn capture_full_disk() -> Value {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    seed_app(rig.state.store(), "direct", SHARED);
    rig.state.store().sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TABLE fixture_filler (payload BLOB);
            CREATE TRIGGER fixture_disk_full AFTER INSERT ON target_rules
            BEGIN INSERT INTO fixture_filler VALUES (zeroblob(1048576)); END;",
        )?;
        let pages: u32 = conn.query_row("PRAGMA page_count", [], |row| row.get(0))?;
        conn.pragma_update(None, "max_page_count", pages)
    });
    let params = add_params(SEND, "email", "exact", "bob@example.com", "allow");
    let (id, check, _) = begin_check(&mut rig, ADD, params.clone()).await;
    let reply = answer_check(&mut rig, id, &check, None).await;
    refused(&reply, "store_failure");
    assert_detail_cause(
        body(&reply),
        json!({"code":"store_failure","message":"the operator app operation could not access the store","detail":{"retryable":true}}),
        json!([{"code":"disk_full","group":"disk","module":"cortexkit-store","started":"no","values":{"module":{"id":"plexus"}}}]),
    );
    let written: u32 = rig.state.store().sql_for_test(|conn| {
        conn.query_row("SELECT count(*) FROM target_rules", [], |row| row.get(0))
    });
    assert_eq!(written, 0, "the full disk rolled back the attempted change");
    json!({"request":{"method":ADD,"params":params},"reply":sample_frame(&reply)})
}

#[tokio::test]
async fn full_disk_refusal_carries_the_store_cause_and_rolls_back() {
    capture_full_disk().await;
}

#[tokio::test]
async fn broken_store_has_a_cause_on_the_app_route_but_not_the_tool_route() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    rig.state.store().sql_for_test(|conn| {
        conn.execute_batch("ALTER TABLE connections RENAME TO unavailable_connections")
    });
    let app = rig.call(OVERVIEW, json!({})).await;
    assert_eq!(app.header.ty, FrameType::Error);
    assert_detail_cause(
        body(&app),
        json!({"code":"store_failure","message":"connections app data could not be read or changed","detail":{"retryable":true}}),
        json!([{"code":"database_unavailable","group":"disk","module":"cortexkit-store","values":{"module":{"id":"plexus"}}}]),
    );
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
    let carrier = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let stamp = ScopeStamp::new(carrier.clone(), "fixture-session", 1, ScopeKind::Head)
        .with_owner_authorized(true)
        .with_attributes(
            ScopeAttributes::new().with_agent_id(Some("agent_0123456789abcdef".into())),
        );
    rig.routes
        .insert_mode(
            18,
            3,
            carrier,
            Some(CallScope::from_stamp(&stamp)),
            CallMode::Classic,
        )
        .unwrap();
    let id = rig
        .request(
            18,
            3,
            json!({"name":"connections","arguments":{"op":"list"}}),
        )
        .await;
    let tool = rig.frame(id).await;
    assert_eq!(tool.header.ty, FrameType::Response);
    assert_eq!(
        std::str::from_utf8(&tool.body).unwrap(),
        json!({
            "error":{"code":"store_failure","message":"connections could not be listed"},
            "content":[{"type":"text","text":"store_failure: connections could not be listed"}],
            "isError":true,
        })
        .to_string(),
    );
}

async fn capture_overview() -> Value {
    let observed = super::super::connection_problem::capture().await;
    let mut legacy = observed.clone();
    for row in legacy["connections"].as_array_mut().unwrap() {
        let causes = row.as_object_mut().unwrap().remove("causes");
        let expected = match row["problem"]["code"].as_str() {
            Some("proxy_unreachable") => {
                Some(json!([{"code":"proxy_unreachable","group":"connection"}]))
            }
            Some("certificate_untrusted") => {
                Some(json!([{"code":"certificate_untrusted","group":"connection"}]))
            }
            Some(other) => panic!("unexpected problem: {other}"),
            None => None,
        };
        assert_eq!(causes, expected);
    }
    // The full overview capture, including its legacy digest, before it carried causes.
    let legacy_bytes = format!("{}\n", serde_json::to_string_pretty(&legacy).unwrap());
    assert_eq!(
        plexus_core::jcs::sha256_hex(legacy_bytes.as_bytes()),
        "adc8002d29a1c89199630a2196032e7db928b6f7febe5ff436ace5308f60dd1e"
    );
    observed
}

#[tokio::test]
async fn reasons_samples() {
    let mut samples = capture_app_refusals().await;
    samples.push(("plugin-access-refusal.json", capture_plugin_access().await));
    samples.push(("overview-certificate.json", capture_overview().await));
    samples.extend(crate::catalog_consumer::causes_samples().await);
    samples.extend(crate::health::recorded_health_samples());
    samples.push((
        "doctor-damaged-list.json",
        crate::doctor::recorded_damaged_list(),
    ));
    samples.push(("rules-add-disk-full.json", capture_full_disk().await));
    crate::test_fixtures::check_captured_samples(
        "reasons-v1",
        "PLEXUS_REGENERATE_REASONS",
        samples,
    );
}
