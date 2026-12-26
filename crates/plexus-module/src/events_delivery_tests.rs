use super::*;
use subc_protocol::session::ModuleControlRequest;
use subc_protocol::{BindIdentity, RouteTarget};

/// A reserved consumer sees another principal's watches only through
/// live consume authority. Check both denied and granted reads on the wire
/// so neither an always-empty response nor an unscoped read can pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_consumer_sees_granted_watches_only() {
    let (writer, mut responses) = mpsc::channel(8);
    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "events-consume-{}",
        std::process::id()
    )));

    let manifest_source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/github.jsonc"),
    )
    .expect("read the shipped github manifest");
    let normalized = subc_jsonc::jsonc_to_json(&manifest_source).expect("normalize manifest");
    let ingested = plexus_core::ingest_value(
        serde_json::from_str::<Value>(&normalized).expect("parse manifest"),
    )
    .expect("ingest manifest");
    store
        .upsert_manifest("system", &ingested)
        .expect("seed manifest");
    store
        .insert_connection(
            "direct",
            "conn-consume",
            &ingested.manifest.key,
            "active",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("seed connection");
    store
        .upsert_catalog_action(&plexus_core::CatalogActionInput {
            connection_id: "conn-consume".to_string(),
            principal: "direct".to_string(),
            name: "list_issues".to_string(),
            title: None,
            schema: json!({
                "type": "object",
                "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}
            }),
            schema_hash: "sha256:events-consume".to_string(),
            risk: "read".to_string(),
            severity: "S1".to_string(),
            status: "active".to_string(),
            quarantine_reason: None,
            reconciliation: None,
            ask_first: false,
        })
        .expect("seed catalog action");
    store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "grant-consume-poll".to_string(),
            principal: "direct".to_string(),
            connection_id: "conn-consume".to_string(),
            grantee_principal: "direct".to_string(),
            risk_ceiling: "read".to_string(),
            action_selectors: vec!["list_issues".to_string()],
            authority_kind: "poll".to_string(),
            expires_at: Some(i64::MAX / 2),
        })
        .expect("seed poll grant");
    let subscription = store
        .subscribe_with_cursor_state(
            "direct",
            "conn-consume",
            "list_issues",
            30,
            &json!({}),
            &json!({"owner": "cortexkit", "repo": "plexus"}),
        )
        .expect("subscribe")
        .expect("subscribable");
    assert!(store
        .set_subscription_deliver_to("direct", &subscription.subscription_id, Some("agent-route"))
        .expect("seed delivery target"));

    let state = Arc::new(ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(Arc::clone(&store)),
    });
    let bindings = Arc::new(RouteBindings::new());
    // Bound as RESERVED, not Direct. That is the whole point: this principal
    // owns nothing, so every row it sees must arrive by grant.
    handle_control_request(
        Frame::build(
            FrameType::Request,
            wire::control_flags(),
            0,
            0,
            7,
            serde_json::to_vec(&ModuleControlRequest::RouteBind {
                scope: None,
                call_mode: None,
                role_versions: None,
                route_channel: 4,
                epoch: 2,
                target: RouteTarget::ToolProvider {
                    module_id: DEFAULT_MODULE_ID.to_string(),
                },
                identity: BindIdentity::new("test".to_string(), "consumer".to_string()),
                // The REAL consumer identity rather than an invented one.
                // Reserved principals must be first-party to bind at all, so
                // an invented module id is refused at the bind and every
                // later assertion then fails for the wrong reason.
                principal: Some(Principal::Reserved {
                    module_id: "prefrontal".to_string(),
                }),
                consumer_capabilities: None,
                admission_facts: None,
            })
            .expect("serialize bind"),
        )
        .expect("build bind frame"),
        &writer,
        &state,
        &bindings,
    )
    .await
    .expect("bind succeeds");
    // The bind ACK is asserted rather than discarded. A refused bind makes
    // every later tool call answer `route_not_bound`, and an unchecked ack
    // turns that into a confusing assertion failure about events instead of
    // naming the real cause.
    let bind_ack = recv_within(
        responses.recv(),
        crate::bounded::HANG_GUARD,
        "bind response",
    )
    .await;
    assert_bind_ack(&bind_ack);

    let list = |writer: mpsc::Sender<Frame>,
                state: Arc<ModuleState>,
                bindings: Arc<RouteBindings>| async move {
        handle_tool_request(
            Frame::build(
                FrameType::Request,
                subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
                4,
                2,
                9,
                serde_json::to_vec(&json!({
                    "name": manifest::EVENTS_TOOL,
                    "arguments": {"op": "list"}
                }))
                .expect("serialize tool request"),
            )
            .expect("build tool frame"),
            &writer,
            &state,
            &bindings,
        )
        .await
        .expect("tool request succeeds");
    };

    // ARM 1: no grant yet.
    list(writer.clone(), Arc::clone(&state), Arc::clone(&bindings)).await;
    let body: Value = serde_json::from_slice(
        &recv_within(responses.recv(), crate::bounded::HANG_GUARD, "resp")
            .await
            .body,
    )
    .expect("body");
    assert_eq!(
        body["result"],
        json!({"subscriptions": []}),
        "an ungranted reserved consumer must see nothing: {body}"
    );

    // ARM 2: the operator names this consumer.
    store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "grant-consume-events".to_string(),
            principal: "direct".to_string(),
            connection_id: "conn-consume".to_string(),
            grantee_principal: "reserved:prefrontal".to_string(),
            risk_ceiling: "read".to_string(),
            action_selectors: vec!["list_issues".to_string()],
            authority_kind: plexus_core::AUTHORITY_EVENTS_CONSUME.to_string(),
            expires_at: Some(i64::MAX / 2),
        })
        .expect("mint consume grant");

    list(writer.clone(), Arc::clone(&state), Arc::clone(&bindings)).await;
    let body: Value = serde_json::from_slice(
        &recv_within(responses.recv(), crate::bounded::HANG_GUARD, "resp")
            .await
            .body,
    )
    .expect("body");
    let subscriptions = body["result"]["subscriptions"]
        .as_array()
        .unwrap_or_else(|| panic!("subscriptions array missing: {body}"));
    assert_eq!(
        subscriptions.len(),
        1,
        "the granted consumer must receive the watch: {body}"
    );
    assert_eq!(
        subscriptions[0]["fixed_args"]["repo"], "plexus",
        "the subscription must carry the container it watches: {body}"
    );
    assert_eq!(
        subscriptions[0]["deliver_to"], "agent-route",
        "the grantee list must carry explicit delivery routing: {body}"
    );
}
