use super::{
    app_ops::{answer_check, begin_check},
    *,
};
use plexus_core::catalog::CatalogReconciler;
use plexus_core::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};

const LIST: &str = "connections.tools";
const APPROVE: &str = "connections.tools.approve";
const SET: &str = "connections.tools.set";
const ID: &str = "server-demo";
const URL: &str = "https://example.test/mcp";

struct Server {
    reconciler: CatalogReconciler,
    manifest: plexus_core::AppManifest,
}

impl Server {
    fn new(store: &Arc<PlexusStore>) -> Self {
        let mut value = serde_json::to_value(
            test_support::test_mcp_manifest(
                "sample_server",
                URL,
                &json!({"type":"object","properties":{"team":{"type":"string"}}}),
            )
            .manifest,
        )
        .unwrap();
        value["tools"] = json!("from_server");
        value["actions_baseline"] = json!([]);
        value["resource_filters"]["write_enabling"] = json!([]);
        let ingested = plexus_core::ingest_value(value).unwrap();
        store
            .upsert_manifest(plexus_core::CATALOG_PRINCIPAL, &ingested)
            .unwrap();
        store
            .insert_connection("direct", ID, "sample_server", "active", &json!({}))
            .unwrap();
        let server = Self {
            manifest: ingested.manifest,
            reconciler: CatalogReconciler::new(
                store.clone(),
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            ),
        };
        server.refresh(None);
        server.refresh(Some(false));
        server
    }

    fn refresh(&self, external: Option<bool>) {
        let tool = |name: &str, title: &str, annotations| DiscoveredAction {
            name: name.into(),
            title: Some(title.into()),
            description: Some(format!("{title} in the demo service")),
            input_schema: json!({"type":"object","properties":{}}),
            annotations,
            output_schema: None,
        };
        let mut tools = vec![tool(
            "search",
            "Search",
            Some(serde_json::from_value(json!({"readOnlyHint":true})).unwrap()),
        )];
        if let Some(external) = external {
            tools.push(tool(
                "remove",
                "Remove an item",
                Some(
                    serde_json::from_value(
                        json!({"destructiveHint":true,"openWorldHint":external}),
                    )
                    .unwrap(),
                ),
            ));
        }
        self.reconciler
            .reconcile(
                "direct",
                &McpConnection::new(ID, URL),
                &self.manifest,
                &tools,
            )
            .unwrap();
    }
}

fn sample(method: &str, params: Value, frame: &Frame) -> Value {
    json!({"request":{"method":method,"params":params},"reply":sample_frame(frame)})
}

pub(super) async fn capture() -> Vec<(&'static str, Value)> {
    let mut rig = Rig::new();
    let server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let params = json!({"connection_id":ID});
    let list = rig.call(LIST, params.clone()).await;
    assert_eq!(list.header.ty, FrameType::Response, "{}", body(&list));
    let list_sample = sample(LIST, params, &list);
    let held = &body(&list)["tools"][0];
    assert_eq!(held["name"], "remove");
    assert_eq!(held["status"], "held");
    let stale = json!({"connection_id":ID,"tools":[{"name":"remove","revision":held["revision"]}]});
    let (id, check, _) = begin_check(&mut rig, APPROVE, stale.clone()).await;
    server.refresh(Some(true));
    let stale_reply = answer_check(&mut rig, id, &check, None).await;
    refused(&stale_reply, "tool_revision_changed");
    let stale_sample = sample(APPROVE, stale, &stale_reply);
    let current = body(&rig.call(LIST, json!({"connection_id":ID})).await);
    assert_eq!(current["tools"][0]["status"], "held");
    let approve = json!({"connection_id":ID,"tools":[{"name":"remove","revision":current["tools"][0]["revision"]}]});
    let (id, check, _) = begin_check(&mut rig, APPROVE, approve.clone()).await;
    let approved = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(
        body(&approved),
        json!({"outcome":"approved","tools":["remove"]})
    );
    let approve_sample = sample(APPROVE, approve, &approved);
    let set = json!({"connection_id":ID,"tool":"remove","off":true,"label":"destructive"});
    let updated = rig.call(SET, set.clone()).await;
    assert_eq!(body(&updated), json!({"outcome":"updated","tool":"remove"}));
    vec![
        ("tools.json", list_sample),
        ("tools-approve.json", approve_sample),
        ("tools-set.json", sample(SET, set, &updated)),
        ("tools-stale-revision.json", stale_sample),
    ]
}

#[tokio::test]
async fn desktop_server_tools_require_the_app_stamp_and_presence_only_for_widening() {
    let mut rig = Rig::new();
    let server = Server::new(rig.state.store());
    let params = json!({"connection_id":ID});
    rig.bind(None).await;
    refused(&rig.call(LIST, params.clone()).await, "caller_not_allowed");
    assert_eq!(
        rig.bind_wire(paired_bind("fed-app", "app")).await.header.ty,
        FrameType::Response
    );
    let list = rig.call(LIST, params.clone()).await;
    assert_eq!(list.header.ty, FrameType::Response);
    let rev = body(&list)["tools"][0]["revision"].clone();
    let invalid = rig
        .call(
            SET,
            json!({"connection_id":ID,"tool":"remove","off":true,"extra":123}),
        )
        .await;
    refused(&invalid, "invalid_request");
    assert!(body(&invalid).to_string().contains("extra"));
    let unknown = rig
        .call(
            SET,
            json!({"connection_id":ID,"tool":"no-such-tool","off":true}),
        )
        .await;
    refused(&unknown, "unknown_tool");
    assert_eq!(body(&unknown)["detail"]["tool"], "no-such-tool");
    let narrow = rig
        .call(
            SET,
            json!({"connection_id":ID,"tool":"remove","off":true,"label":"write"}),
        )
        .await;
    assert_eq!(narrow.header.ty, FrameType::Response);
    for mut change in [json!({"label":"read"}), json!({"off":false})] {
        change["connection_id"] = json!(ID);
        change["tool"] = json!("remove");
        change["revision"] = rev.clone();
        let (id, check, _) = begin_check(&mut rig, SET, change).await;
        let denied = answer_check(
            &mut rig,
            id,
            &check,
            Some(subc_protocol::error_codes::OPERATOR_DECLINED),
        )
        .await;
        assert_eq!(body(&denied), json!({"outcome":"declined"}));
    }
    let (id, check, _) = begin_check(
        &mut rig,
        SET,
        json!({"connection_id":ID,"tool":"remove","label":"read","off":false,"revision":rev}),
    )
    .await;
    assert_eq!(
        answer_check(&mut rig, id, &check, None).await.header.ty,
        FrameType::Response
    );
    server.refresh(Some(false));
    let list = body(&rig.call(LIST, params).await);
    assert_eq!(list["tools"][0]["label"], "read");
    assert_eq!(list["tools"][0]["label_source"], "you");
    assert_eq!(
        list["tools"][0]["status"], "held",
        "re-enabling cannot clear the hold"
    );
}

#[tokio::test]
async fn production_phone_can_review_and_change_server_tools() {
    let mut rig = Rig::new();
    let server = Server::new(rig.state.store());
    let bind = phone_bind(Some("production"));
    assert_eq!(
        rig.bind_wire(bind.clone()).await.header.ty,
        FrameType::Response
    );
    let capture = |method, params, reply: &Frame| {
        let mut sample = sample(method, params, reply);
        sample["bind"] = bind.clone();
        sample
    };

    let list_params = json!({"connection_id":ID});
    let list = rig.call(LIST, list_params.clone()).await;
    assert_eq!(list.header.ty, FrameType::Response, "{}", body(&list));
    let held = &body(&list)["tools"][0];
    assert_eq!(held["name"], "remove");
    assert_eq!(held["status"], "held");
    let stale = json!({"connection_id":ID,"tools":[{"name":"remove","revision":held["revision"]}]});
    let (id, check, _) = begin_check(&mut rig, APPROVE, stale.clone()).await;
    assert_eq!(
        answer_check(&mut rig, id, &check, None).await.header.ty,
        FrameType::Response
    );
    let pinned = rig.call(LIST, list_params.clone()).await;
    assert_eq!(pinned.header.ty, FrameType::Response);
    assert_eq!(body(&pinned)["tools"][0]["status"], "active");
    assert_eq!(body(&pinned)["tools"][0]["revision"], held["revision"]);

    server.refresh(Some(true));
    let seen = rig.call(LIST, list_params.clone()).await;
    assert_eq!(seen.header.ty, FrameType::Response);
    let changed = &body(&seen)["tools"][0];
    assert_eq!(changed["name"], "remove");
    assert_eq!(changed["status"], "held");
    assert_eq!(changed["held_reason"], "tool_changed_requires_approval");
    let revision = &changed["revision"];
    assert_ne!(*revision, held["revision"]);
    let stale_reply = rig.call(APPROVE, stale.clone()).await;
    refused(&stale_reply, "tool_revision_changed");

    let approve = json!({"connection_id":ID,"tools":[{"name":"remove","revision":revision}]});
    let (id, check, _) = begin_check(&mut rig, APPROVE, approve.clone()).await;
    let approved = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(approved.header.ty, FrameType::Response);
    assert_eq!(
        body(&approved),
        json!({"outcome":"approved","tools":["remove"]})
    );

    let off = json!({"connection_id":ID,"tool":"remove","off":true});
    assert_eq!(rig.call(SET, off).await.header.ty, FrameType::Response);
    let set = json!({"connection_id":ID,"tool":"remove","off":false,"revision":revision});
    let (id, check, _) = begin_check(&mut rig, SET, set.clone()).await;
    let updated = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(updated.header.ty, FrameType::Response);
    assert_eq!(body(&updated), json!({"outcome":"updated","tool":"remove"}));
    for method in [crate::app_ops::ADD_MCP, crate::app_ops::REMOVE_MCP] {
        refused(&rig.call(method, json!({})).await, "caller_not_allowed");
    }

    let mut federated_agent = paired_bind("fed-computer", "computer");
    federated_agent["scope"]["attributes"]["federated"]["remote_claim"] =
        json!(subc_protocol::scope::RemoteClaim::agent("remote-agent"));
    for unadmitted in [local_bind(None), federated_agent, phone_bind(None)] {
        assert_eq!(
            rig.bind_wire(unadmitted).await.header.ty,
            FrameType::Response
        );
        refused(
            &rig.call(LIST, list_params.clone()).await,
            "caller_not_allowed",
        );
        refused(
            &rig.call(APPROVE, approve.clone()).await,
            "caller_not_allowed",
        );
        refused(&rig.call(SET, set.clone()).await, "caller_not_allowed");
    }
    let development = phone_bind(Some("development"));
    assert_eq!(
        rig.bind_wire(development.clone()).await.header.ty,
        FrameType::Response
    );
    refused(
        &rig.call(LIST, list_params.clone()).await,
        "caller_not_allowed",
    );
    let capture_refusal = |method: &str, params: Value, frame: &Frame| {
        refused(frame, "caller_not_allowed");
        let mut sample = sample(method, params, frame);
        sample["bind"] = development.clone();
        sample
    };
    let dev_approve = rig.call(APPROVE, approve.clone()).await;
    let dev_set = rig.call(SET, set.clone()).await;
    crate::test_fixtures::check_captured_samples(
        "connections-app-v1",
        "PLEXUS_REGENERATE_PHONE_TOOLS_FIXTURES",
        vec![
            (
                "phone-tools-pinned.json",
                capture(LIST, list_params.clone(), &pinned),
            ),
            ("phone-tools-held.json", capture(LIST, list_params, &seen)),
            (
                "phone-tools-stale-revision.json",
                capture(APPROVE, stale, &stale_reply),
            ),
            (
                "phone-tools-approve.json",
                capture(APPROVE, approve.clone(), &approved),
            ),
            ("phone-tools-set.json", capture(SET, set.clone(), &updated)),
            (
                "development-phone-tools-approve.json",
                capture_refusal(APPROVE, approve, &dev_approve),
            ),
            (
                "development-phone-tools-set.json",
                capture_refusal(SET, set, &dev_set),
            ),
        ],
    );
}

#[tokio::test]
async fn server_tools_changes_wake_the_overview_watch_without_adding_fields() {
    let mut rig = Rig::new();
    let _server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let initial = body(&rig.call(OVERVIEW, json!({})).await);
    assert!(initial.get("server_tools_fingerprint").is_none());
    let watch = rig
        .request(
            17,
            3,
            json!({"method":WATCH,"params":{"digest":initial["digest"]}}),
        )
        .await;
    let set = rig
        .request(
            17,
            3,
            json!({"method":SET,"params":{"connection_id":ID,"tool":"search","off":true}}),
        )
        .await;
    let mut changed = None;
    for _ in 0..2 {
        let frame = bounded::recv_within(
            rig.replies.recv(),
            std::time::Duration::from_secs(5),
            "tools overview notice",
        )
        .await;
        if frame.header.corr == watch {
            assert_eq!(frame.header.ty, FrameType::StreamData);
            changed = Some(body(&frame)["digest"].clone());
        } else {
            assert_eq!(frame.header.corr, set);
            assert_eq!(frame.header.ty, FrameType::Response);
        }
    }
    let digest = changed.unwrap();
    assert_ne!(digest, initial["digest"]);
    assert_eq!(digest, body(&rig.call(OVERVIEW, json!({})).await)["digest"]);
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
}

#[tokio::test]
async fn server_tool_held_or_switched_off_is_unavailable_for_permissions() {
    let mut rig = Rig::new();
    let _server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let switch_off = json!({"connection_id":ID,"tool":"search","off":true});
    assert_eq!(
        rig.call(SET, switch_off).await.header.ty,
        FrameType::Response
    );

    for action in ["remove", "search"] {
        let reply = rig
            .call(
                "rules.add",
                json!({"connection_id":ID,"action":action,"holder":{"kind":"any_local"},"effect":"allow"}),
            )
            .await;
        refused(&reply, "action_unavailable");
    }
    let listed = rig.call("policies.list", json!({"connection_id":ID})).await;
    assert_eq!(body(&listed)["policies"], json!([]));
}

#[tokio::test]
async fn server_tools_app_refuses_destructive_allows_but_accepts_denies() {
    let mut rig = Rig::new();
    let _server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    // Approve the held revision first so this exercises the destructive-tool
    // restriction even when the tool is available.
    let current = body(&rig.call(LIST, json!({"connection_id":ID})).await);
    let params = json!({"connection_id":ID,"tools":[{"name":"remove","revision":current["tools"][0]["revision"]}]});
    let (id, check, _) = begin_check(&mut rig, APPROVE, params).await;
    let approved = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(body(&approved)["outcome"], "approved");

    let mut params = json!({"connection_id":ID,"action":"remove","holder":{"kind":"any_local"},"effect":"allow"});
    refused(
        &rig.call("rules.add", params.clone()).await,
        "destructive_tool_allow_forbidden",
    );
    params["effect"] = json!("deny");
    let reply = rig.call("rules.add", params).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(body(&reply)["outcome"], "added");
}
