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
/// When every sample's tool list changed: 21 December 2026, 12:00 UTC.
pub(super) const CHANGED_AT_MS: i64 = 1_797_854_400_000;

struct Server {
    reconciler: CatalogReconciler,
    manifest: plexus_core::AppManifest,
}

impl Server {
    fn new(store: &Arc<PlexusStore>) -> Self {
        let server = Self::pending(store, "Demo Service", json!([]));
        server.refresh(None);
        server.refresh(Some(false));
        server
    }

    fn pending(store: &Arc<PlexusStore>, name: &str, baseline: Value) -> Self {
        let mut value = serde_json::to_value(
            test_support::test_mcp_manifest(
                "sample_server",
                URL,
                &json!({"type":"object","properties":{"team":{"type":"string"}}}),
            )
            .manifest,
        )
        .unwrap();
        value["name"] = json!(name);
        value["tools"] = json!("from_server");
        value["actions_baseline"] = baseline;
        value["resource_filters"]["write_enabling"] = json!([]);
        let ingested = plexus_core::ingest_value(value).unwrap();
        store
            .upsert_manifest(plexus_core::CATALOG_PRINCIPAL, &ingested)
            .unwrap();
        store
            .insert_connection("direct", ID, "sample_server", "active", &json!({}))
            .unwrap();
        Self {
            manifest: ingested.manifest,
            reconciler: CatalogReconciler::new(
                store.clone(),
                Arc::new(McpRemoteTransport::default()),
                Default::default(),
            ),
        }
    }

    fn refresh(&self, external: Option<bool>) {
        self.refresh_with_extra(external, None);
    }

    fn refresh_with_extra(&self, external: Option<bool>, extra: Option<DiscoveredAction>) {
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
        tools.extend(extra);
        self.list(&tools);
    }

    fn list(&self, tools: &[DiscoveredAction]) {
        self.reconciler
            .reconcile(
                "direct",
                &McpConnection::new(ID, URL),
                &self.manifest,
                tools,
            )
            .unwrap();
    }
}

fn tool(name: &str, annotations: Value) -> DiscoveredAction {
    DiscoveredAction {
        name: name.into(),
        title: None,
        description: None,
        input_schema: json!({"type":"object"}),
        annotations: annotations.as_object().cloned(),
        output_schema: None,
    }
}

async fn approve_params(rig: &mut Rig, select: impl Fn(&Value) -> bool) -> Value {
    let listed = rig.call(LIST, json!({"connection_id":ID})).await;
    assert_eq!(listed.header.ty, FrameType::Response);
    let tools: Vec<_> = body(&listed)["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| select(row))
        .map(|row| json!({"name":row["name"],"revision":row["revision"]}))
        .collect();
    json!({"connection_id":ID,"tools":tools})
}

fn overview_row(overview: &Value) -> &Value {
    overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["connection_id"] == ID)
        .unwrap()
}

fn many_tools(rig: &Rig) -> (Server, Vec<DiscoveredAction>) {
    let server = Server::pending(rig.state.store(), "Linear", json!([]));
    let read = json!({"readOnlyHint":true});
    server.list(&[tool("retired", read.clone())]);
    let tools: Vec<_> = (0..135)
        .map(|i| {
            tool(
                &format!("tool_{i:03}"),
                if i < 44 {
                    read.clone()
                } else {
                    json!({"destructiveHint":true})
                },
            )
        })
        .collect();
    server.list(&tools);
    (server, tools)
}

fn sample(method: &str, params: Value, frame: &Frame) -> Value {
    json!({"request":{"method":method,"params":params},"reply":sample_frame(frame)})
}

pub(super) async fn capture_many_tools() -> [(&'static str, Value); 3] {
    let mut rig = Rig::new();
    let (_server, _tools) = many_tools(&rig);
    rig.state
        .store()
        .date_tool_list_changes_for_test(CHANGED_AT_MS)
        .unwrap();
    let last_change = json!({"at_ms":CHANGED_AT_MS,"added":135,"changed":0,"removed":1});
    rig.bind(Some("alfonso-desktop")).await;
    let updated = rig
        .call(
            SET,
            json!({"connection_id":ID,"tool":"tool_043","label":"destructive"}),
        )
        .await;
    assert_eq!(updated.header.ty, FrameType::Response);
    let held = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(
        overview_row(&held)["tools"],
        json!({"usable":0,"held":135,"last_change":last_change})
    );
    let params = approve_params(&mut rig, |row| row["status"] == "held").await;
    assert_eq!(params["tools"].as_array().unwrap().len(), 135);
    let (id, check, wire) = begin_check(&mut rig, APPROVE, params.clone()).await;
    assert_eq!(
        wire["summary"],
        "Approve 135 tools on Linear: 43 read only, 92 destructive"
    );
    let approved = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(
        approved.header.ty,
        FrameType::Response,
        "{}",
        body(&approved)
    );
    let names: Vec<_> = (0..135).map(|i| format!("tool_{i:03}")).collect();
    assert_eq!(body(&approved), json!({"outcome":"approved","tools":names}));
    assert!(matches!(
        rig.replies.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let none_held = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(
        overview_row(&none_held)["tools"],
        json!({"usable":135,"held":0,"last_change":last_change}),
        "an approval does not change the server's list"
    );
    let mut approval = sample(APPROVE, params, &approved);
    approval["confirm"] = sample_frame(&check);
    [
        ("overview-tools-held.json", held),
        ("overview-tools-none-held.json", none_held),
        ("tools-approve-many.json", approval),
    ]
}

#[tokio::test]
async fn approval_of_135_tools_uses_one_counted_confirmation() {
    capture_many_tools().await;
}

#[tokio::test]
async fn a_revision_change_in_the_middle_of_batch_approval_approves_nothing() {
    let mut rig = Rig::new();
    let (server, mut tools) = many_tools(&rig);
    rig.bind(Some("alfonso-desktop")).await;
    let params = approve_params(&mut rig, |row| row["status"] == "held").await;
    let unchanged = params["tools"].as_array().unwrap().clone();
    assert_eq!(unchanged[67]["name"], "tool_067");
    let (id, check, _) = begin_check(&mut rig, APPROVE, params).await;
    tools[67].input_schema = json!({"type":"object","properties":{"id":{"type":"string"}}});
    server.list(&tools);
    let reply = answer_check(&mut rig, id, &check, None).await;
    refused(&reply, "tool_revision_changed");
    assert_eq!(body(&reply)["detail"]["tool"], "tool_067");
    let after = approve_params(&mut rig, |row| row["status"] == "held").await;
    let after = after["tools"].as_array().unwrap();
    assert_eq!(after.len(), 135);
    assert_ne!(after[67]["revision"], unchanged[67]["revision"]);
    assert_eq!(&after[..67], &unchanged[..67]);
    assert_eq!(&after[68..], &unchanged[68..]);
}

#[tokio::test]
async fn a_short_approval_names_the_connection_as_the_overview_does() {
    let mut rig = Rig::new();
    crate::operator_question_tests::enable(&rig.routes);
    let _server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(overview_row(&overview)["name"], "Demo Service");
    let params = approve_params(&mut rig, |row| row["status"] == "held").await;
    let (id, check, wire) = begin_check(&mut rig, APPROVE, params).await;
    crate::operator_question_tests::record(&wire, "ask_approve_tools");
    assert_eq!(wire["summary"], "approve the tool remove in “Demo Service”");
    assert_eq!(
        answer_check(&mut rig, id, &check, None).await.header.ty,
        FrameType::Response
    );
}

#[tokio::test]
async fn approval_shortens_and_cleans_a_long_connection_name() {
    let mut rig = Rig::new();
    crate::operator_question_tests::enable(&rig.routes);
    let name = format!("\u{200b}Linear\u{2060}\t{}", "é".repeat(220));
    let server = Server::pending(rig.state.store(), &name, json!([]));
    server.refresh(None);
    server.refresh(Some(false));
    rig.bind(Some("alfonso-desktop")).await;
    let params = approve_params(&mut rig, |row| row["status"] == "held").await;
    let (id, check, wire) = begin_check(&mut rig, APPROVE, params).await;
    let summary = wire["summary"].as_str().unwrap();
    assert!(
        summary.starts_with("approve the tool remove in “Linear  é"),
        "{summary}"
    );
    assert!(summary.ends_with("…”"), "{summary}");
    assert!(wire.get("words").is_none());
    assert_eq!(summary.chars().count(), 200);
    assert!(!summary.contains(['\u{200b}', '\u{2060}', '\t']));
    assert_eq!(
        answer_check(&mut rig, id, &check, None).await.header.ty,
        FrameType::Response
    );
}

#[tokio::test]
async fn operator_questions_for_turning_on_and_marking_a_tool_read_only() {
    use crate::operator_question_tests::{enable, record};
    let mut rig = Rig::new();
    let _server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    enable(&rig.routes);
    for (fields, code) in [
        (json!({"label":"read"}), "ask_mark_read"),
        (json!({"off":false}), "ask_turn_on_tool"),
        (
            json!({"off":false,"label":"read"}),
            "ask_turn_on_and_mark_read",
        ),
        (json!({"off":true,"label":"read"}), ""),
    ] {
        if fields["off"] == false {
            let reply = rig
                .call(SET, json!({"connection_id":ID,"tool":"search","off":true}))
                .await;
            assert_eq!(body(&reply)["outcome"], "updated");
        }
        let listed = body(&rig.call(LIST, json!({"connection_id":ID})).await);
        let row = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "search")
            .unwrap();
        let mut params = fields;
        params["connection_id"] = json!(ID);
        params["tool"] = json!("search");
        params["revision"] = row["revision"].clone();
        let (id, check, wire) = begin_check(&mut rig, SET, params).await;
        if code.is_empty() {
            assert!(wire.get("words").is_none(), "{wire}");
            assert_eq!(
                wire["summary"],
                "Mark as read tool \"search\" on \"Demo Service\""
            );
        } else {
            record(&wire, code);
            assert_eq!(wire["words"]["values"]["tool"], "Search");
        }
        assert_eq!(
            body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
            "updated"
        );
    }
}

#[tokio::test]
async fn the_approval_limit_is_checked_before_lookup_or_confirmation() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    for (count, refusal) in [(1024, "unknown_connection"), (1025, "invalid_request")] {
        let frame = rig.call(APPROVE, json!({
            "connection_id":"missing", "tools":vec![json!({"name":"x","revision":"x".repeat(64)});count],
        })).await;
        refused(&frame, refusal);
        if count == 1025 {
            assert_eq!(
                body(&frame)["message"],
                "tools must list at most 1024 tools"
            );
        }
    }
}

#[tokio::test]
async fn overview_counts_match_the_usable_and_approvable_tools_on_all_app_routes() {
    let mut rig = Rig::new();
    let server = Server::pending(
        rig.state.store(),
        "Demo Service",
        json!([
            {"name":"notify", "risk":"write", "use_server_risk":true,
             "targets":[{"pointer":"/recipients/0", "kind":"email"}],
             "words":{"to":"notify", "does":"notifies"}}
        ]),
    );
    rig.bind(Some("alfonso-desktop")).await;
    assert!(overview_row(&body(&rig.call(OVERVIEW, json!({})).await))
        .get("tools")
        .is_none());

    let read = |name| tool(name, json!({"readOnlyHint":true}));
    server.list(&[read("active"), read("off"), read("removed")]);
    assert_eq!(
        overview_row(&body(&rig.call(OVERVIEW, json!({})).await))["tools"],
        json!({"usable":3,"held":0}),
        "a first listing is not a change"
    );
    server.list(&[
        read("active"),
        read("off"),
        read("held"),
        read("off_held"),
        read("get_connection_string"),
        read("notify"),
    ]);
    rig.state
        .store()
        .date_tool_list_changes_for_test(CHANGED_AT_MS)
        .unwrap();
    for name in ["off", "off_held"] {
        let changed = rig
            .call(SET, json!({"connection_id":ID,"tool":name,"off":true}))
            .await;
        assert_eq!(changed.header.ty, FrameType::Response);
    }
    let listed = body(&rig.call(LIST, json!({"connection_id":ID})).await);
    let listed = listed["tools"].as_array().unwrap();
    let row = |name| listed.iter().find(|row| row["name"] == name).unwrap();
    assert_eq!(row("active")["status"], "active");
    assert_eq!(row("off")["status"], "off");
    assert_eq!(row("held")["status"], "held");
    assert_eq!(row("off_held")["status"], "off");
    assert_eq!(row("off_held")["held_reason"], "new_tool_requires_approval");
    assert_eq!(row("get_connection_string")["status"], "held");
    assert_eq!(
        row("get_connection_string")["held_reason"],
        "credential_returning_tool"
    );
    assert_eq!(row("notify")["status"], "held");
    assert_eq!(
        row("notify")["held_reason"],
        "recipient_schema_requires_review"
    );
    assert!(!listed.iter().any(|row| row["name"] == "removed"));
    let removed = rig
        .state
        .store()
        .catalog_action("direct", ID, "removed")
        .unwrap()
        .unwrap();
    assert_eq!(removed.status, "disabled");
    let approvable = listed
        .iter()
        .filter(|row| {
            row["status"] == "held"
                && !matches!(
                    row["held_reason"].as_str(),
                    Some("credential_returning_tool" | "recipient_schema_requires_review")
                )
        })
        .count();
    assert_eq!(approvable, 1);
    for bind in [
        local_bind(Some("alfonso-desktop")),
        phone_bind(None),
        paired_bind("fed-app", "app"),
    ] {
        assert_eq!(rig.bind_wire(bind).await.header.ty, FrameType::Response);
        let overview = body(&rig.call(OVERVIEW, json!({})).await);
        assert_eq!(
            overview_row(&overview)["tools"],
            json!({"usable":1,"held":approvable,
                "last_change":{"at_ms":CHANGED_AT_MS,"added":4,"changed":0,"removed":1}})
        );
    }

    assert!(rig.state.store().revoke_connection("direct", ID).unwrap());
    let revoked = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(overview_row(&revoked)["state"], "revoked");
    assert!(overview_row(&revoked).get("tools").is_none());
}

#[tokio::test]
async fn watch_wakes_after_approval_a_new_held_tool_and_a_replaced_one() {
    let counts = |overview: &Value| {
        let tools = &overview_row(overview)["tools"];
        let last = &tools["last_change"];
        json!([
            tools["usable"],
            tools["held"],
            last["added"],
            last["changed"],
            last["removed"]
        ])
    };
    let mut rig = Rig::new();
    let server = Server::new(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let initial = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(counts(&initial), json!([1, 1, 1, 0, 0]));
    let params = approve_params(&mut rig, |row| row["status"] == "held").await;
    let revisions = serde_json::from_value::<Vec<_>>(params["tools"].clone()).unwrap();
    let watch = rig
        .request(
            17,
            3,
            json!({"method":WATCH,"params":{"digest":initial["digest"]}}),
        )
        .await;
    rig.state
        .store()
        .approve_server_tools("direct", ID, &revisions)
        .unwrap()
        .unwrap();
    let approved = watch_overview(&mut rig, watch, &initial["digest"]).await;
    assert_eq!(counts(&approved), json!([2, 0, 1, 0, 0]));

    // This discovery adds a new held tool without changing the usable count.
    server.refresh_with_extra(
        Some(false),
        Some(tool("extra", json!({"readOnlyHint":true}))),
    );
    let discovered = watch_overview(&mut rig, watch, &approved["digest"]).await;
    assert_eq!(counts(&discovered), json!([2, 1, 1, 0, 0]));

    // One held tool replaces another: only the recorded change differs.
    server.refresh_with_extra(
        Some(false),
        Some(tool("another", json!({"readOnlyHint":true}))),
    );
    let replaced = watch_overview(&mut rig, watch, &discovered["digest"]).await;
    assert_eq!(counts(&replaced), json!([2, 1, 1, 0, 1]));
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
}

async fn watch_overview(rig: &mut Rig, watch: u64, previous: &Value) -> Value {
    let update = rig.frame(watch).await;
    assert_eq!(update.header.ty, FrameType::StreamData);
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    assert_ne!(&overview["digest"], previous);
    assert_eq!(body(&update), json!({"digest":overview["digest"]}));
    overview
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
    // The service calls this tool destructive, so the person confirms this label.
    let lower = json!({"connection_id":ID,"tool":"remove","label":"write"});
    let (id, check, prompt) = begin_check(&mut rig, SET, lower.clone()).await;
    let lowered = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(body(&lowered), json!({"outcome":"updated","tool":"remove"}));
    let mut lower_sample = sample(SET, lower, &lowered);
    lower_sample["check"] = prompt;
    vec![
        ("tools.json", list_sample),
        ("tools-approve.json", approve_sample),
        ("tools-set.json", sample(SET, set, &updated)),
        ("tools-set-less-strict.json", lower_sample),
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
    // The service calls this tool destructive, so it asks each time. A less
    // strict label needs the person, also from an app that sends no revision.
    let lower = json!({"connection_id":ID,"tool":"remove","off":true,"label":"write"});
    let label = |rig: &Rig| {
        let tools = rig.state.store().server_tools("direct", ID).unwrap();
        let mut tools = tools.unwrap().into_iter();
        tools.find(|row| row.name == "remove").unwrap().label
    };
    for (answer, kept) in [
        (
            Some(subc_protocol::error_codes::OPERATOR_DECLINED),
            "destructive",
        ),
        (Some("OPERATOR_UNAVAILABLE"), "destructive"),
        (None, "write"),
    ] {
        let (id, check, request) = begin_check(&mut rig, SET, lower.clone()).await;
        assert_eq!(
            request["summary"],
            "Treat tool \"remove\" on \"Demo Service\" as one that changes data, no longer as destructive"
        );
        let reply = answer_check(&mut rig, id, &check, answer).await;
        match answer {
            Some(subc_protocol::error_codes::OPERATOR_DECLINED) => {
                assert_eq!(body(&reply), json!({"outcome":"declined"}))
            }
            Some(_) => refused(&reply, "operator_confirmation_unavailable"),
            None => assert_eq!(body(&reply), json!({"outcome":"updated","tool":"remove"})),
        }
        assert_eq!(label(&rig), kept);
    }
    // The same label again, and a stricter one, ask nobody.
    for label in ["write", "destructive"] {
        let mut narrow = lower.clone();
        narrow["label"] = json!(label);
        let narrow = rig.call(SET, narrow).await;
        assert_eq!(narrow.header.ty, FrameType::Response, "{}", body(&narrow));
    }
    let mut stale = lower.clone();
    stale["revision"] = json!("earlier");
    refused(&rig.call(SET, stale).await, "tool_revision_changed");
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
            crate::bounded::HANG_GUARD,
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
async fn an_allow_setting_for_a_listed_tool_does_what_the_person_verified() {
    let mut rig = Rig::new();
    crate::operator_question_tests::enable(&rig.routes);
    let server = Server::pending(rig.state.store(), "Demo Service", json!([]));
    let mut edit = tool(
        "edit",
        json!({"readOnlyHint":false,"destructiveHint":false}),
    );
    edit.title = Some("Edit an item".into());
    server.refresh_with_extra(Some(false), Some(edit));
    rig.bind(Some("alfonso-desktop")).await;
    let set = "policies.set";
    let allow = |action: &str| json!({"connection_id":ID,"action":action,"effect":"allow"});

    refused(
        &rig.call(set, allow("remove")).await,
        "destructive_tool_allow_forbidden",
    );
    for (action, summary) in [
        (
            "edit",
            "let every Fonso that uses Demo Service run Edit an item without asking",
        ),
        (
            "*",
            "let every Fonso that uses Demo Service read with it without asking. Changes still ask you first",
        ),
    ] {
        let (id, check, request) = begin_check(&mut rig, set, allow(action)).await;
        assert_eq!(request["summary"], summary);
        if action == "*" {
            crate::operator_question_tests::record(&request, "ask_let_all_read");
        }
        assert_eq!(
            body(&answer_check(&mut rig, id, &check, None).await)["outcome"],
            "set"
        );
    }
    let listed = body(&rig.call("policies.list", json!({"connection_id":ID})).await);
    let in_force = |action: &str| {
        listed["policies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action"] == action)
            .unwrap()["in_force"]
            .clone()
    };
    assert_eq!(in_force("edit"), "allow");
    assert_eq!(in_force("search"), "allow");
    assert_eq!(in_force("remove"), "ask_first");
}

/// The page says what happens with the setting for changes, not only what is stored for the tool.
#[tokio::test]
async fn the_page_shows_a_change_that_runs_without_asking() {
    let mut rig = Rig::new();
    let server = Server::pending(rig.state.store(), "Demo Service", json!([]));
    let edit = tool(
        "edit",
        json!({"readOnlyHint":false,"destructiveHint":false}),
    );
    server.refresh_with_extra(Some(false), Some(edit));
    rig.bind(Some("alfonso-desktop")).await;
    let safety = rig.state.runtime.engine.safety_settings().clone();
    let open = |allow_ask_first_writes| {
        safety.apply(plexus_core::safety_settings::SafetyChoices {
            allow_ask_first_writes,
            ..Default::default()
        });
    };
    for (setting, is_open, edit, label) in [
        (None, false, "ask_first", "Ask first before letting a Fonso"),
        (None, true, "allow", "Your settings let a Fonso"),
        (
            Some("ask_first"),
            true,
            "ask_first",
            "Ask first before letting a Fonso",
        ),
    ] {
        if let Some(effect) = setting {
            rig.state
                .store()
                .set_policy("direct", ID, "edit", effect, None)
                .unwrap();
        }
        open(is_open);
        let listed = body(&rig.call("policies.list", json!({"connection_id":ID})).await);
        let row = |action: &str| {
            let rows = listed["policies"].as_array().unwrap();
            rows.iter().find(|row| row["action"] == action).unwrap()
        };
        assert_eq!(row("edit")["in_force"], edit, "{setting:?} {is_open}");
        assert_eq!(row("edit")["default"], "ask_first");
        assert!(
            row("edit")["label"].as_str().unwrap().starts_with(label),
            "{listed}"
        );
        assert_eq!(row("remove")["in_force"], "ask_first");
    }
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
