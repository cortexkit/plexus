use super::{
    app_ops::{answer_check, begin_check},
    *,
};
use crate::facade::plugin_tests::{call, routes};
use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer};
use plexus_core::mcp_remote::{DiscoveredAction, McpConnection};
use plexus_core::storage::catalog_plugins::PluginPairChange;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

const ADD: &str = "connections.add_mcp";
const REMOVE: &str = "connections.remove_mcp";
const URL: &str = "https://Docs.Example.test:443/MCP?team=dev";
const KEY: &str = "apikey:mcp-remote:192.168.10.8-477e0add";
const DOCS_KEY: &str = "apikey:mcp-remote:docs.example.test-7c95f1ba";
const PACKAGE: &str = "@local/plugin-teamdocs";
const TAG: &str = "plugin:local.teamdocs/v1";
const AGENT: &str = "fixture-agent";
const TWO_PICKS_ADA: &str = "two-picks-ada";
const TWO_PICKS_BO: &str = "two-picks-bo";

struct Vault(Value);

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        Ok(self.0.clone())
    }
}

fn vault(rows: Vec<Value>) -> Vault {
    Vault(json!({"result":{"credentials":rows,"grant_tuples":[
        {"operation":"list","selector_kind":"category","selector":"connector"},
        {"operation":"read","selector_kind":"category","selector":"connector"}
    ]}}))
}

fn key_row_for(id: &str) -> Value {
    json!({"id":id,"type":"apikey","provider":null,"state":"active","categories":["connector"],
        "incarnation":"00000000000000000000000000000001","record_version":1})
}

fn key_row() -> Value {
    key_row_for(KEY)
}

fn offline_rig() -> (Scratch, Rig) {
    let scratch = Scratch::directory("added-mcp-app");
    let mut rig = Rig::new();
    let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
    runtime.offline_added_discovery = true;
    runtime.without_a_role();
    runtime.vault_peer = Some(Arc::new(vault(vec![key_row()])));
    assert!(!runtime.watch_github.held());
    (scratch, rig)
}

fn params(url: &str, auth: &str) -> Value {
    json!({"name":"Team docs","url":url,"auth":auth,"picks":[]})
}

fn key_params(url: &str, id: &str) -> Value {
    let mut params = params(url, "key");
    params["header_name"] = json!("X-API-Key");
    params["credential_id"] = json!(id);
    params
}

fn invalid_examples() -> Vec<(&'static str, Value, &'static str)> {
    vec![
        (
            "bad_scheme",
            params("ftp://localhost/mcp", "none"),
            "invalid_request",
        ),
        (
            "non_loopback_http",
            params("http://192.168.1.40/mcp", "none"),
            "invalid_request",
        ),
        (
            "userinfo",
            params("https://name:password@docs.example.test/mcp", "none"),
            "invalid_request",
        ),
        (
            "empty_userinfo",
            params("https://@docs.example.test/mcp", "none"),
            "invalid_request",
        ),
        (
            "fragment",
            params("https://docs.example.test/mcp#", "none"),
            "invalid_request",
        ),
        (
            "too_long",
            params(
                &format!("https://docs.example.test/{}", "a".repeat(2048)),
                "none",
            ),
            "invalid_request",
        ),
        (
            "command",
            json!({"command":null,"unexpected":true}),
            "local_servers_not_supported_yet",
        ),
        (
            "args",
            json!({"args":[]}),
            "local_servers_not_supported_yet",
        ),
        ("env", json!({"env":{}}), "local_servers_not_supported_yet"),
        (
            "unknown_field",
            json!({"name":"Team docs","url":URL,"auth":"none","picks":[],"headers":{"X-API-Key":"not-a-secret"}}),
            "invalid_request",
        ),
        (
            "invalid_header",
            json!({"name":"Team docs","url":URL,"auth":"key","picks":[],"header_name":"Bad Header","credential_id":"key:unknown"}),
            "invalid_request",
        ),
        (
            "missing_header",
            json!({"name":"Team docs","url":URL,"auth":"key","picks":[],"credential_id":"key:unknown"}),
            "invalid_request",
        ),
        (
            "invalid_name",
            json!({"name":"Docs\nPlease confirm","url":URL,"auth":"none","picks":[]}),
            "invalid_request",
        ),
        (
            "blank_name",
            json!({"name":"   ","url":URL,"auth":"none","picks":[]}),
            "invalid_request",
        ),
        (
            "long_name",
            json!({"name":"é".repeat(65),"url":URL,"auth":"none","picks":[]}),
            "invalid_request",
        ),
        (
            "unknown_credential",
            key_params(URL, DOCS_KEY),
            "invalid_request",
        ),
        (
            "wrong_prefix",
            key_params(URL, "apikey:team-docs"),
            "invalid_request",
        ),
        ("wrong_address", key_params(URL, KEY), "invalid_request"),
    ]
}

#[tokio::test]
async fn refuses_invalid_adds_without_prompting() {
    let (_scratch, mut rig) = offline_rig();
    rig.bind(Some("alfonso-desktop")).await;
    for (name, request, code) in invalid_examples() {
        let frame = rig.call(ADD, request).await;
        assert_eq!(
            frame.header.ty,
            FrameType::Error,
            "{name}: {}",
            body(&frame)
        );
        refused(&frame, code);
    }
    assert!(body(&rig.call(OVERVIEW, json!({})).await)["connections"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn mcp_remote_key_must_match_server_address() {
    // The address hash covers the exact `url` string, not a normalized form.
    assert_eq!(
        &plexus_core::jcs::sha256_hex(URL.as_bytes())[..8],
        "7c95f1ba"
    );
    assert_eq!(
        &plexus_core::jcs::sha256_hex("https://192.168.10.8/mcp".as_bytes())[..8],
        "477e0add"
    );
    let (_scratch, mut rig) = offline_rig();
    rig.bind(Some("alfonso-desktop")).await;
    // A well-formed key without the remote prefix is refused before the vault.
    let frame = rig.call(ADD, key_params(URL, "apikey:team-docs")).await;
    refused(&frame, "invalid_request");
    assert!(
        body(&frame)["message"]
            .as_str()
            .unwrap()
            .contains("apikey:mcp-remote"),
        "{}",
        body(&frame)
    );
    // A listed key for another address is still refused: the match is checked
    // before the presence check and before any vault call.
    let frame = rig.call(ADD, key_params(URL, KEY)).await;
    refused(&frame, "invalid_request");
    let message = body(&frame)["message"].as_str().unwrap().to_owned();
    assert!(message.contains("apikey:mcp-remote"), "{message}");
    assert!(
        !message.contains("not an active API key"),
        "address mismatch must not reach the listed check: {message}"
    );
    // The address suffix is lowercase hex: uppercase is a different label.
    let upper = DOCS_KEY.replace("7c95f1ba", "7C95F1BA");
    assert_ne!(upper, DOCS_KEY);
    let frame = rig.call(ADD, key_params(URL, &upper)).await;
    refused(&frame, "invalid_request");
    assert!(
        body(&frame)["message"]
            .as_str()
            .unwrap()
            .contains("apikey:mcp-remote"),
        "{}",
        body(&frame)
    );
    // A correctly suffixed key passes the address check and reaches the
    // listed check, which refuses it here because the fixture vault only
    // lists the key for the other address.
    let frame = rig.call(ADD, key_params(URL, DOCS_KEY)).await;
    refused(&frame, "invalid_request");
    assert!(
        body(&frame)["message"]
            .as_str()
            .unwrap()
            .contains("not an active API key"),
        "{}",
        body(&frame)
    );
    // A listed key for its own address reaches the presence check.
    let (id, check, _) =
        begin_check(&mut rig, ADD, key_params("https://192.168.10.8/mcp", KEY)).await;
    let declined = answer_check(
        &mut rig,
        id,
        &check,
        Some(subc_protocol::error_codes::OPERATOR_DECLINED),
    )
    .await;
    assert_eq!(body(&declined), json!({"outcome":"declined"}));
    assert!(body(&rig.call(OVERVIEW, json!({})).await)["connections"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn add_and_remove_are_only_admitted_on_app_routes() {
    let (_scratch, mut rig) = offline_rig();
    for bind in [
        local_bind(None),
        phone_bind(Some("production")),
        scoped_bind(false),
    ] {
        let frame = rig.bind_wire(bind).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        refused(
            &rig.call(ADD, params(URL, "none")).await,
            "caller_not_allowed",
        );
        refused(
            &rig.call(REMOVE, json!({"connection_id":"added__docs"}))
                .await,
            "caller_not_allowed",
        );
    }
    let frame = rig.bind_wire(paired_bind("fed-app", "app")).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let (id, check, _) = begin_check(&mut rig, ADD, params(URL, "none")).await;
    let added = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(added.header.ty, FrameType::Response, "{}", body(&added));
    let (id, check, _) = begin_check(
        &mut rig,
        REMOVE,
        json!({"connection_id":body(&added)["connection_id"]}),
    )
    .await;
    let removed = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(removed.header.ty, FrameType::Response, "{}", body(&removed));
}

#[tokio::test]
async fn refuses_a_bad_header_an_unknown_pick_and_catalog_plugin_removal_without_prompting() {
    let (scratch, mut rig) = offline_rig();
    let fleet = fleet_once(&mut rig, &scratch).await;
    seed(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let mut invalid = key_params(URL, DOCS_KEY);
    invalid["header_name"] = json!("X-Bad Header");
    let reply = rig.call(ADD, invalid).await;
    refused(&reply, "invalid_request");
    assert!(body(&reply)["message"]
        .as_str()
        .unwrap()
        .contains("header token"));

    let mut unknown = params(URL, "none");
    unknown["picks"] = json!(["not-in-fleet"]);
    refused(&rig.call(ADD, unknown).await, "unknown_agent");
    fleet.await.unwrap();

    refused(
        &rig.call(REMOVE, json!({"connection_id":"plugin-ck__linear"}))
            .await,
        "not_added_server",
    );
    assert!(rig
        .state
        .store()
        .connection("direct", "plugin-ck__linear")
        .unwrap()
        .is_some());
}

fn sample(method: &str, params: Value, frame: &Frame) -> Value {
    json!({"request":{"method":method,"params":params},"reply":sample_frame(frame)})
}

async fn confirm(rig: &mut Rig, method: &str, params: Value) -> Frame {
    let (id, check, wire) = begin_check(rig, method, params).await;
    let summary = wire["summary"].as_str().expect("presence prompt summary");
    assert!(!summary.contains('\n'));
    assert!(summary.chars().count() <= 200, "{summary}");
    answer_check(rig, id, &check, None).await
}

#[tokio::test]
async fn operator_questions_for_added_remote_servers() {
    use crate::operator_question_tests::{enable, record};
    let (scratch, mut rig) = offline_rig();
    rig.bind(Some("alfonso-desktop")).await;
    let add = params(URL, "oauth");
    let (id, legacy, wire) = begin_check(&mut rig, ADD, add.clone()).await;
    assert!(wire.get("words").is_none());
    let summary = "add the MCP server “Team docs” (https://Docs.Example.test:443/MCP). No Fonso may use it yet";
    let expected = subc_protocol::session::OperatorConfirmRequest::new(summary, 17, 3)
        .with_kind(Some(subc_protocol::session::OperatorConfirmKind::Operation))
        .with_operation(Some(ADD.into()));
    assert_eq!(legacy.body, serde_json::to_vec(&expected).unwrap());
    let declined = Some(subc_protocol::error_codes::OPERATOR_DECLINED);
    answer_check(&mut rig, id, &legacy, declined).await;

    enable(&rig.routes);
    let (id, check, mut wire) = begin_check(&mut rig, ADD, add).await;
    record(&wire, "ask_add_server");
    assert_eq!(wire["summary"], summary);
    wire.as_object_mut().unwrap().remove("words");
    assert_eq!(wire, body(&legacy));
    answer_check(&mut rig, id, &check, declined).await;

    let fleet = fleet_with(
        &mut rig,
        &scratch,
        vec![
            (TWO_PICKS_ADA.to_owned(), "Ada".to_owned()),
            (TWO_PICKS_BO.to_owned(), "Bo".to_owned()),
        ],
    )
    .await;
    let mut add = params(URL, "oauth");
    add["picks"] = json!([TWO_PICKS_ADA, TWO_PICKS_BO]);
    let (id, check, wire) = begin_check(&mut rig, ADD, add).await;
    record(&wire, "ask_add_server_for");
    assert!(wire["summary"]
        .as_str()
        .unwrap()
        .ends_with(" for Ada and Bo"));
    let reply = body(&answer_check(&mut rig, id, &check, None).await);
    fleet.await.unwrap();
    let (id, check, wire) = begin_check(
        &mut rig,
        REMOVE,
        json!({"connection_id":reply["connection_id"]}),
    )
    .await;
    record(&wire, "ask_remove_server");
    assert_eq!(
        wire["summary"],
        "remove the MCP server “Team docs” and everything that was permitted for it"
    );
    answer_check(&mut rig, id, &check, None).await;
}

pub(super) async fn capture() -> Vec<(&'static str, Value)> {
    let (scratch, mut rig) = offline_rig();
    seed(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let before = body(&rig.call(OVERVIEW, json!({})).await);
    let mut refusals = serde_json::Map::new();
    for (name, request, code) in invalid_examples() {
        let frame = rig.call(ADD, request.clone()).await;
        refused(&frame, code);
        refusals.insert(name.into(), sample(ADD, request, &frame));
    }
    for (name, refusal) in [
        ("declined", subc_protocol::error_codes::OPERATOR_DECLINED),
        ("unavailable", "OPERATOR_UNAVAILABLE"),
    ] {
        let request = params(URL, "oauth");
        let (id, check, _) = begin_check(&mut rig, ADD, request.clone()).await;
        let frame = answer_check(&mut rig, id, &check, Some(refusal)).await;
        if name == "declined" {
            assert_eq!(body(&frame), json!({"outcome":"declined"}));
        } else {
            refused(&frame, "operator_confirmation_unavailable");
        }
        refusals.insert(name.into(), sample(ADD, request, &frame));
    }
    let fleet = fleet_once(&mut rig, &scratch).await;
    let mut unknown = params(URL, "none");
    unknown["picks"] = json!(["not-in-fleet"]);
    let frame = rig.call(ADD, unknown.clone()).await;
    refused(&frame, "unknown_agent");
    refusals.insert("unknown_pick".into(), sample(ADD, unknown, &frame));
    fleet.await.unwrap();
    assert_eq!(body(&rig.call(OVERVIEW, json!({})).await), before);

    let mut adds = serde_json::Map::new();
    let mut added_id = Value::Null;
    for (name, request, state) in [
        ("oauth", params(URL, "oauth"), "auth_required"),
        (
            "key",
            key_params("https://192.168.10.8/mcp", KEY),
            "pending",
        ),
        ("none", params("http://[::1]:8080/mcp", "none"), "pending"),
    ] {
        let frame = confirm(&mut rig, ADD, request.clone()).await;
        assert_eq!(frame.header.ty, FrameType::Response, "{}", body(&frame));
        let reply = body(&frame);
        if name == "oauth" {
            added_id = reply["connection_id"].clone();
        }
        assert_eq!(reply["state"], state, "{reply}");
        adds.insert(name.into(), sample(ADD, request, &frame));
    }
    let request = params(URL, "none");
    let dup = rig.call(ADD, request.clone()).await;
    refused(&dup, "server_already_added");
    assert_eq!(body(&dup)["detail"]["connection_id"], added_id);
    refusals.insert("duplicate_url".into(), sample(ADD, request, &dup));

    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    let row = connection_row(&overview, &added_id);
    assert_eq!(row["url"], URL);
    assert_eq!(row["origin"], "added");
    assert_eq!(row["plugin"], PACKAGE);
    assert_eq!(row["owner"], "direct");
    assert_eq!(row["name"], "Team docs");
    assert_ne!(before["digest"], overview["digest"]);
    assert!(connection_row(&overview, &json!("brave"))
        .get("origin")
        .is_none());

    let request = json!({"connection_id":"brave"});
    let ordinary_remove = rig.call(REMOVE, request.clone()).await;
    refused(&ordinary_remove, "not_added_server");
    let remove = json!({"connection_id":added_id});
    let frame = confirm(&mut rig, REMOVE, remove.clone()).await;
    assert_eq!(body(&frame), json!({"outcome":"removed"}));
    let after = body(&rig.call(OVERVIEW, json!({})).await);
    assert_ne!(overview["digest"], after["digest"]);
    assert!(connection_row(&after, &added_id).is_null());
    vec![
        ("mcp-add.json", Value::Object(adds)),
        ("mcp-add-refusals.json", Value::Object(refusals)),
        ("mcp-overview-row.json", row),
        (
            "mcp-remove.json",
            json!({"added":sample(REMOVE, remove, &frame),"not_added":sample(REMOVE, request, &ordinary_remove)}),
        ),
        ("mcp-access.json", capture_access().await),
        ("mcp-add-two-picks.json", capture_two_picks().await),
        ("tools-not-offered.json", capture_left_out().await),
    ]
}

pub(super) fn connection_row(overview: &Value, id: &Value) -> Value {
    overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["connection_id"] == *id)
        .cloned()
        .unwrap_or(Value::Null)
}

pub(super) async fn fleet_with(
    rig: &mut Rig,
    scratch: &Scratch,
    agents: Vec<(String, String)>,
) -> tokio::task::JoinHandle<()> {
    use crate::test_fixtures::entorhinal_wire::{accept_route, recv, send, EPOCH};
    use subc_transport::{
        connection_file, generate_daemon_id, generate_key, ConnectionInfo, Endpoint, SCHEMA_VERSION,
    };
    let path = scratch.join("fleet-connection.json");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connection = ConnectionInfo {
        schema: SCHEMA_VERSION,
        wire_version: None,
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "0.41.0".into(),
    };
    connection_file::write_atomic(&path, &connection).unwrap();
    // Adding the server started work in the background, which can hold the state for a moment.
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while Arc::strong_count(&rig.state) > 1 {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("nothing else keeps the state");
    Arc::get_mut(&mut rig.state)
        .unwrap()
        .runtime
        .catalog_consumer_connection_file = Some(path);
    tokio::spawn(async move {
        const CHANNEL: u16 = 33;
        let mut socket = accept_route(&listener, &connection, CHANNEL).await;
        let request = recv(&mut socket).await;
        assert_eq!(
            body(&request),
            json!({"method":"agent.fleet_identity","params":{}})
        );
        let payload = json!({"result":{"agents":agents
            .into_iter()
            .map(|(id, label)| json!({"agentId":id,"displayName":label}))
            .collect::<Vec<_>>()}})
        .to_string()
        .into_bytes();
        send(
            &mut socket,
            FrameType::Response,
            CHANNEL,
            EPOCH,
            request.header.corr,
            payload,
        )
        .await;
    })
}

async fn fleet_once(rig: &mut Rig, scratch: &Scratch) -> tokio::task::JoinHandle<()> {
    fleet_with(
        rig,
        scratch,
        vec![
            (AGENT.to_owned(), "Ada".to_owned()),
            ("not-picked".to_owned(), "Bo".to_owned()),
        ],
    )
    .await
}

async fn capture_two_picks() -> Value {
    let (scratch, mut rig) = offline_rig();
    rig.bind(Some("alfonso-desktop")).await;
    let fleet = fleet_with(
        &mut rig,
        &scratch,
        vec![
            (TWO_PICKS_ADA.to_owned(), "Ada".to_owned()),
            (TWO_PICKS_BO.to_owned(), "Bo".to_owned()),
        ],
    )
    .await;
    let mut request = params(URL, "oauth");
    request["picks"] = json!([TWO_PICKS_ADA, TWO_PICKS_BO]);
    let (id, check, wire) = begin_check(&mut rig, ADD, request.clone()).await;
    let summary = wire["summary"].as_str().expect("presence prompt summary");
    assert!(summary.contains("Ada"), "{summary}");
    assert!(summary.contains("Bo"), "{summary}");
    assert!(!summary.contains('\n'));
    assert!(summary.chars().count() <= 200, "{summary}");
    let frame = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{}", body(&frame));
    fleet.await.unwrap();
    let reply = body(&frame);
    assert_eq!(reply["state"], "auth_required", "{reply}");
    assert_eq!(reply["connection_id"], "plugin-added__teamdocs", "{reply}");
    let mut lists = serde_json::Map::new();
    for (agent, placeholder) in [
        (TWO_PICKS_ADA, "plx_fixture_ada"),
        (TWO_PICKS_BO, "plx_fixture_bo"),
    ] {
        let list_params = json!({"agent_id": agent});
        let list_frame = rig
            .call(crate::plugin_access::LIST, list_params.clone())
            .await;
        assert_eq!(
            list_frame.header.ty,
            FrameType::Response,
            "{}",
            body(&list_frame)
        );
        let mut captured = sample_frame(&list_frame);
        assert_eq!(
            captured["body"]["result"]["plugins"]
                .as_array()
                .expect("plugin_access.list plugins")
                .len(),
            1,
            "{captured}"
        );
        {
            let row = &captured["body"]["result"]["plugins"][0];
            assert_eq!(row["package"], PACKAGE, "{captured}");
            assert_eq!(row["tag"], TAG, "{captured}");
            assert_eq!(row["title"], "Team docs", "{captured}");
            assert_eq!(row["state"], "granted", "{captured}");
            let permission = row["permission_id"].as_str().unwrap().to_owned();
            assert!(permission.starts_with("plx_"), "{captured}");
            assert_ne!(permission, placeholder);
        }
        captured["body"]["result"]["plugins"][0]["permission_id"] = json!(placeholder);
        lists.insert(
            agent.to_owned(),
            json!({"request":{"method":crate::plugin_access::LIST,"params":list_params},"reply":captured}),
        );
    }
    json!({"request":{"method":ADD,"params":request},"check":wire,"reply":sample_frame(&frame),"lists":Value::Object(lists)})
}

async fn capture_access() -> Value {
    let (scratch, mut rig) = offline_rig();
    let events = Arc::new(Mutex::new(Vec::new()));
    let output = Arc::clone(&events);
    Arc::get_mut(&mut rig.state)
        .unwrap()
        .runtime
        .catalog_plugin_wakes
        .access_sink
        .set(Arc::new(move |changes: &[PluginPairChange]| {
            output
                .lock()
                .unwrap()
                .extend(changes.iter().map(crate::plugin_access::event_body));
        }))
        .ok()
        .expect("empty test sink");
    let fleet = fleet_once(&mut rig, &scratch).await;
    rig.bind(Some("alfonso-desktop")).await;
    let mut add = params(URL, "oauth");
    add["picks"] = json!([AGENT]);
    let (id, check, wire) = begin_check(&mut rig, ADD, add).await;
    assert!(wire["summary"].as_str().unwrap().contains(" for Ada"));
    let frame = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{}", body(&frame));
    fleet.await.unwrap();
    let connection = body(&frame)["connection_id"].as_str().unwrap().to_owned();
    let given = crate::history_reports::take_test_report(
        rig.state.store(),
        plexus_core::storage::history_reports::ReportKind::Given,
    )
    .expect("the server picks were reported");
    assert_eq!(given["pressed"], "server_added");
    assert_eq!(given["by"]["verified"], true);
    let granted = body(
        &rig.call(crate::plugin_access::LIST, json!({"agent_id":AGENT}))
            .await,
    );
    let grant_row = &granted["result"]["plugins"][0];
    assert_eq!(grant_row["state"], "granted", "{granted}");
    assert!(grant_row["permission_id"]
        .as_str()
        .is_some_and(|id| id.starts_with("plx_")));
    let request = json!({"agent_id":"not-picked"});
    let frame = rig.call(crate::plugin_access::LIST, request.clone()).await;
    assert_eq!(
        body(&frame)["result"]["plugins"],
        json!([{
            "package":PACKAGE,"tag":TAG,"title":"Team docs","state":"none"
        }])
    );
    let list = sample(crate::plugin_access::LIST, request, &frame);
    assert_eq!(
        cortexkit_role_tool_provider::plugin_package_for_tag(TAG).as_deref(),
        Some(PACKAGE)
    );
    let headers: BTreeMap<_, _> = crate::bus::plugin_access_headers(AGENT, PACKAGE)
        .unwrap()
        .into_iter()
        .collect();
    let instance = rig
        .state
        .store()
        .catalog_plugin_grant_instance(AGENT, PACKAGE)
        .unwrap()
        .unwrap();
    // An added server's notices name it as the person did.
    let named = |state, cause| {
        json!({"agent_id":AGENT,"package":PACKAGE,"state":state,"title":"Team docs",
            "summary":"Provides tools from an MCP server added by the operator.",
            "cause":cause,"grant_instance":instance})
    };
    assert_eq!(*events.lock().unwrap(), [named("granted", "granted")]);

    let store = rig.state.store().clone();
    store
        .apply_catalog_plugins("empty-catalog", &[], &Default::default())
        .unwrap();
    assert!(store.connection("direct", &connection).unwrap().is_some());
    let remove = confirm(&mut rig, REMOVE, json!({"connection_id":connection})).await;
    assert_eq!(body(&remove), json!({"outcome":"removed"}));
    let removed = crate::history_reports::take_test_report(
        &store,
        plexus_core::storage::history_reports::ReportKind::Removed,
    )
    .expect("the server removal was reported");
    assert_eq!(removed["pressed"], "server_removed");
    assert!(removed["by"].get("verified").is_none());
    assert!(store
        .manifest_json(plexus_core::CATALOG_PRINCIPAL, "added__teamdocs")
        .unwrap()
        .is_none());
    assert!(store.connection("direct", &connection).unwrap().is_none());
    assert_eq!(
        store
            .list_all_grants("direct")
            .unwrap()
            .iter()
            .filter(|grant| grant.state == "revoked")
            .count(),
        2
    );
    let mut events = events.lock().unwrap();
    assert_eq!(events[1], named("none", "revoked"));
    assert_eq!(events.len(), 2);
    for event in events.iter_mut() {
        event["grant_instance"] = json!("<grant-instance>");
    }
    json!({"list":list,"plugin_access_changed":[
        {"version":1,"headers":headers,"body":events[0]},
        {"version":1,"headers":headers,"body":events[1]}
    ]})
}

#[tokio::test]
async fn accepts_exact_remote_addresses_and_notifies_watch_on_add_and_remove() {
    let (_scratch, mut rig) = offline_rig();
    rig.bind(Some("alfonso-desktop")).await;
    let watch = rig
        .request(17, 3, json!({"method":WATCH,"params":{"digest":"stale"}}))
        .await;
    let original = body(&rig.frame(watch).await);
    for (index, url) in [
        URL.to_owned(),
        "https://docs.example.test/MCP?team=dev".to_owned(),
        "http://localhost:3000/mcp".to_owned(),
        "http://127.23.1.9/mcp".to_owned(),
        "https://10.1.2.3/mcp".to_owned(),
        format!(
            "https://docs.example.test/{}",
            "a".repeat(2048 - "https://docs.example.test/".len())
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut request = params(&url, "none");
        if index == 5 {
            request["name"] = json!("é".repeat(64));
        }
        // A separate rig is not needed, but the watch and mutation reply can
        // arrive in either order after the transaction commits.
        let (id, check, _) = begin_check(&mut rig, ADD, request).await;
        let (reply, notice) = answer_with_watch(&mut rig, id, &check, watch).await;
        let response = body(&reply);
        assert_eq!(response["state"], "pending", "{response}");
        let overview = body(&rig.call(OVERVIEW, json!({})).await);
        assert_eq!(
            connection_row(&overview, &response["connection_id"])["url"],
            url
        );
        assert_eq!(body(&notice)["digest"], overview["digest"]);
        if index == 1 {
            assert_ne!(response["connection_id"], "plugin-added__teamdocs");
        }
        let (id, check, _) = begin_check(
            &mut rig,
            REMOVE,
            json!({"connection_id":response["connection_id"]}),
        )
        .await;
        let (reply, notice) = answer_with_watch(&mut rig, id, &check, watch).await;
        assert_eq!(body(&reply)["outcome"], "removed");
        assert_eq!(body(&notice), original);
    }
    rig.cancel(watch).await;
}

async fn answer_with_watch(rig: &mut Rig, id: u64, check: &Frame, watch: u64) -> (Frame, Frame) {
    let frame = Frame::build_with_version(
        check.header.ver,
        FrameType::Response,
        wire::control_flags(),
        0,
        0,
        check.header.corr,
        serde_json::to_vec(&subc_protocol::session::OperatorConfirmReply::confirmed()).unwrap(),
    )
    .unwrap();
    assert!(rig.routes.control_replies.complete(frame));
    let mut reply = None;
    let mut notice = None;
    for _ in 0..2 {
        let frame = bounded::recv_within(
            rig.replies.recv(),
            crate::bounded::HANG_GUARD,
            "mutation or watch",
        )
        .await;
        match frame.header.corr {
            corr if corr == id => reply = Some(frame),
            corr if corr == watch => notice = Some(frame),
            corr => panic!("unexpected correlation {corr}"),
        }
    }
    (reply.unwrap(), notice.unwrap())
}

#[tokio::test]
async fn discovery_uses_the_server_listed_path_and_only_the_selected_header() {
    use plexus_core::{McpRemoteTransport, StubCredentialSource};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use subc_protocol::call_mode::CallMode;

    crate::test_support::assert_loopback_is_not_proxied();
    for auth in ["none", "key"] {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        let (url, vendor) = crate::test_http::FixedRequestServer::start(
            4,
            "added MCP",
            move |_, request| {
                seen.fetch_add(1, Ordering::SeqCst);
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(head.starts_with("POST /mcp HTTP/1.1"));
                assert_eq!(
                    head.to_ascii_lowercase().contains("x-api-key: fixture-key"),
                    auth == "key"
                );
                assert!(!head.to_ascii_lowercase().contains("authorization:"));
                let body: Value = serde_json::from_str(body).unwrap();
                let result = match body["method"].as_str().unwrap() {
                 "server/discover" => return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                 "initialize" => json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}),
                "notifications/initialized" => return "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                "tools/list" => json!({"tools":[
                    {"name":"read-docs","title":"Read docs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
                    {"name":"get_connection_string","inputSchema":{"type":"object"}}
                ]}),
                method => panic!("unexpected MCP method {method}"),
            };
                let reply = json!({"jsonrpc":"2.0","id":body["id"],"result":result}).to_string();
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len())
            },
        );
        let url = format!("{url}/mcp");
        let dynamic_key = format!(
            "apikey:mcp-remote:127.0.0.1-{}",
            &plexus_core::jcs::sha256_hex(url.as_bytes())[..8]
        );
        let mut rig = Rig::new();
        let store = rig.state.store().clone();
        let credentials = Arc::new(StubCredentialSource::default());
        credentials.set_success(dynamic_key.as_bytes(), b"fixture-key".to_vec(), None, 1);
        let mut runtime = ModuleRuntime::with_stub_credentials_and_mcp_transport(
            store.clone(),
            credentials,
            Arc::new(McpRemoteTransport::default()),
            None,
        );
        runtime.vault_peer = Some(Arc::new(vault(vec![key_row_for(&dynamic_key)])));
        Arc::get_mut(&mut rig.state).unwrap().runtime = runtime;
        rig.bind(Some("alfonso-desktop")).await;
        let request = if auth == "key" {
            key_params(&url, &dynamic_key)
        } else {
            params(&url, auth)
        };
        let (id, check, _) = begin_check(&mut rig, ADD, request).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let frame = answer_check(&mut rig, id, &check, None).await;
        assert_eq!(body(&frame)["state"], "pending");
        let id = body(&frame)["connection_id"].as_str().unwrap().to_owned();
        tokio::time::timeout(crate::bounded::HANG_GUARD, async {
            loop {
                let tools = body(
                    &rig.call("connections.tools", json!({"connection_id":id}))
                        .await,
                );
                if tools["tools"]
                    .as_array()
                    .is_some_and(|tools| !tools.is_empty())
                {
                    assert_eq!(tools["listing"], "listed");
                    assert_eq!(
                        tools["tools"][0]["held_reason"],
                        "credential_returning_tool"
                    );
                    assert_eq!(tools["tools"][1]["label"], "read");
                    assert_eq!(tools["tools"][1]["status"], "active");
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("discovery did not record tools for auth {auth}"));
        tokio::task::spawn_blocking(move || vendor.join().unwrap())
            .await
            .unwrap();
        let state = rig.state.clone();
        tokio::task::spawn_blocking(move || {
            let service = routes(CallMode::Classic, "head", None, false, false);
            let catalog = call(
                &state,
                &service,
                cortexkit_role_tool_provider::ops::TOOL_CATALOG,
                json!({"preset":"head","params":{"tools":[TAG]}}),
            );
            assert_eq!(
                catalog["tools"][0]["name"], "local_teamdocs_read-docs",
                "{catalog}"
            );
            let unpicked = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
            let reply = call(&state, &unpicked, "local_teamdocs_read-docs", json!({}));
            assert_eq!(reply["error"]["code"], "agent_grant_absent", "{reply}");
        })
        .await
        .unwrap();
    }
}

/// A signed plugin whose tools come from its server, installed for `AGENT`.
fn install_signed(rig: &Rig, slug: &str) -> (String, plexus_core::AppManifest) {
    install_signed_for(rig, slug, &[AGENT])
}

pub(super) fn install_signed_for(
    rig: &Rig,
    slug: &str,
    fonsos: &[&str],
) -> (String, plexus_core::AppManifest) {
    use plexus_core::storage::catalog_plugins::{
        InstallPicks, PluginCapability, PluginPackageAccess, ReviewedPlugin,
    };
    let key = format!("cortexkit__{}", slug.replace('-', "_"));
    let package = format!("@cortexkit/plugin-{slug}");
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":key, "name":slug, "description":"Left-out tools fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":format!("https://{slug}.example.test/mcp")},
        "auth":{"mode":"none"}, "credential_bindings":[],
        "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "tools":"from_server", "actions_baseline":[], "defaults":{"ask_first_risk":["write"]},
        "availability":"ga",
    }))
    .unwrap();
    let reviewed = manifest.manifest.clone();
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: format!("plugin:cortexkit.{slug}/v1"),
            title: slug.into(),
            summary: "Left-out tools fixture".into(),
            guide: "Guide".into(),
        },
        tool_names: Default::default(),
        picks: Some(InstallPicks {
            review_id: format!("review-{slug}"),
            agent_ids: fonsos.iter().map(|fonso| (*fonso).to_owned()).collect(),
        }),
    };
    let store = rig.state.store();
    let installs = store.catalog_plugin_installs().unwrap();
    let applied = store
        .apply_catalog_plugins_with_access(
            slug,
            &[ReviewedPlugin {
                package: package.clone(),
                version: "1.0.0".into(),
                manifest_sha256: format!("{slug}-manifest"),
                archive_sha256: format!("{slug}-archive"),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }],
            &installs
                .iter()
                .map(|row| row.package.as_str())
                .filter(|package| !package.starts_with("@local/"))
                .collect(),
            &[(package, access)].into(),
        )
        .unwrap();
    (applied.changed_connections[0].clone(), reviewed)
}

pub(super) fn list_tools(
    rig: &Rig,
    connection: &str,
    manifest: &plexus_core::AppManifest,
    tools: &[(&str, Value)],
) {
    let discovered: Vec<_> = tools
        .iter()
        .map(|(name, schema)| DiscoveredAction {
            name: (*name).into(),
            title: None,
            description: None,
            input_schema: schema.clone(),
            annotations: json!({"readOnlyHint":true}).as_object().cloned(),
            output_schema: None,
        })
        .collect();
    reconcile(rig, connection, manifest, &discovered);
}

/// The server's list was read and has exactly these tools.
pub(super) fn reconcile(
    rig: &Rig,
    connection: &str,
    manifest: &plexus_core::AppManifest,
    discovered: &[DiscoveredAction],
) {
    rig.state
        .runtime
        .reconciler
        .reconcile(
            "direct",
            &McpConnection::new(connection, &manifest.transport.url),
            manifest,
            discovered,
        )
        .unwrap();
}

/// What the apps get for tools that a server lists and no Fonso gets.
async fn capture_left_out() -> Value {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let plain = || json!({"type":"object"});
    let (linear, manifest) = install_signed(&rig, "linear");
    list_tools(
        &rig,
        &linear,
        &manifest,
        &[
            ("search", plain()),
            ("docs_find", plain()),
            ("docs/list", plain()),
            (
                "choose",
                json!({"oneOf":[{"type":"object"},{"type":"string"}]}),
            ),
        ],
    );
    let before = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(
        connection_row(&before, &json!(linear))["tools"],
        json!({"usable":2,"held":0})
    );

    // The other plugin's tool would be called linear_docs_find, too.
    let (docs, manifest) = install_signed(&rig, "linear-docs");
    list_tools(&rig, &docs, &manifest, &[("find", plain())]);
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    assert_ne!(overview["digest"], before["digest"]);
    let row = connection_row(&overview, &json!(linear)).clone();
    assert_eq!(row["tools"], json!({"usable":1,"held":0}), "{overview}");
    let other = connection_row(&overview, &json!(docs));
    assert_eq!(other["tools"], json!({"usable":0,"held":0}), "{overview}");

    let params = json!({"connection_id":linear});
    let listed = rig.call("connections.tools", params.clone()).await;
    let reasons: BTreeMap<_, _> = body(&listed)["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["status"], "active", "{row}");
            let name = row["name"].as_str().unwrap().to_owned();
            (name, row.get("not_offered").cloned())
        })
        .collect();
    assert_eq!(
        reasons,
        BTreeMap::from([
            ("choose".into(), Some(json!("invalid_schema"))),
            ("docs/list".into(), Some(json!("invalid_name"))),
            ("docs_find".into(), Some(json!("name_taken"))),
            ("search".into(), None),
        ])
    );
    json!({
        "overview_row": row,
        "tools": {"request":{"method":"connections.tools","params":params},"reply":sample_frame(&listed)},
    })
}

#[tokio::test]
async fn tools_that_no_fonso_gets_are_not_usable_and_say_why() {
    capture_left_out().await;
}

/// Somebody who added a service by hand and later installs its plugin keeps
/// the tools of both, in either order.
#[tokio::test]
async fn a_server_added_by_hand_never_takes_a_plugins_tool_names() {
    use plexus_core::storage::catalog_plugins::{
        AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth,
    };

    for signed_first in [false, true] {
        let mut rig = Rig::new();
        rig.bind(Some("alfonso-desktop")).await;
        let add = |rig: &Rig| {
            let url = "https://linear.example.test/mcp";
            let added = rig.state.store().add_mcp(
                AddedMcpManifest::new("Linear", url, McpAuth::None).unwrap(),
                None,
                InstallPicks {
                    review_id: "review-added".into(),
                    agent_ids: [AGENT.to_owned()].into(),
                },
                |_| Some("plugin:local.linear/v1".into()),
            );
            let AddMcpOutcome::Added(applied) = added.unwrap() else {
                panic!("the server is new");
            };
            let id = applied.changed_connections[0].clone();
            let manifest = rig.state.store().cached_manifest("added__linear").unwrap();
            list_tools(rig, &id, &manifest, &[("search", json!({"type":"object"}))]);
            id
        };
        let sign = |rig: &Rig| {
            let (id, manifest) = install_signed(rig, "linear");
            list_tools(rig, &id, &manifest, &[("search", json!({"type":"object"}))]);
            id
        };
        let (added, signed) = if signed_first {
            let signed = sign(&rig);
            (add(&rig), signed)
        } else {
            (add(&rig), sign(&rig))
        };
        let overview = body(&rig.call(OVERVIEW, json!({})).await);
        for id in [&added, &signed] {
            assert_eq!(
                connection_row(&overview, &json!(id))["tools"]["usable"],
                1,
                "{overview}"
            );
        }
        let state = rig.state.clone();
        tokio::task::spawn_blocking(move || {
            let program = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
            let catalog = call(
                &state,
                &program,
                cortexkit_role_tool_provider::ops::TOOL_CATALOG,
                json!({}),
            );
            let names: BTreeSet<_> = catalog["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect();
            assert!(
                names.is_superset(&["linear_search", "local_linear_search"].into()),
                "{names:?}"
            );
        })
        .await
        .unwrap();
    }
}

/// A server whose tools alone don't fit one catalog reply is left out for
/// everyone. How much all servers list together doesn't matter for that.
#[tokio::test]
async fn one_big_server_doesnt_take_away_the_tools_of_the_others() {
    use crate::tool_provider::PluginSnapshot;

    let rig = Rig::new();
    let schema = |bytes: usize| {
        json!({"type":"object","properties":{
            "query":{"type":"string","description":"x".repeat(bytes)}}})
    };
    let mut connections = BTreeMap::new();
    for (slug, tools) in [
        ("docs", vec![("find", schema(9_000))]),
        ("huge", vec![("one", schema(8_000)), ("two", schema(8_000))]),
        ("linear", vec![("search", schema(10))]),
    ] {
        let (id, manifest) = install_signed(&rig, slug);
        list_tools(&rig, &id, &manifest, &tools);
        connections.insert(slug, id);
    }
    let names = ["docs_find", "huge_one", "huge_two", "linear_search"];
    let offered = |max_bytes| {
        let snapshot =
            PluginSnapshot::load_within(rig.state.store(), &Default::default(), max_bytes).unwrap();
        let offered: Vec<_> = names.map(|name| snapshot.tool(name).is_some()).into();
        (offered, snapshot)
    };
    let (all, snapshot) = offered(20_000);
    assert_eq!(all, [true; 4]);
    assert!(snapshot.left_out().is_empty());

    let (some, snapshot) = offered(12_000);
    assert_eq!(some, [true, false, false, true]);
    let left_out = snapshot.left_out();
    assert_eq!(
        left_out.keys().collect::<Vec<_>>(),
        [&connections["huge"]],
        "the others keep theirs"
    );
    for tool in left_out[&connections["huge"]].values() {
        assert_eq!((tool.reason.code(), tool.active), ("too_large", true));
    }
}
