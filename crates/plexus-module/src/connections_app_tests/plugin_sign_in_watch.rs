//! What the desktop app's overview watch sees when an installed server-listed
//! plugin is signed in: one frame when the vault sign-in binds the
//! connection, another when discovery stores the server's tools, each paired
//! with the `connections.tools` reply read just after it.

use super::*;
use plexus_core::mcp_remote::{DiscoveredAction, McpConnection};
use plexus_core::storage::catalog_plugins::{ReviewedPlugin, OWNER};

const SAMPLE: &str = "plugin-sign-in-watch.json";
const TOOLS: &str = "connections.tools";
const PACKAGE: &str = "@cortexkit/plugin-demo-mcp";
const KEY: &str = "ck__demo_mcp";
const CONNECTION: &str = "plugin-ck__demo_mcp";
const URL: &str = "https://mcp.example.test/mcp";
const CREDENTIAL: &str = "oauth:mcp:demo";

/// The vault stand-in answering `credential.list_scoped` with one recorded
/// listing.
struct ListedVault(Value);

impl CkcredRoutePeer for ListedVault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        Ok(self.0.clone())
    }
}

fn manifest(url: &str) -> plexus_core::IngestedManifest {
    plexus_core::ingest_value(json!({
        "schema_version":1, "key":KEY, "name":"Demo MCP", "description":"Plugin sign-in watch fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":url},
        "auth":{"mode":"oauth","oauth":{"profile_id":"mcp"}},
        "credential_bindings":[{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}],
        "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "tools":"from_server", "actions_baseline":[], "defaults":{"ask_first_risk":["write"]},
        "availability":"ga",
    }))
    .unwrap()
}

fn install(store: &PlexusStore, version: &str, url: &str) {
    store
        .apply_catalog_plugins(
            version,
            &[ReviewedPlugin {
                package: PACKAGE.into(),
                version: version.into(),
                manifest_sha256: format!("demo-mcp-manifest-{version}"),
                archive_sha256: format!("demo-mcp-archive-{version}"),
                key_provider: None,
                scopes: Default::default(),
                manifest: manifest(url),
            }],
            &Default::default(),
        )
        .unwrap();
}

/// A `credential.list_scoped` reply granting the connector category, with
/// `credentials` as its rows.
fn listing(credentials: Vec<Value>) -> Value {
    json!({"result":{"credentials":credentials,"grant_tuples":[
        {"operation":"list","selector_kind":"category","selector":"connector"},
        {"operation":"read","selector_kind":"category","selector":"connector"}
    ]}})
}

/// The inputs the recording is driven by: the vault listing before and after
/// the person signs in, and the server's `tools/list` result that discovery
/// stores. The replay test reads the same inputs back from the pinned file.
fn inputs() -> (Value, Value, Value) {
    let signed_in = json!({
        "account_id": "demo-account",
        "auth_method": "oauth",
        "categories": ["connector", "mcp-native"],
        "email": "demo@example.invalid",
        "hosts": ["mcp.example.test"],
        "id": CREDENTIAL,
        "incarnation": "00000000000000000000000000000001",
        "operations": ["read", "list"],
        "org_name": "Demo Org",
        "plan_tier_observed_at_ms": null,
        "provider": "mcp",
        "provider_ids": [],
        "record_version": 1,
        "refresh_adapter": "mcp",
        "resource": URL,
        "serves": [],
        "state": "active",
        "type": "oauth"
    });
    let tool = |name: &str, title: &str, annotations: Value| {
        json!({
            "name": name,
            "title": title,
            "description": format!("{title} in the demo service"),
            "inputSchema": {"type":"object","properties":{}},
            "annotations": annotations,
        })
    };
    (
        listing(vec![]),
        listing(vec![signed_in]),
        json!({"tools":[
            tool("search_notes", "Search notes", json!({"readOnlyHint":true})),
            tool("create_note", "Create a note", json!({"readOnlyHint":false})),
        ]}),
    )
}

fn discovered(tools_list: &Value) -> Vec<DiscoveredAction> {
    tools_list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| DiscoveredAction {
            name: tool["name"].as_str().unwrap().into(),
            title: tool["title"].as_str().map(Into::into),
            description: tool["description"].as_str().map(Into::into),
            input_schema: tool["inputSchema"].clone(),
            annotations: tool["annotations"].as_object().cloned(),
            output_schema: None,
        })
        .collect()
}

fn row(overview: &Value) -> &Value {
    let rows = overview["connections"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{overview}");
    assert_eq!(rows[0]["connection_id"], CONNECTION, "{overview}");
    &rows[0]
}

/// After a store change: the watch frame, a fresh overview whose digest it
/// must carry, and the `connections.tools` reply read just after it.
async fn step(rig: &mut Rig, watch: u64, previous: &Value) -> (Value, Value, Value) {
    let frame = rig.frame(watch).await;
    assert_eq!(frame.header.ty, FrameType::StreamData, "{}", body(&frame));
    let overview = rig.call(OVERVIEW, json!({})).await;
    assert_eq!(
        overview.header.ty,
        FrameType::Response,
        "{}",
        body(&overview)
    );
    let digest = &body(&overview)["digest"];
    assert_eq!(body(&frame), json!({"digest":digest}));
    assert_ne!(digest, previous, "each change must move the digest");
    let params = json!({"connection_id":CONNECTION});
    let tools = rig.call(TOOLS, params.clone()).await;
    assert_eq!(tools.header.ty, FrameType::Response, "{}", body(&tools));
    (
        sample_frame(&frame),
        sample_frame(&overview),
        json!({"request":{"method":TOOLS,"params":params},"reply":sample_frame(&tools)}),
    )
}

/// Drive the real handlers with `before` (the vault listing while the plugin
/// waits for sign-in), `signed_in` (the listing once it has an `mcp` row for
/// the plugin's exact address) and `tools_list` (what discovery stores), and
/// return the recording.
async fn record(before: Value, signed_in: Value, tools_list: Value) -> Value {
    let mut rig = Rig::new();
    install(rig.state.store(), "1.0.0", URL);
    // One reconcile instance across both listings, as the daemon keeps one.
    let mut vault = Reconcile::default();
    vault
        .reconcile(&rig.state, Some(&ListedVault(before.clone())))
        .unwrap();

    rig.bind(Some("alfonso-desktop")).await;
    let overview_params = json!({});
    let overview = rig.call(OVERVIEW, overview_params.clone()).await;
    assert_eq!(
        overview.header.ty,
        FrameType::Response,
        "{}",
        body(&overview)
    );
    let waiting = body(&overview);
    let plugin = row(&waiting);
    assert_eq!(plugin["plugin"], PACKAGE);
    assert_eq!(plugin["url"], URL);
    assert_eq!(plugin["state"], "auth_required");
    assert!(plugin["credential"].is_null(), "{plugin}");
    let watch_params = json!({"digest":waiting["digest"]});
    let watch = rig
        .request(17, 3, json!({"method":WATCH,"params":watch_params}))
        .await;

    vault
        .reconcile(&rig.state, Some(&ListedVault(signed_in.clone())))
        .unwrap();
    let (bound_frame, bound_overview, bound_tools) =
        step(&mut rig, watch, &waiting["digest"]).await;
    let bound = row(&bound_overview["body"]);
    assert_eq!(bound["state"], "active");
    assert_eq!(bound["credential"], CREDENTIAL);
    assert!(bound.get("tools").is_none());
    assert_eq!(
        bound_tools["reply"]["body"],
        json!({"listing":"pending","tools":[]})
    );

    rig.state
        .runtime
        .reconciler
        .reconcile(
            OWNER,
            &McpConnection::new(CONNECTION, URL),
            &manifest(URL).manifest,
            &discovered(&tools_list),
        )
        .unwrap();
    let (listed_frame, listed_overview, listed_tools) =
        step(&mut rig, watch, &bound_overview["body"]["digest"]).await;
    assert_eq!(row(&listed_overview["body"])["state"], "active");
    assert_eq!(listed_tools["reply"]["body"]["listing"], "listed");
    let listed = listed_tools["reply"]["body"]["tools"].as_array().unwrap();
    let mut names: Vec<_> = listed.iter().map(|tool| &tool["name"]).collect();
    names.sort_by_key(|name| name.as_str());
    assert_eq!(names, [&json!("create_note"), &json!("search_notes")]);

    // No further frame is queued: the next frame on the watch is its end.
    let end = rig.cancel(watch).await;
    assert_eq!(end.header.ty, FrameType::StreamEnd);

    json!({
        "setup": {"credential.list_scoped": before},
        "overview": {
            "request": {"method":OVERVIEW,"params":overview_params},
            "reply": sample_frame(&overview),
        },
        "watch": {"method":WATCH,"params":watch_params},
        "steps": [
            {
                "change": "vault_sign_in",
                "credential.list_scoped": signed_in,
                "frame": bound_frame,
                "overview": bound_overview,
                "tools": bound_tools,
            },
            {
                "change": "discovery",
                "tools/list": tools_list,
                "frame": listed_frame,
                "overview": listed_overview,
                "tools": listed_tools,
            },
        ],
    })
}

async fn signed_in_rig(mut rig: Rig) -> Rig {
    install(rig.state.store(), "1.0.0", URL);
    Reconcile::default()
        .reconcile(&rig.state, Some(&ListedVault(inputs().1)))
        .unwrap();
    rig.bind(Some("alfonso-desktop")).await;
    rig
}

fn accept_listing(rig: &Rig, tools: &[DiscoveredAction]) {
    rig.state
        .runtime
        .reconciler
        .reconcile(
            OWNER,
            &McpConnection::new(CONNECTION, URL),
            &manifest(URL).manifest,
            tools,
        )
        .unwrap();
}

async fn fail_listing(rig: &Rig) {
    crate::test_support::assert_loopback_is_not_proxied();
    let state = rig.state.clone();
    tokio::task::spawn_blocking(move || {
        // A closed local port fails discovery without contacting the fixture URL.
        let error = state
            .runtime
            .reconciler
            .refresh(
                OWNER,
                &McpConnection::new(CONNECTION, "http://127.0.0.1:1/mcp"),
                &manifest(URL).manifest,
                &plexus_core::ResolvedCredential::new(b"fixture".to_vec(), None, 1),
            )
            .unwrap_err();
        assert!(
            matches!(error, plexus_core::catalog::CatalogError::Transport(_)),
            "{error}"
        );
    })
    .await
    .unwrap();
}

async fn read_tools(rig: &mut Rig) -> Value {
    let params = json!({"connection_id":CONNECTION});
    let reply = rig.call(TOOLS, params.clone()).await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    json!({"request":{"method":TOOLS,"params":params},"reply":sample_frame(&reply)})
}

/// Linear's own case: the service behind a catalog plugin replaced its whole
/// list, 81 tools gone and 135 new, and every new one is usable at once.
async fn capture_replaced_list() -> Value {
    let read = |name: String| DiscoveredAction {
        name,
        title: None,
        description: None,
        input_schema: json!({"type":"object"}),
        annotations: json!({"readOnlyHint":true}).as_object().cloned(),
        output_schema: None,
    };
    let mut rig = signed_in_rig(Rig::new()).await;
    accept_listing(
        &rig,
        &(0..81)
            .map(|n| read(format!("old_{n:03}")))
            .collect::<Vec<_>>(),
    );
    let before = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(row(&before)["tools"], json!({"usable":81,"held":0}));
    let watch = rig
        .request(
            17,
            3,
            json!({"method":WATCH,"params":{"digest":before["digest"]}}),
        )
        .await;
    accept_listing(
        &rig,
        &(0..135)
            .map(|n| read(format!("new_{n:03}")))
            .collect::<Vec<_>>(),
    );
    step(&mut rig, watch, &before["digest"]).await;
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
    rig.state
        .store()
        .date_tool_list_changes_for_test(tools::CHANGED_AT_MS)
        .unwrap();
    let after = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(
        row(&after)["tools"],
        json!({"usable":135,"held":0,"last_change":{
            "at_ms":tools::CHANGED_AT_MS,"added":135,"changed":0,"removed":81}})
    );
    after
}

async fn capture_listing() -> Value {
    let mut rig = signed_in_rig(Rig::new()).await;
    let before = body(&rig.call(OVERVIEW, json!({})).await);
    let pending = read_tools(&mut rig).await;
    assert_eq!(
        pending["reply"]["body"],
        json!({"listing":"pending","tools":[]})
    );
    let watch_request = json!({"method":WATCH,"params":{"digest":before["digest"]}});
    let watch = rig.request(17, 3, watch_request.clone()).await;
    accept_listing(&rig, &[]);
    let (frame, overview, listed) = step(&mut rig, watch, &before["digest"]).await;
    assert_eq!(
        listed["reply"]["body"],
        json!({"listing":"listed","tools":[]})
    );
    let mut without_digest = overview["body"].clone();
    without_digest["digest"] = before["digest"].clone();
    assert_eq!(row(&without_digest)["tools"], json!({"usable":0,"held":0}));
    without_digest["connections"][0]
        .as_object_mut()
        .unwrap()
        .remove("tools");
    assert_eq!(
        without_digest, before,
        "accepting an empty listing adds counts and changes the digest, but nothing else"
    );
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);

    const NEW_URL: &str = "https://mcp.example.test/replacement";
    install(rig.state.store(), "2.0.0", NEW_URL);
    let reset = read_tools(&mut rig).await;
    assert_eq!(
        reset["reply"]["body"],
        json!({"listing":"pending","tools":[]})
    );
    // A response from a request made before the address changed cannot finish the new list.
    assert!(rig
        .state
        .runtime
        .reconciler
        .reconcile(
            OWNER,
            &McpConnection::new(CONNECTION, URL),
            &manifest(URL).manifest,
            &[]
        )
        .is_err());
    assert_eq!(read_tools(&mut rig).await, reset);

    let mut failed_rig = signed_in_rig(Rig::new()).await;
    fail_listing(&failed_rig).await;
    let failed = read_tools(&mut failed_rig).await;
    assert_eq!(
        failed["reply"]["body"],
        json!({"listing":"failed","tools":[]})
    );
    let failed_overview = failed_rig.call(OVERVIEW, json!({})).await;
    assert_eq!(row(&body(&failed_overview))["state"], "degraded");
    assert!(row(&body(&failed_overview)).get("tools").is_none());

    json!({
        "empty_success": {"before":pending,"watch":watch_request,"frame":frame,"overview":overview,"tools":listed},
        "first_failure": {"overview":sample_frame(&failed_overview),"tools":failed},
        "address_change": {"url":NEW_URL,"tools":reset},
    })
}

#[tokio::test]
async fn failed_refresh_and_credential_replacement_keep_the_last_listing() {
    let mut rig = signed_in_rig(Rig::new()).await;
    accept_listing(&rig, &discovered(&inputs().2));
    let listed = read_tools(&mut rig).await;
    assert_eq!(listed["reply"]["body"]["listing"], "listed");
    fail_listing(&rig).await;
    assert_eq!(read_tools(&mut rig).await, listed);
    let mut vault = Reconcile::default();
    vault
        .reconcile(&rig.state, Some(&ListedVault(inputs().0)))
        .unwrap();
    assert_eq!(
        row(&body(&rig.call(OVERVIEW, json!({})).await))["state"],
        "auth_required"
    );
    assert_eq!(read_tools(&mut rig).await, listed);
    let mut replacement = inputs().1;
    replacement["result"]["credentials"][0]["incarnation"] =
        json!("00000000000000000000000000000002");
    vault
        .reconcile(&rig.state, Some(&ListedVault(replacement)))
        .unwrap();
    assert_eq!(
        row(&body(&rig.call(OVERVIEW, json!({})).await))["state"],
        "active"
    );
    assert_eq!(read_tools(&mut rig).await, listed);
}

#[tokio::test]
async fn listing_survives_reopening_the_store_without_tool_rows() {
    let scratch = plexus_core::test_scratch::Scratch::database("empty-tool-listing");
    let descriptor = plexus_core::storage::plexus_store_descriptor(scratch.to_string_lossy());
    let rig = signed_in_rig(Rig::with_store(
        plexus_core::test_scratch::open_store(&descriptor).unwrap(),
    ))
    .await;
    accept_listing(&rig, &[]);
    drop(rig);
    let mut reopened = Rig::with_store(PlexusStore::open(&descriptor).unwrap());
    reopened.bind(Some("alfonso-desktop")).await;
    assert_eq!(
        read_tools(&mut reopened).await["reply"]["body"],
        json!({"listing":"listed","tools":[]})
    );
}

pub(super) async fn capture() -> [(&'static str, Value); 3] {
    let (before, signed_in, tools_list) = inputs();
    [
        (SAMPLE, record(before, signed_in, tools_list).await),
        ("plugin-tools-listing.json", capture_listing().await),
        ("overview-tools-changed.json", capture_replaced_list().await),
    ]
}

/// Replays the pinned recording's own inputs through the handlers, so the
/// file stays what the handlers produce for the inputs it shows.
#[tokio::test]
async fn plugin_sign_in_watch_sample_replays_against_the_handlers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/connections-app-v1")
        .join(SAMPLE);
    let pinned: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let replayed = record(
        pinned["setup"]["credential.list_scoped"].clone(),
        pinned["steps"][0]["credential.list_scoped"].clone(),
        pinned["steps"][1]["tools/list"].clone(),
    )
    .await;
    assert_eq!(replayed, pinned);
}
