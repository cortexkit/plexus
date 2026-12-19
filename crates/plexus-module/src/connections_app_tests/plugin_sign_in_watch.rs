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

fn manifest() -> plexus_core::IngestedManifest {
    plexus_core::ingest_value(json!({
        "schema_version":1, "key":KEY, "name":"Demo MCP", "description":"Plugin sign-in watch fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":URL},
        "auth":{"mode":"oauth","oauth":{"profile_id":"mcp"}},
        "credential_bindings":[{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}],
        "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "tools":"from_server", "actions_baseline":[], "defaults":{"ask_first_risk":["write"]},
        "availability":"ga",
    }))
    .unwrap()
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
    let store = rig.state.store().clone();
    store
        .apply_catalog_plugins(
            "v1",
            &[ReviewedPlugin {
                package: PACKAGE.into(),
                version: "1.0.0".into(),
                manifest_sha256: "demo-mcp-manifest".into(),
                archive_sha256: "demo-mcp-archive".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest: manifest(),
            }],
            &Default::default(),
        )
        .unwrap();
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
    assert_eq!(bound_tools["reply"]["body"], json!({"tools":[]}));

    rig.state
        .runtime
        .reconciler
        .reconcile(
            OWNER,
            &McpConnection::new(CONNECTION, URL),
            &manifest().manifest,
            &discovered(&tools_list),
        )
        .unwrap();
    let (listed_frame, listed_overview, listed_tools) =
        step(&mut rig, watch, &bound_overview["body"]["digest"]).await;
    assert_eq!(row(&listed_overview["body"])["state"], "active");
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

pub(super) async fn capture() -> [(&'static str, Value); 1] {
    let (before, signed_in, tools_list) = inputs();
    [(SAMPLE, record(before, signed_in, tools_list).await)]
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
