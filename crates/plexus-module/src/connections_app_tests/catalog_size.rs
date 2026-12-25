//! What a Fonso's `tool.catalog` lists when the plugins on the computer have
//! more tools than one reply can carry.

use super::added_mcp::{install_signed_for, list_tools};
use super::*;
use crate::call_mode_tests::{bind_route, call_request_frame};
use crate::facade::plugin_tests::routes;
use cortexkit_role_tool_provider::ops::TOOL_CATALOG;

/// May use every plugin.
const MANY: &str = "fonso-with-many";
/// May use every plugin but `docs`.
const FEW: &str = "fonso-with-few";
const SENTENCE: &str = "huge's tools aren't listed, because the plugins you may use have too many \
     tools for one list. Ask the person to turn off a plugin that you don't need.";
const HUGE_TOOLS: usize = 130;

fn schema(bytes: usize) -> Value {
    json!({"type":"object","properties":{
        "query":{"type":"string","description":"x".repeat(bytes)}}})
}

/// Install one plugin with the tools `one` and `two`, each with a schema of
/// about `bytes`.
fn install(rig: &Rig, slug: &str, bytes: usize, fonsos: &[&str]) -> String {
    let (id, manifest) = install_signed_for(rig, slug, fonsos);
    list_tools(
        rig,
        &id,
        &manifest,
        &[("one", schema(bytes)), ("two", schema(bytes))],
    );
    id
}

/// Four plugins that don't fit one reply together. Any three of them do.
fn rig() -> Rig {
    let rig = Rig::new();
    install(&rig, "docs", 550_000, &[MANY]);
    install(&rig, "mail", 600_000, &[MANY, FEW]);
    let (huge, manifest) = install_signed_for(&rig, "huge", &[MANY, FEW]);
    let names: Vec<_> = (0..HUGE_TOOLS).map(|i| format!("tool{i:03}")).collect();
    let tools: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), schema(10_000)))
        .collect();
    list_tools(&rig, &huge, &manifest, &tools);
    // This server once listed a tool that it no longer has.
    let (linear, manifest) = install_signed_for(&rig, "linear", &[MANY, FEW]);
    for tools in [&["one", "old", "two"][..], &["one", "two"]] {
        let tools: Vec<_> = tools.iter().map(|name| (*name, schema(10))).collect();
        list_tools(&rig, &linear, &manifest, &tools);
    }
    rig.state.runtime.plugin_tools.replace(rig.state.store());
    rig
}

fn program(fonso: &str) -> Arc<RouteBindings> {
    routes(CallMode::Codemode, "ephemeral", Some(fonso), false, false)
}

fn flow(fonso: &str) -> Arc<RouteBindings> {
    routes(CallMode::Flow, "head", Some(fonso), true, false)
}

/// The reply as the daemon would get it. It has to be small enough to deliver.
async fn catalog(rig: &Rig, route: &Arc<RouteBindings>, arguments: Value) -> Value {
    let request = json!({"name":TOOL_CATALOG, "arguments":arguments});
    let frame = call_request_frame(&rig.state, route, &request).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let bytes = subc_protocol::HEADER_LEN + frame.body.len();
    assert!(bytes <= subc_protocol::MAX_DELIVERED_FRAME_LEN, "{bytes}");
    serde_json::from_slice(&frame.body).unwrap()
}

/// How many tools of each plugin a reply lists.
fn listed(reply: &Value) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for tool in reply["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        let plugin = name.split('_').next().unwrap();
        if ["docs", "huge", "linear", "mail"].contains(&plugin) {
            *counts.entry(plugin).or_default() += 1;
        }
    }
    counts
}

#[tokio::test]
async fn a_fonso_with_a_few_plugins_gets_all_their_tools() {
    let rig = rig();
    let all = BTreeMap::from([("huge", HUGE_TOOLS), ("linear", 2), ("mail", 2)]);
    let reply = catalog(&rig, &program(FEW), json!({})).await;
    assert_eq!(listed(&reply), all);
    let reply = catalog(&rig, &flow(FEW), json!({"preset":"flow"})).await;
    assert_eq!(listed(&reply), all);
    let tags = ["huge", "linear", "mail"].map(|slug| format!("plugin:cortexkit.{slug}/v1"));
    let head = routes(CallMode::Classic, "head", Some(FEW), false, false);
    let arguments = json!({"preset":"head","params":{"tools":tags}});
    assert_eq!(listed(&catalog(&rig, &head, arguments).await), all);
}

#[tokio::test]
async fn a_reply_that_is_too_big_loses_only_its_biggest_plugin() {
    let rig = rig();
    let rest = BTreeMap::from([("docs", 2), ("linear", 2), ("mail", 2)]);
    let reply = catalog(&rig, &program(MANY), json!({})).await;
    assert_eq!(listed(&reply), rest);
    let digests = catalog(&rig, &program(MANY), json!({"digest_only":true})).await;
    assert_eq!(digests["catalog_digest"], reply["catalog_digest"]);

    let unscoped = Arc::new(RouteBindings::new());
    let basal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let bind = bind_route(&rig.state, &unscoped, basal, None, None).await;
    assert_eq!(bind.header.ty, FrameType::Response);
    for route in [flow(MANY), unscoped] {
        let reply = catalog(&rig, &route, json!({"preset":"flow"})).await;
        assert_eq!(listed(&reply), rest);
    }

    let tags = ["docs", "huge", "linear", "mail"].map(|slug| format!("plugin:cortexkit.{slug}/v1"));
    let head = routes(CallMode::Classic, "head", Some(MANY), false, false);
    let arguments = json!({"preset":"head","params":{"tools":tags}});
    let reply = catalog(&rig, &head, arguments).await;
    assert_eq!(listed(&reply), rest);
    let guides: Vec<_> = reply["capability_guides"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(guides, [&tags[0], &tags[2], &tags[3]]);
}

#[tokio::test]
async fn a_fonso_who_asks_learns_why_a_plugins_tools_are_missing() {
    let rig = rig();
    let asked = json!({"params":{"removed":true}});
    let flow_asked = json!({"preset":"flow","params":{"removed":true}});
    for (route, plain, asked) in [
        (program(MANY), json!({}), &asked),
        (flow(MANY), json!({"preset":"flow"}), &flow_asked),
    ] {
        let plain = catalog(&rig, &route, plain).await;
        assert!(plain.get("removed").is_none());
        let mut reply = catalog(&rig, &route, asked.clone()).await;
        let removed = reply.as_object_mut().unwrap().remove("removed").unwrap();
        assert!(reply == plain, "the reasons change nothing else");

        // The service's own removal comes first, and the list ends at its limit.
        let removed = removed.as_array().unwrap();
        assert_eq!(removed.len(), 128);
        assert_eq!(removed[0]["name"], "linear_old");
        let message = removed[0]["message"].as_str().unwrap();
        assert!(message.starts_with("linear removed this tool on "));
        for (i, row) in removed[1..].iter().enumerate() {
            let name = format!("huge_tool{i:03}");
            assert_eq!(row, &json!({"name":name,"message":SENTENCE}));
        }
    }

    let few = catalog(&rig, &program(FEW), asked).await;
    let removed = few["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 1, "nothing was left out for this Fonso");
    assert_eq!(removed[0]["name"], "linear_old");
}

#[tokio::test]
async fn a_server_too_big_for_any_reply_is_offered_to_nobody() {
    let mut rig = Rig::new();
    install(&rig, "docs", 10, &[MANY, FEW]);
    let huge = install(&rig, "huge", 1_700_000, &[MANY, FEW]);
    rig.state.runtime.plugin_tools.replace(rig.state.store());
    let rest = BTreeMap::from([("docs", 2)]);
    for (route, arguments) in [
        (program(FEW), json!({"params":{"removed":true}})),
        (flow(MANY), json!({"preset":"flow"})),
    ] {
        let reply = catalog(&rig, &route, arguments).await;
        assert_eq!(listed(&reply), rest);
        assert!(reply.get("removed").is_none());
    }

    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call("connections.tools", json!({"connection_id":huge}))
        .await;
    let rows = body(&reply)["tools"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["not_offered"], "too_large", "{row}");
    }
}

/// A Fonso reads the catalog again and again, so the log says once what is
/// missing, also after the plugins' tools were read anew.
#[tokio::test]
async fn a_reply_without_all_plugins_is_logged_once_per_fonso() {
    const TEST: &str =
        "connections_app_tests::catalog_size::a_reply_without_all_plugins_is_logged_once_per_fonso";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = crate::bounded::child_output(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("PLEXUS_LOG_STDERR_CHILD", "1"),
            "left-out plugins log child",
        )
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("omitting the biggest servers"))
            .collect();
        assert_eq!(lines.len(), 2, "{stderr}");
        for (line, fonso) in lines.iter().zip([Some(MANY), None]) {
            assert!(line.contains("WARN"), "{line}");
            assert!(line.contains("connections="), "{line}");
            assert!(line.contains("huge"), "{line}");
            assert!(!line.contains("mail"), "{line}");
            match fonso {
                Some(fonso) => assert!(line.contains(&format!("agent_id={fonso}")), "{line}"),
                None => assert!(!line.contains("agent_id"), "{line}"),
            }
        }
        return;
    }
    crate::test_logging::init_child();
    let rig = rig();
    let unscoped = Arc::new(RouteBindings::new());
    let basal = Principal::Reserved {
        module_id: "basal".into(),
    };
    bind_route(&rig.state, &unscoped, basal, None, None).await;
    for _ in 0..2 {
        catalog(&rig, &program(FEW), json!({})).await;
        catalog(&rig, &program(MANY), json!({})).await;
        catalog(&rig, &flow(MANY), json!({"preset":"flow"})).await;
        catalog(&rig, &unscoped, json!({"preset":"flow"})).await;
        rig.state.runtime.plugin_tools.replace(rig.state.store());
    }
}
