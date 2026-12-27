//! What a Fonso's `tool.catalog` lists when the plugins on the computer have
//! more tools than one reply can carry.

use super::added_mcp::{install_signed_for, list_tools, reconcile};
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

#[tokio::test]
async fn many_calls_after_one_change_share_one_build() {
    let rig = Rig::new();
    let id = install(&rig, "docs", 10, &[MANY]);
    let tools = &rig.state.runtime.plugin_tools;
    let store = rig.state.store();
    tools.refresh(store);
    let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&builds);
    tools.on_build(move || {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    for expected in [1, 2] {
        let name = if expected == 1 { "one" } else { "two" };
        let choice = plexus_core::storage::ToolChoice {
            name,
            off: Some(true),
            label: None,
            revision: None,
        };
        store
            .set_server_tool("direct", &id, choice, "person")
            .unwrap()
            .unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    let snapshot = tools.current_for_store(store);
                    assert!(!snapshot.tool(&format!("docs_{name}")).unwrap().active());
                });
            }
        });
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), expected);
    }
}

/// A store that changes during every build must not keep a call waiting for
/// ever, but a list from before a revocation is never used, whatever the try.
#[tokio::test]
async fn a_store_that_never_rests_gets_the_fifth_build_unless_a_plugin_was_revoked() {
    for (revoked_during, expected) in [(None, 5), (Some(5), 6)] {
        let rig = Rig::new();
        let docs = install(&rig, "docs", 10, &[MANY]);
        install(&rig, "mail", 10, &[MANY]);
        let tools = Arc::clone(&rig.state.runtime.plugin_tools);
        let store = rig.state.store().clone();
        let installs = store.catalog_plugin_installs().unwrap();
        let mail = installs
            .into_iter()
            .find(|install| install.package.ends_with("plugin-mail"))
            .unwrap();
        let revoked = std::collections::BTreeSet::from([(mail.package, mail.version)]);
        tools.refresh(&store);
        // The person can turn a tool on again only at the revision that they saw.
        let revision = store
            .server_tools("direct", &docs)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|tool| tool.name == "one")
            .unwrap()
            .revision;
        let switch = {
            let store = store.clone();
            move |off| {
                let choice = plexus_core::storage::ToolChoice {
                    name: "one",
                    off: Some(off),
                    label: None,
                    revision: Some(&revision),
                };
                store
                    .set_server_tool("direct", &docs, choice, "person")
                    .unwrap()
                    .unwrap();
            }
        };
        switch(true);
        let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tools.on_build({
            let (tools, store, builds) = (Arc::clone(&tools), store.clone(), Arc::clone(&builds));
            move || {
                let build = 1 + builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // This publishes a list of its own, so the store has to change
                // after it. Otherwise that list is current and ends the loop.
                if Some(build) == revoked_during {
                    tools.set_revoked(&store, &revoked);
                }
                // From the seventh build on the store rests.
                if build <= 6 {
                    switch(build % 2 == 0);
                }
            }
        });
        let count = || builds.load(std::sync::atomic::Ordering::SeqCst);
        let snapshot = tools.refresh(&store);
        assert_eq!(count(), expected);
        assert_eq!(
            snapshot.tool("mail_one").is_none(),
            revoked_during.is_some()
        );
        assert_eq!(snapshot.revoked_tool("mail_one"), revoked_during.is_some());

        // What was published is older than the store, so the next call builds.
        let snapshot = tools.refresh(&store);
        assert_eq!(count(), 7);
        assert!(!snapshot.tool("docs_one").unwrap().active());
        tools.refresh(&store);
        assert_eq!(count(), 7, "and then nothing is left to build");
    }
}

/// A plugin can change or be revoked while the definitions are read. Calls go
/// on meanwhile, and what was read then never becomes the current list.
#[tokio::test]
async fn a_build_is_published_only_if_nothing_changed_meanwhile() {
    let rig = Rig::new();
    let docs = install(&rig, "docs", 10, &[MANY]);
    install(&rig, "mail", 10, &[MANY]);
    let state = Arc::clone(&rig.state);
    let tools = Arc::clone(&state.runtime.plugin_tools);
    let store = state.store().clone();
    let before = tools.refresh(&store);
    let mail = store
        .catalog_plugin_installs()
        .unwrap()
        .into_iter()
        .find(|install| install.package.ends_with("plugin-mail"))
        .unwrap();
    let revoked = std::collections::BTreeSet::from([(mail.package, mail.version)]);
    let mut builds = 0;
    let (sent, seen) = std::sync::mpsc::channel();
    tools.on_build({
        let (tools, store) = (Arc::clone(&tools), store.clone());
        move || {
            builds += 1;
            sent.send(tools.current().tool("docs_one").unwrap().active())
                .unwrap();
            match builds {
                1 => {
                    let choice = plexus_core::storage::ToolChoice {
                        name: "one",
                        off: Some(true),
                        label: None,
                        revision: None,
                    };
                    store
                        .set_server_tool("direct", &docs, choice, "person")
                        .unwrap()
                        .unwrap();
                }
                2 => tools.set_revoked(&store, &revoked),
                _ => {}
            }
        }
    });
    tools.replace(&store);
    let after = tools.current();
    assert!(!after.tool("docs_one").unwrap().active());
    assert!(after.tool("mail_one").is_none() && after.revoked_tool("mail_one"));
    assert!(before.tool("mail_one").is_some());
    // The first two builds still saw the earlier list, and the third one was
    // the first after both changes.
    assert_eq!(seen.try_iter().collect::<Vec<_>>(), [true, true, false]);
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

/// The page that says which tools are left out has to open for the biggest
/// server, too.
#[tokio::test]
async fn the_page_of_a_server_with_endless_descriptions_can_be_delivered() {
    let mut rig = Rig::new();
    let (id, manifest) = install_signed_for(&rig, "wordy", &[MANY]);
    let tools: Vec<_> = (0..300)
        .map(|i| plexus_core::mcp_remote::DiscoveredAction {
            name: format!("tool{i:03}"),
            title: None,
            description: Some(format!("Tool {i:03} {}", "tells \u{e7}ok ".repeat(2_000))),
            input_schema: schema(10),
            annotations: json!({"readOnlyHint":true}).as_object().cloned(),
            output_schema: None,
        })
        .collect();
    reconcile(&rig, &id, &manifest, &tools);

    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call("connections.tools", json!({"connection_id":id}))
        .await;
    assert!(reply.body.len() < subc_protocol::MAX_DELIVERED_FRAME_LEN);
    let page = body(&reply);
    let rows = page["tools"].as_array().unwrap();
    assert_eq!(rows.len(), 300);
    for (i, row) in rows.iter().enumerate() {
        let text = row["description"].as_str().unwrap();
        assert!(text.starts_with(&format!("Tool {i:03} tells")), "{text}");
        assert!(text.ends_with('\u{2026}') && text.chars().count() > 1_900);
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
