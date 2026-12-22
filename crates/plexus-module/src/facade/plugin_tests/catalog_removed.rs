use super::*;
use crate::call_mode_tests::call_request_frame;
use plexus_core::storage::ToolChoice;

const UPSTREAM: &[u8] =
    include_bytes!("../../../tests/fixtures/tool-catalog-removed-v1/catalog-removed.json");

fn catalog_request(arguments: Value) -> Value {
    json!({"name": TOOL_CATALOG, "arguments": arguments})
}

async fn program(state: &Arc<ModuleState>, agent: &str) -> Arc<RouteBindings> {
    bound(state, "basal", stamp(agent, Some(RUN)), CallMode::Codemode).await
}

fn remove_two(state: &ModuleState) -> ServerInstall {
    let mut install = install_server_tools(state);
    let mut mixed_case = install.discovered[0].clone();
    mixed_case.name = "Old_Search".into();
    install.discovered.push(mixed_case);
    install.rediscover(state);
    let before = install.discovered.clone();
    install.discovered.retain(|tool| tool.name != "edit");
    install.rediscover(state);
    // The edit tool returned once; only its latest removal should be listed.
    install.discovered = before;
    install.rediscover(state);
    for action in ["edit", "Old_Search"] {
        install.discovered.retain(|tool| tool.name != action);
        install.rediscover(state);
    }
    // Both changes have the same timestamp; their recorded order breaks the tie.
    state
        .store()
        .date_tool_list_changes_for_test(977_400_000_000)
        .unwrap();
    install
}

#[tokio::test]
async fn catalog_removed_wire_vectors_match_reply() {
    use std::{collections::BTreeMap, fmt::Write as _, fs, path::Path};

    let (state, _) = mock_module();
    let install = remove_two(&state);
    let route = program(&state, AGENT).await;
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tool-catalog-removed-v1");
    let regenerate =
        std::env::var("PLEXUS_REGENERATE_CATALOG_REMOVED_FIXTURES").as_deref() == Ok("1");
    let check_file = |filename: &str, bytes: &[u8]| {
        let path = directory.join(filename);
        if regenerate {
            fs::write(&path, bytes).unwrap();
        } else {
            assert_eq!(
                bytes,
                fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display())),
                "{} differs from the live vector",
                path.display()
            );
        }
    };
    let mut hashes = BTreeMap::from([(
        "catalog-removed.json".to_owned(),
        plexus_core::jcs::sha256_hex(UPSTREAM),
    )]);
    for (sample, args) in [
        ("removed", json!({"params":{"removed":true}})),
        (
            "omit-removed",
            json!({"params":{"removed":true,"tools":["zeta_Old_Search"],"tools_missing":"omit"}}),
        ),
    ] {
        let request = serde_json::to_vec(&args).unwrap();
        let frame = call_request_frame(&state, &route, &catalog_request(args)).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply: Value = serde_json::from_slice(&frame.body).unwrap();
        if sample == "removed" {
            let day = state
                .store()
                .tool_removal(
                    OWNER,
                    &install.connection,
                    "Old_Search",
                    plexus_core::storage::now_ms(),
                    "localtime",
                )
                .unwrap()
                .unwrap()
                .day;
            let message = format!("Zeta Workspace Search removed this tool on {day}. Read the plugin's current tool list.");
            assert_eq!(
                reply["removed"],
                json!([
                    {"name":"zeta_Old_Search","message":message},
                    {"name":"zeta_edit","message":message},
                ])
            );
        } else {
            assert_eq!(reply["omitted"], json!(["zeta_Old_Search"]));
            assert!(reply.get("removed").is_none());
        }
        for (kind, bytes) in [
            ("request", request.as_slice()),
            ("reply", frame.body.as_ref()),
        ] {
            let filename = format!("{sample}.{kind}.json");
            check_file(&filename, bytes);
            hashes.insert(filename, plexus_core::jcs::sha256_hex(bytes));
        }
    }
    let mut sums = String::new();
    for (name, hash) in hashes {
        writeln!(sums, "{hash}  {name}").unwrap();
    }
    check_file("SHA256SUMS", sums.as_bytes());
}

#[tokio::test]
async fn catalog_removed_validates_requests_and_keeps_catalog_identity() {
    let (state, _) = mock_module();
    remove_two(&state);
    let route = program(&state, AGENT).await;
    let vectors: Value = serde_json::from_slice(UPSTREAM).unwrap();
    let absent = call_request_frame(&state, &route, &catalog_request(json!({"params":{}}))).await;
    assert_eq!(absent.header.ty, FrameType::Response);
    let baseline: Value = serde_json::from_slice(&absent.body).unwrap();
    assert!(baseline.get("removed").is_none());

    for case in vectors["accept"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let args = case["request"].clone();
        match name {
            "absent" | "false" => {
                let frame = call_request_frame(&state, &route, &catalog_request(args)).await;
                assert_eq!(frame.body, absent.body, "{name}");
            }
            "digest only" => {
                let reply = call_request(&state, &route, &catalog_request(args)).await;
                assert_eq!(
                    reply,
                    json!({"generation":baseline["generation"],"catalog_digest":baseline["catalog_digest"]})
                );
            }
            "opted in" => {
                let mut reply = call_request(&state, &route, &catalog_request(args)).await;
                assert_eq!(
                    reply
                        .as_object_mut()
                        .unwrap()
                        .remove("removed")
                        .unwrap()
                        .as_array()
                        .unwrap()
                        .len(),
                    2
                );
                assert_eq!(reply, baseline);
            }
            "no requested names were removed" => {
                let args =
                    json!({"preset":"head","params":{"removed":true,"tools":["web_search"]}});
                let reply = call_request(&state, &route, &catalog_request(args)).await;
                assert_eq!(reply["tools"][0]["name"], "web_search");
                assert!(reply.get("removed").is_none());
            }
            // The grant case is exercised below with a Fonso who lacks access.
            // Explicit tools use ordinary selection, not the program's plugin list.
            "caller has no access to the retired tools"
            | "selected notices use removal order and also appear in omitted"
            | "names match exactly and the tools filter excludes other notices" => {}
            _ => panic!("unhandled vector: {case}"),
        }
    }
    for case in vectors["refuse"].as_array().unwrap() {
        for digest_only in [false, true] {
            let args = json!({"params": case["params"], "digest_only": digest_only});
            let frame = call_request_frame(&state, &route, &catalog_request(args)).await;
            assert_eq!(frame.header.ty, FrameType::Error, "{case}");
            let error: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(error["code"], case["error"]["code"], "{case}");
            assert_eq!(
                error["detail"]["field"], case["error"]["detail"]["field"],
                "{case}"
            );
        }
    }
}

#[tokio::test]
async fn catalog_removed_requires_current_fonso_access() {
    let (state, _) = mock_module();
    remove_two(&state);
    let unpicked = program(&state, "agent-not-picked").await;
    let request = catalog_request(json!({"params":{"removed":true}}));
    let reply = call_request(&state, &unpicked, &request).await;
    assert!(reply.get("removed").is_none(), "{reply}");
    let discovery = bound(
        &state,
        "prefrontal",
        stamp(AGENT, Some(RUN)),
        CallMode::Codemode,
    )
    .await;
    let request = catalog_request(json!({"preset":"head","params":{
        "tools":["plugin:zeta/v1","zeta_Old_Search"],"tools_missing":"omit","removed":true,
    }}));
    let reply = call_request(&state, &discovery, &request).await;
    assert!(reply.get("removed").is_none(), "{reply}");
    assert_eq!(reply["omitted"], json!(["zeta_Old_Search"]));
}

#[tokio::test]
async fn catalog_removed_keeps_reasons_when_the_remaining_tools_are_off() {
    let (state, _) = mock_module();
    let install = remove_two(&state);
    for action in &install.discovered {
        state
            .store()
            .set_server_tool(
                OWNER,
                &install.connection,
                ToolChoice {
                    name: &action.name,
                    off: Some(true),
                    label: None,
                    revision: None,
                },
                "desktop",
            )
            .unwrap()
            .unwrap();
    }
    state.runtime.plugin_tools.replace(state.store());
    let reply = call_request(
        &state,
        &program(&state, AGENT).await,
        &catalog_request(json!({"params":{"removed":true}})),
    )
    .await;
    let tools = reply["tools"].as_array().unwrap();
    assert!(tools
        .iter()
        .all(|tool| !tool["name"].as_str().unwrap().starts_with("zeta_")));
    assert_eq!(reply["removed"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn catalog_removed_keeps_at_most_128_names() {
    let (state, _) = mock_module();
    let mut install = install_server_tools(&state);
    let original = install.discovered.clone();
    for index in 0..129 {
        let mut removed = original[0].clone();
        removed.name = format!("Gone{index:03}");
        install.discovered.push(removed);
    }
    install.rediscover(&state);
    install.discovered = original;
    install.rediscover(&state);
    let reply = call_request(
        &state,
        &program(&state, AGENT).await,
        &catalog_request(json!({"params":{"removed":true}})),
    )
    .await;
    let names: std::collections::BTreeSet<_> = reply["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|notice| notice["name"].as_str().unwrap())
        .collect();
    assert_eq!(reply["removed"].as_array().unwrap().len(), 128);
    assert_eq!(names.len(), 128);
    assert!(names.contains("zeta_Gone000"));
}
