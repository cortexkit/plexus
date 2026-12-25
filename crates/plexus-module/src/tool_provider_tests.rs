use super::*;
use serde_json::json;

use crate::test_logging as diagnostic_logging;

#[test]
fn catalog_matches_every_advertised_definition() {
    let manifest = manifest::build("plexus");
    let advertised: Vec<_> = manifest
        .provides
        .iter()
        .flat_map(|role| match role {
            ProviderRole::ToolProvider { tools, .. } => tools.iter().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();
    let tools = catalog_tools(&advertised_tools());
    assert_eq!(tools.len(), 12);
    assert_eq!(tools.len(), advertised.len());
    for (tool, definition) in tools.iter().zip(advertised) {
        assert_eq!(tool.name, definition.name);
        assert_eq!(tool.description, definition.description);
        assert_eq!(tool.input_schema, definition.schema);
        assert_eq!(
            tool.schema_digest,
            schema_digest(&definition.schema).unwrap()
        );
        cortexkit_role_tool_provider::catalog::check_flat_schema(&tool.input_schema).unwrap();
    }
    assert!(tools.iter().all(|tool| !tool.name.contains('.')));
}

#[test]
fn catalog_schemas_portable() {
    use std::collections::BTreeSet;

    // No single preset serves every tool. Lint the complete definitions before
    // preset selection so tools omitted from the presets are checked too.
    let definitions = advertised_tools();
    let tools = catalog_tools(&definitions);
    let declared: BTreeSet<_> = definitions.iter().map(|tool| tool.name.as_str()).collect();
    let linted: BTreeSet<_> = tools.iter().map(|tool| tool.name.as_str()).collect();
    assert!(
        !declared.is_empty(),
        "the declared tool list must not be empty"
    );
    assert_eq!(
        linted, declared,
        "lint every declared tool, not a filtered subset"
    );
    assert_eq!(tools.len(), linted.len(), "tool names must be unique");

    let findings: Vec<_> = tools
        .iter()
        .flat_map(|tool| {
            cortexkit_role_tool_provider::lint_input_schema(&tool.input_schema)
                .into_iter()
                .map(move |lint| format!("{} input_schema {lint}", tool.name))
        })
        .collect();
    assert!(findings.is_empty(), "{}", findings.join("; "));
}

#[test]
fn only_search_tools_opt_into_tool_result_v1() {
    for tool in catalog_tools(&advertised_tools()) {
        let expected = if matches!(tool.name.as_str(), "web_search" | "github_code_search") {
            Some(cortexkit_role_tool_provider::result::ResultFormat::ToolResultV1)
        } else {
            None
        };
        assert_eq!(
            tool.result_format, expected,
            "result format for {}",
            tool.name
        );
        // Pin the wire name too: model-facing clients render content parts
        // only when a tool's catalog entry says exactly `tool-result/v1`, and
        // show any other value, including the retired `content/v1`, as plain
        // JSON.
        if expected.is_some() {
            assert_eq!(
                serde_json::to_value(&tool.result_format).unwrap(),
                "tool-result/v1",
                "search tools must declare tool-result/v1: {}",
                tool.name
            );
        }
        assert_eq!(tool.semantics, if expected.is_some() { 2 } else { 1 });
    }
}

/// A running chat fetches a newer definition by itself only for a tool whose
/// catalog entry has a version, so both search tools need one wherever a chat
/// or a program can read them. No chat keeps any other tool.
#[test]
fn only_search_tools_declare_a_version_wherever_the_catalog_serves_them() {
    let plugin_tool = "zeta_read";
    let definition = CatalogTool::new(plugin_tool, "Read", 1, json!({"type":"object"}))
        .with_modes(vec![CallMode::Codemode]);
    let plugins = PluginSnapshot {
        tools: BTreeMap::from([(
            plugin_tool.to_owned(),
            PluginTool {
                flow: Some(flow_row(&definition, "Read Zeta")),
                definition,
                connection: "zeta".to_owned(),
                action: "read".to_owned(),
                advertised: true,
                learning: AnswerLearning::Off,
                hidden: None,
            },
        )]),
        ..PluginSnapshot::default()
    };
    let granted = |_: &str| true;
    let search = [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL];
    for (arguments, reader, expected) in [
        (
            json!({"preset":"head"}),
            CatalogReader::Default,
            &search[..],
        ),
        (
            json!({"preset":"worker"}),
            CatalogReader::Default,
            &search[..],
        ),
        (
            json!({"preset":"reader"}),
            CatalogReader::Default,
            &search[1..],
        ),
        (
            json!({"preset":"flow"}),
            CatalogReader::FonsoFlow(&granted),
            &search[..],
        ),
        (json!({}), CatalogReader::Display, &search[..]),
        (json!({}), CatalogReader::CodeProgram(&granted), &search[..]),
    ] {
        let wire =
            catalog_reply(arguments.as_object().unwrap(), &plugins, reader, None, None).unwrap();
        let versioned: Vec<_> = wire["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|tool| tool.get("version").is_some())
            .map(|tool| {
                assert_eq!(tool["version"], SEARCH_TOOL_VERSION.to_string());
                assert_eq!(tool["semantics"], 2, "older readers still pin semantics");
                tool["name"].as_str().unwrap()
            })
            .collect();
        assert_eq!(versioned, expected, "{arguments}");
    }
    let versioned: Vec<_> = catalog_tools(&advertised_tools())
        .into_iter()
        .filter(|tool| tool.version.is_some())
        .map(|tool| tool.name)
        .collect();
    assert_eq!(versioned, search);
}

#[test]
fn a_changed_search_definition_needs_a_higher_version() {
    let mut tools: Vec<_> = catalog_tools(&advertised_tools())
        .into_iter()
        .filter(|tool| matches!(tool.name.as_str(), WEB_SEARCH_TOOL | CODE_SEARCH_TOOL))
        .collect();
    assert_eq!(tools.len(), 2);
    for tool in &mut tools {
        tool.version = None;
    }
    let digest = generation(&tools);
    assert!(
        digest == SEARCH_TOOL_DEFINITIONS,
        "\nWhat the catalog says about `web_search` or `github_code_search` has changed. \
         Running chats only fetch it if the version is higher than {SEARCH_TOOL_VERSION}.\n\
         1. Raise SEARCH_TOOL_VERSION in tool_provider.rs, unless you already did for this change:\n\
         \x20  - the middle number for a changed text, a new optional argument, or a removed \
         argument or value;\n\
         \x20  - the first number if a remaining argument means or accepts something else \
         (another name or type, now required), or if you aren't sure. Every search from a \
         running chat is then refused;\n\
         \x20  - the last number if neither a caller nor a model sees the change.\n\
         2. Then set SEARCH_TOOL_DEFINITIONS below it to:\n   \"{digest}\"\n"
    );
}

/// A chat that started before the search tools had a version keeps sending the
/// unversioned pin. Its searches are treated like those of a chat with the
/// version that definition became.
#[test]
fn shipped_unversioned_search_pins_count_as_current() {
    let web = crate::tool_display::WEB_SEARCH_PIN;
    let code = crate::tool_display::CODE_SEARCH_PIN;
    assert_eq!(search_pin(WEB_SEARCH_TOOL, Some(web)), SearchPin::Current);
    assert_eq!(search_pin(CODE_SEARCH_TOOL, Some(code)), SearchPin::Current);
    for served in &facade_catalog().0 {
        let pin = served.schema_pin().encode().unwrap();
        let expected = if crate::tool_display::has_search_view(&served.name) {
            assert!(pin.starts_with("tp2:"), "{pin}");
            SearchPin::Current
        } else {
            SearchPin::Unknown
        };
        assert_eq!(search_pin(&served.name, Some(&pin)), expected, "{pin}");
    }

    let never_shipped = format!("tp1:web_search:{}:2", "a".repeat(64));
    let other_semantics = web.replace(":2", ":1");
    let not_canonical = format!("{web} ");
    for (tool, pin) in [
        (WEB_SEARCH_TOOL, None),
        (WEB_SEARCH_TOOL, Some(code)),
        (CODE_SEARCH_TOOL, Some(web)),
        (WEB_SEARCH_TOOL, Some(never_shipped.as_str())),
        (WEB_SEARCH_TOOL, Some(other_semantics.as_str())),
        (WEB_SEARCH_TOOL, Some(not_canonical.as_str())),
        (WEB_SEARCH_TOOL, Some("")),
    ] {
        assert_eq!(search_pin(tool, pin), SearchPin::Unknown, "{tool} {pin:?}");
    }
}

#[test]
fn catalog_modes_match_every_tool_contract() {
    for tool in &catalog_tools(&advertised_tools()) {
        check_modes(tool).unwrap();
        assert_eq!(
            serves_call_mode(tool, &CallMode::Classic),
            tool.name != manifest::GITHUB_WATCH_TOOL
        );
        assert_eq!(
            serves_call_mode(tool, &CallMode::Codemode),
            matches!(
                tool.name.as_str(),
                "web_search" | "github_code_search" | "github_read" | "events_get" | "catalog"
            ),
            "catalog codemode promise must match the tool contract: {}",
            tool.name
        );
        assert_eq!(
            serves_call_mode(tool, &CallMode::Flow),
            !matches!(tool.name.as_str(), "connections" | "requests" | "events")
        );
        assert!(!serves_call_mode(tool, &CallMode::Unknown("future".into())));
    }
}

/// The served catalog marks only github_react and github_watch as
/// non-emitting, and the served digest covers the declarations.
#[test]
fn catalog_emits_events_is_false_on_github_react_and_github_watch_only() {
    let all_tools = wire_tools(&catalog_tools(&advertised_tools()));
    let tools = all_tools.as_array().unwrap();
    assert_eq!(tools.len(), 12);
    for tool in tools {
        let expected = match tool["name"].as_str().unwrap() {
            "github_react" | "github_watch" => Some(json!(false)),
            _ => None,
        };
        assert_eq!(
            tool.get("emits_events"),
            expected.as_ref(),
            "{}",
            tool["name"]
        );
    }
    let wire = reply(
        ops::TOOL_CATALOG,
        json!({"preset": "flow"}).as_object().unwrap(),
    )
    .unwrap();
    assert_eq!(wire["tools"][4]["emits_events"], false);
    assert_eq!(wire["tools"][5]["emits_events"], false);
    let mut content = wire.clone();
    content.as_object_mut().unwrap().remove("catalog_digest");
    assert_eq!(
        wire["catalog_digest"],
        plexus_core::jcs_sha256(&content).unwrap(),
        "the catalog digest must cover the served emits_events member"
    );
}

#[test]
fn catalog_capability_table_matches_every_advertised_tool() {
    let expected: &[(&str, &[&str])] = &[
        ("connections", &["plexus:connections/v1"]),
        ("catalog", &["plexus:catalog.read/v1"]),
        ("invoke", &["plexus:connector.invoke/v1"]),
        ("requests", &["plexus:approval.requests/v1"]),
        ("github", &["plexus:github.facade/v1"]),
        ("github_read", &["github.read/v1", "plexus:github.read/v1"]),
        ("github_react", &["plexus:github.react/v1"]),
        ("github_watch", &["plexus:github.watch/v1"]),
        ("events_get", &["plexus:events.get/v1"]),
        ("events", &["plexus:events/v1"]),
        ("web_search", &["plexus:web.search/v1", "web.search/v1"]),
        (
            "github_code_search",
            &["code.search.public/v1", "plexus:code.search/v1"],
        ),
    ];
    assert_eq!(
        TOOL_CAPABILITIES, expected,
        "capability table must name truthful tags"
    );
    let tools = catalog_tools(&advertised_tools());
    assert_eq!(tools.len(), expected.len());
    for tool in &tools {
        let (_, tags) = expected
            .iter()
            .find(|(name, _)| *name == tool.name)
            .unwrap();
        assert_eq!(
            tool.capabilities, *tags,
            "wrong capability tags for {}",
            tool.name
        );
        assert!(tool.capabilities.windows(2).all(|pair| pair[0] < pair[1]));
        for tag in &tool.capabilities {
            assert!(tag.is_ascii());
            cortexkit_role_tool_provider::check_capability_tag(tag).unwrap();
        }
    }
    for (name, _) in TOOL_CAPABILITIES {
        assert_eq!(
            tools.iter().filter(|tool| tool.name == *name).count(),
            1,
            "capability table must name each advertised tool exactly once"
        );
    }
}

fn fetch(
    params: Value,
    composition: Option<Value>,
    preset: Option<&str>,
) -> Result<CatalogAnswer, ErrorBody> {
    let mut arguments = json!({"params": params});
    if let Some(composition) = composition {
        arguments["composition"] = composition;
    }
    if let Some(preset) = preset {
        arguments["preset"] = json!(preset);
    }
    reply(ops::TOOL_CATALOG, arguments.as_object().unwrap())
        .map(|wire| serde_json::from_value(wire).unwrap())
}

fn names(answer: &CatalogAnswer) -> Vec<&str> {
    answer.tools.iter().map(|tool| tool.name.as_str()).collect()
}

#[tokio::test]
async fn tool_catalog_route_ignores_capabilities_without_a_preset() {
    use subc_protocol::{FrameType, Principal};

    for capabilities in [
        json!(["code.search.public/v1", "web.search/v1"]),
        json!(["plexus:unserved/v1"]),
        json!(["web.search/v1", "code.search.public/v1"]),
        json!(["web.search/v1", "web.search/v1"]),
        json!([4]),
        json!("web.search/v1"),
        json!(null),
        json!([]),
    ] {
        let frame = send_metadata(
            Principal::Reserved {
                module_id: "prefrontal".to_owned(),
            },
            ops::TOOL_CATALOG,
            json!({"params": {"capabilities": capabilities}}),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response, "{capabilities}");
        let answer: CatalogAnswer = serde_json::from_slice(&frame.body).unwrap();
        assert!(answer.tools.is_empty(), "{capabilities}");
        assert_eq!(answer.presets, ["head", "worker", "reader", "flow"]);
    }
}

#[tokio::test]
async fn tool_catalog_route_uses_preset_despite_capabilities() {
    use subc_protocol::{FrameType, Principal};

    let expected = send_metadata(
        Principal::Direct,
        ops::TOOL_CATALOG,
        json!({"preset": "reader"}),
    )
    .await;
    assert_eq!(expected.header.ty, FrameType::Response);
    let answer: CatalogAnswer = serde_json::from_slice(&expected.body).unwrap();
    assert_eq!(names(&answer), ["github_code_search"]);

    for capabilities in [json!(["web.search/v1"]), json!([]), json!(false)] {
        let frame = send_metadata(
            Principal::Direct,
            ops::TOOL_CATALOG,
            json!({"preset": "reader", "params": {"capabilities": capabilities}}),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response, "{capabilities}");
        assert_eq!(frame.body, expected.body, "{capabilities}");
    }
}

#[tokio::test]
async fn catalog_declares_only_call_key_for_presets_and_selectors() {
    use subc_protocol::{FrameType, Principal};

    for arguments in [
        json!({"preset": "head"}),
        json!({"preset": "worker"}),
        json!({"preset": "reader"}),
        json!({"preset": "flow"}),
        json!({"preset": "head", "params": {"tools": [WEB_SEARCH_TOOL]}}),
        json!({"preset": "head", "params": {"tools": [WEB_SEARCH_TOOL], "direct": []}}),
        json!({"params": {"tools": ["plugin:missing/v1"]}}),
        json!({"params": {"tools": ["plugin:missing/v1"], "direct": []}}),
    ] {
        let frame = send_metadata(Principal::Direct, ops::TOOL_CATALOG, arguments.clone()).await;
        assert_eq!(frame.header.ty, FrameType::Response, "{arguments}");
        let answer: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            answer["capabilities"],
            json!({"call_key": true}),
            "{arguments}"
        );
    }

    let frame = send_metadata(Principal::Direct, ops::TOOL_CATALOG, json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let answer: Value = serde_json::from_slice(&frame.body).unwrap();
    assert!(answer.get("capabilities").is_none());
}

#[tokio::test]
async fn role_describe_route_retains_tool_tags_and_advertises_selection() {
    use subc_protocol::{FrameType, Principal};

    let frame = send_metadata(Principal::Direct, ops::ROLE_DESCRIBE, json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["tool_capabilities"], json!(tool_capability_union()));
    assert_eq!(
        body["capabilities"],
        json!([
            "plexus:github.read.bulk/v1",
            "plexus:github.bindings-authority/v1",
            "tool-catalog-tools/v1",
            "tool-catalog-tools-omit/v1",
            "tool-catalog-removed/v1",
            "tool-catalog-direct/v1",
            cortexkit_role_tool_provider::TOOL_VIEWS_CAPABILITY,
            "plexus:github.action-digest/v1"
        ])
    );
    cortexkit_role_tool_provider::describe::check_describe(&body).unwrap();
}

#[tokio::test]
async fn tool_display_views_serve_every_search_schema_pin() {
    use cortexkit_role_tool_provider::views::{ViewEntry, ViewsReply, ViewsRequest};

    let unversioned = [
        crate::tool_display::WEB_SEARCH_PIN,
        crate::tool_display::CODE_SEARCH_PIN,
    ];
    // The catalog names the same two definitions by major version. Both forms
    // must find their view.
    let versioned = [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL].map(|name| {
        let tools = &facade_catalog().0;
        let served = tools.iter().find(|tool| tool.name == name).unwrap();
        served.schema_pin().encode().unwrap()
    });
    assert_eq!(
        versioned,
        unversioned.map(|pin| pin.replace("tp1:", "tp2:").replace(":2", ":1"))
    );
    let pins: Vec<String> = unversioned
        .map(str::to_owned)
        .into_iter()
        .chain(versioned)
        .collect();
    let request = ViewsRequest::new(pins.clone());
    let frame = send_metadata(
        subc_protocol::Principal::Direct,
        ops::TOOL_VIEWS,
        serde_json::to_value(&request).unwrap(),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        subc_protocol::FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let answer: ViewsReply = serde_json::from_slice(&frame.body).unwrap();
    let wire: Value = serde_json::from_slice(&frame.body).unwrap();
    answer.validate_writer_for(&request).unwrap();
    assert_eq!(answer.views.len(), pins.len());
    let tools = [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL].into_iter().cycle();
    for (tool, pin) in tools.zip(pins) {
        let ViewEntry::Manifest(view) = &answer.views[&pin] else {
            panic!("{tool} must have a view");
        };
        assert_eq!(view.template, json!({}));
        assert!(view.reads.is_empty());
        assert_eq!(view.record_schema.name, format!("plexus.{tool}"));
        assert_eq!(view.record_schema.revision, 2);
        let (verb, now) = if tool == WEB_SEARCH_TOOL {
            ("Searched the web", "Searching the web")
        } else {
            ("Searched code", "Searching code")
        };
        assert_eq!(
            wire["views"][&pin]["summary"],
            json!([{"verb":verb, "now":now, "kind":"read", "what":{"field":"query"}}]),
            "{tool} summary words"
        );
        assert_eq!(view.template_revision, 2);
        view.summary
            .as_ref()
            .expect("search view carries a summary")
            .validate_for(&view.record_schema)
            .unwrap();
        assert!(view.record_schema.completion_fields.is_empty());
        assert!(view.check_pin(&pin).unwrap());
        let fields = serde_json::to_value(&view.record_schema.fields).unwrap();
        let count = if tool == WEB_SEARCH_TOOL {
            "results"
        } else {
            "matches"
        };
        assert_eq!(fields[count], "integer");
        assert_eq!(fields["refusal"], "code");
        assert_eq!(fields["retryable"], "boolean");
        assert_eq!(fields.get("provider").is_some(), tool == WEB_SEARCH_TOOL);
        assert_eq!(fields["query"], "label");
    }
}

#[tokio::test]
async fn tool_display_view_sample_matches_the_provider_route() {
    let request = cortexkit_role_tool_provider::views::ViewsRequest::new(vec![
        crate::tool_display::WEB_SEARCH_PIN.to_owned(),
        "tp1:github_code_search:3679ba1a9176b57ac0b1d211c5c63a63f49cc87eec690a690d8777328c244a7f:2"
            .to_owned(),
    ]);
    let frame = send_metadata(
        subc_protocol::Principal::Direct,
        ops::TOOL_VIEWS,
        serde_json::to_value(request).unwrap(),
    )
    .await;
    assert_eq!(frame.header.ty, subc_protocol::FrameType::Response);
    crate::tool_display::test_support::check_live_bytes("views.reply.json", &frame.body);
}

#[tokio::test]
async fn tool_display_catalog_sample_matches_chat_views_request() {
    use subc_protocol::{FrameType, Principal};

    let request = json!({"name": ops::TOOL_CATALOG, "arguments": {}});
    let chat_views = Principal::Reserved {
        module_id: "occipital".into(),
    };
    let frame = send_request(chat_views.clone(), request.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let answer: CatalogAnswer = serde_json::from_slice(&frame.body)
        .expect("Chat Views must receive the bare catalog answer, including generation");
    assert!(!answer.generation.is_empty());
    assert_eq!(json!(answer.capabilities), json!({"call_key": true}));
    assert_eq!(names(&answer), [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL]);
    let worker = send_metadata(
        Principal::Direct,
        ops::TOOL_CATALOG,
        json!({"preset":"worker"}),
    )
    .await;
    let worker: CatalogAnswer = serde_json::from_slice(&worker.body).unwrap();
    assert_eq!(
        answer.tools, worker.tools,
        "catalog uses the currently served search definitions"
    );
    let digest_only =
        send_metadata(chat_views, ops::TOOL_CATALOG, json!({"digest_only":true})).await;
    assert_eq!(digest_only.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&digest_only.body).unwrap(),
        json!({"generation":answer.generation, "catalog_digest":answer.catalog_digest})
    );

    crate::tool_display::test_support::check_live_bytes(
        "catalog.request.json",
        &serde_json::to_vec(&request).unwrap(),
    );
    crate::tool_display::test_support::check_live_bytes("catalog.reply.json", &frame.body);

    let other = send_request(
        Principal::Reserved {
            module_id: "broca".into(),
        },
        request.clone(),
    )
    .await;
    assert_eq!(other.header.ty, FrameType::Response);
    assert_eq!(
        other.body,
        include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/presets/no-preset.reply.json")
    );
}

#[test]
fn catalog_plan_without_a_preset_answers_no_tools() {
    let answer = fetch(json!({}), Some(json!({"providers": "opaque"})), None).unwrap();
    assert!(answer.tools.is_empty());
    assert_eq!(answer.presets, ["head", "worker", "reader", "flow"]);
    cortexkit_role_tool_provider::catalog::check_presets(&answer, None).unwrap();
}

#[test]
fn catalog_search_presets_return_only_search_tools() {
    for preset in ["head", "worker"] {
        let answer = fetch(json!({}), None, Some(preset)).unwrap();
        assert_eq!(
            names(&answer),
            [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL],
            "{preset}"
        );
        cortexkit_role_tool_provider::catalog::check_presets(&answer, Some(preset)).unwrap();
    }
    // Read-only lanes get code search alone.
    let answer = fetch(json!({}), None, Some("reader")).unwrap();
    assert_eq!(names(&answer), [CODE_SEARCH_TOOL]);
    cortexkit_role_tool_provider::catalog::check_presets(&answer, Some("reader")).unwrap();
}

#[test]
fn catalog_selection_preserves_provider_order_and_entries() {
    let get = |params| {
        let arguments = json!({"preset": "head", "params": params});
        reply(ops::TOOL_CATALOG, arguments.as_object().unwrap()).unwrap()
    };
    let full = get(json!({}));
    let both = json!([CODE_SEARCH_TOOL, WEB_SEARCH_TOOL]);
    let tools = get(json!({"tools": both, "capabilities": false}));
    let direct_both = get(json!({"tools": both, "direct": both}));
    let direct_web = get(json!({"tools": both, "direct": [WEB_SEARCH_TOOL]}));
    let only_web = get(json!({"tools": [WEB_SEARCH_TOOL]}));
    let empty = get(json!({"tools": both, "direct": []}));

    assert_eq!(tools["tools"], full["tools"]);
    assert_eq!(direct_both, tools);
    assert_eq!(direct_web["tools"], json!([full["tools"][0]]));
    assert_eq!(direct_web, only_web);
    assert_eq!(empty["tools"], json!([]));
    assert_ne!(empty["catalog_digest"], full["catalog_digest"]);
}

#[test]
fn catalog_selection_refuses_first_bad_element_and_cannot_widen_preset() {
    for (preset, params, field) in [
        (Some("head"), json!({"tools": "web_search"}), "params.tools"),
        (Some("head"), json!({"tools": []}), "params.tools"),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL, 1]}),
            "params.tools[1]",
        ),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL, ""]}),
            "params.tools[1]",
        ),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL, WEB_SEARCH_TOOL]}),
            "params.tools[1]",
        ),
        (
            Some("head"),
            json!({"tools": ["invoke", 1]}),
            "params.tools[0]",
        ),
        (
            Some("worker"),
            json!({"tools": ["github_react"], "direct": []}),
            "params.tools[0]",
        ),
        (
            Some("reader"),
            json!({"tools": [CODE_SEARCH_TOOL, WEB_SEARCH_TOOL]}),
            "params.tools[1]",
        ),
        (
            None,
            json!({"tools": [CODE_SEARCH_TOOL]}),
            "params.tools[0]",
        ),
        (Some("head"), json!({"direct": []}), "params.direct"),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL], "direct": WEB_SEARCH_TOOL}),
            "params.direct",
        ),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL], "direct": [WEB_SEARCH_TOOL, 1]}),
            "params.direct[1]",
        ),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL], "direct": [WEB_SEARCH_TOOL, ""]}),
            "params.direct[1]",
        ),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL], "direct": [WEB_SEARCH_TOOL, WEB_SEARCH_TOOL]}),
            "params.direct[1]",
        ),
        (
            Some("head"),
            json!({"tools": [WEB_SEARCH_TOOL], "direct": [CODE_SEARCH_TOOL, 1]}),
            "params.direct[0]",
        ),
    ] {
        let refusal = fetch(params.clone(), None, preset).unwrap_err();
        assert_eq!(refusal.code, "invalid_request", "{params}");
        assert_eq!(refusal.detail.unwrap()["field"], field, "{params}");
    }
}

#[test]
fn catalog_selection_guides_only_cover_answered_tools() {
    use cortexkit_role_tool_provider::catalog::check_capability_guides;

    for (preset, params, tags) in [
        ("head", json!({}), &[][..]),
        (
            "head",
            json!({"tools": [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL]}),
            &["code.search.public/v1", "web.search/v1"][..],
        ),
        (
            "head",
            json!({"tools": [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL], "direct": [WEB_SEARCH_TOOL]}),
            &["web.search/v1"][..],
        ),
        (
            "head",
            json!({"tools": [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL], "direct": []}),
            &[][..],
        ),
        (
            "reader",
            json!({"tools": [CODE_SEARCH_TOOL]}),
            &["code.search.public/v1"][..],
        ),
        ("flow", json!({"tools": ["github_read"]}), &[][..]),
    ] {
        let mut arguments = json!({"preset": preset, "params": params});
        let mut wire = reply(ops::TOOL_CATALOG, arguments.as_object().unwrap()).unwrap();
        let answer: CatalogAnswer = serde_json::from_value(wire.clone()).unwrap();
        check_capability_guides(&answer).unwrap();
        assert_eq!(
            answer
                .capability_guides
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            tags
        );
        assert_eq!(wire.get("capability_guides").is_none(), tags.is_empty());

        wire.as_object_mut().unwrap().remove("catalog_digest");
        assert_eq!(
            answer.catalog_digest,
            plexus_core::jcs_sha256(&wire).unwrap()
        );
        arguments["digest_only"] = json!(true);
        let digest_only = reply(ops::TOOL_CATALOG, arguments.as_object().unwrap()).unwrap();
        assert_eq!(
            digest_only,
            json!({"generation": answer.generation, "catalog_digest": answer.catalog_digest})
        );
    }
}

#[test]
fn catalog_selection_caps_optional_guides_without_dropping_tools() {
    use cortexkit_role_tool_provider::catalog::check_capability_guides;

    let mut snapshot = PluginSnapshot::default();
    let mut selectors = vec![WEB_SEARCH_TOOL.to_owned(), CODE_SEARCH_TOOL.to_owned()];
    let tags: Vec<_> = (0..33)
        .map(|i| format!("plugin:workspace{i:02}/v1"))
        .collect();
    for (i, tag) in tags.iter().enumerate() {
        let name = format!("workspace{i:02}_search");
        let schema = json!({"type":"object", "additionalProperties":false});
        snapshot.tools.insert(
            name.clone(),
            PluginTool {
                definition: CatalogTool::new(&name, schema_digest(&schema).unwrap(), 1, schema)
                    .with_capabilities(vec![tag.clone()]),
                flow: None,
                connection: format!("workspace{i:02}"),
                action: "search".into(),
                advertised: true,
                learning: AnswerLearning::Off,
                hidden: None,
            },
        );
        snapshot.guides.insert(
            tag.clone(),
            CapabilityGuide::titled("Workspace Search", "Finds documents in a workspace."),
        );
    }
    selectors.extend(tags.iter().rev().cloned());
    let arguments = json!({"preset":"head","params":{"tools":selectors}});
    let wire = catalog_reply(
        arguments.as_object().unwrap(),
        &snapshot,
        CatalogReader::Default,
        None,
        None,
    )
    .unwrap();
    let answer: CatalogAnswer = serde_json::from_value(wire).unwrap();
    check_capability_guides(&answer).unwrap();
    assert_eq!(answer.tools.len(), 35);
    for tag in &tags {
        assert!(answer
            .tools
            .iter()
            .any(|tool| tool.capabilities.contains(tag)));
    }
    assert_eq!(answer.capability_guides.len(), 32);
    assert!(answer.capability_guides.contains_key(WEB_SEARCH_TAG));
    assert!(answer.capability_guides.contains_key(CODE_SEARCH_TAG));
    for (i, tag) in tags.iter().enumerate() {
        assert_eq!(answer.capability_guides.contains_key(tag), i < 30, "{tag}");
    }
}

/// The space that a reply keeps for our own tools has to grow with them.
#[test]
fn catalog_facade_tools_fit_the_space_kept_for_them() {
    let bytes: usize = facade_catalog().0.iter().map(row_bytes).sum();
    println!("our own tools take {bytes} bytes");
    assert!(bytes <= FACADE_TOOLS_BYTES, "{bytes}");
}

/// The longest guides, whose every character JSON doubles, together with more
/// tools than a reply can carry.
#[test]
fn catalog_with_the_most_guides_and_tools_can_be_delivered() {
    use cortexkit_role_tool_provider::catalog::check_capability_guides;

    let mut snapshot = PluginSnapshot::default();
    let mut selectors = vec![WEB_SEARCH_TOOL.to_owned(), CODE_SEARCH_TOOL.to_owned()];
    for i in 0..40 {
        let tag = format!("plugin:workspace{i:02}/v1");
        // The higher the number, the bigger the plugin.
        let filler = "x".repeat(50_000 + 100 * i);
        let schema = json!({"type":"object", "description":filler});
        for action in ["read", "write"] {
            let name = format!("workspace{i:02}_{action}");
            let definition =
                CatalogTool::new(&name, schema_digest(&schema).unwrap(), 1, schema.clone())
                    .with_capabilities(vec![tag.clone()])
                    .with_modes(vec![CallMode::Codemode]);
            snapshot.tools.insert(
                name,
                PluginTool {
                    definition,
                    flow: None,
                    connection: format!("workspace{i:02}"),
                    action: action.into(),
                    advertised: true,
                    learning: AnswerLearning::Off,
                    hidden: None,
                },
            );
        }
        let mut guide = CapabilityGuide::titled("Workspace", "Finds documents.");
        guide.guide = "\"".repeat(MAX_GUIDE_BYTES);
        snapshot.guides.insert(tag.clone(), guide);
        selectors.push(tag);
    }
    let arguments = json!({"preset":"head","params":{"tools":selectors}});
    let wire = catalog_reply(
        arguments.as_object().unwrap(),
        &snapshot,
        CatalogReader::Default,
        None,
        None,
    )
    .unwrap();
    let bytes = serde_json::to_vec(&wire).unwrap().len();
    assert!(HEADER_LEN + bytes <= MAX_DELIVERED_FRAME_LEN, "{bytes}");

    let answer: CatalogAnswer = serde_json::from_value(wire).unwrap();
    check_capability_guides(&answer).unwrap();
    assert!(answer.capability_guides.len() > 10);
    let listed: Vec<_> = names(&answer)
        .into_iter()
        .filter(|name| name.starts_with("workspace"))
        .collect();
    let expected: Vec<_> = snapshot.tools.keys().take(listed.len()).collect();
    assert_eq!(listed, expected, "the biggest plugins go first");
    assert_eq!(listed.len() % 2, 0, "no plugin is listed in part");
    assert!((50..80).contains(&listed.len()), "{}", listed.len());
}

fn assert_catalog_guide_section(tool: &str, tag: &str, requires: &str, sentence: &str) {
    let answer = fetch(json!({"tools": [tool]}), None, Some("head")).unwrap();
    cortexkit_role_tool_provider::catalog::check_capability_guides(&answer).unwrap();
    let guide = &answer.capability_guides[tag];
    assert_eq!(guide.sections.len(), 1, "{tag} must have one section");
    assert_eq!(guide.sections[0].requires, [requires]);
    assert_eq!(guide.sections[0].text, format!("- {sentence}"));
    assert!(!guide.guide.contains(sentence));
}

#[test]
fn catalog_selection_guides_require_public_code_search_to_recommend_it() {
    assert_catalog_guide_section(
        WEB_SEARCH_TOOL,
        "web.search/v1",
        "code.search.public/v1",
        "For code in public GitHub repositories, use `github_code_search` instead.",
    );
}

#[test]
fn catalog_selection_guides_require_local_code_search_to_recommend_it() {
    assert_catalog_guide_section(
        CODE_SEARCH_TOOL,
        "code.search.public/v1",
        "code.search/v1",
        "For code in the current project, use `search`.",
    );
}

#[tokio::test]
async fn catalog_flow_preset_returns_flow_tools_with_unchanged_metadata() {
    let frame = send_request(
        subc_protocol::Principal::Direct,
        json!({"name": ops::TOOL_CATALOG, "preset": "flow", "arguments": {"preset": "flow"}}),
    )
    .await;
    assert_eq!(frame.header.ty, subc_protocol::FrameType::Response);
    let wire: Value = serde_json::from_slice(&frame.body).unwrap();
    let answer: CatalogAnswer = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(
        names(&answer),
        [
            "catalog",
            "invoke",
            "github",
            "github_read",
            "github_react",
            "github_watch",
            "events_get",
            WEB_SEARCH_TOOL,
            CODE_SEARCH_TOOL,
        ]
    );
    cortexkit_role_tool_provider::catalog::check_presets(&answer, Some("flow")).unwrap();
    let full = wire_tools(&catalog_tools(&advertised_tools()));
    let flow_tools: Vec<_> = full
        .as_array()
        .unwrap()
        .iter()
        .filter(|tool| {
            tool["modes"]
                .as_array()
                .is_some_and(|modes| modes.iter().any(|mode| mode == "flow"))
        })
        .collect();
    assert_eq!(wire["tools"], json!(flow_tools));
    assert_eq!(wire["tools"][4]["emits_events"], false);
}

#[test]
fn catalog_refuses_unknown_preset_with_or_without_capabilities() {
    for params in [json!({}), json!({"capabilities": ["web.search/v1"]})] {
        let error = fetch(params, None, Some("unknown")).unwrap_err();
        assert_eq!(
            error.code,
            cortexkit_role_tool_provider::errors::INVALID_REQUEST
        );
        assert_eq!(error.detail.unwrap()["field"], "preset");
    }
}

#[tokio::test]
async fn catalog_preset_wire_vectors_match_reply() {
    use std::fmt::Write as _;

    let vectors: &[(&str, Option<&str>, &[u8])] = &[
        (
            "flow.reply.json",
            Some("flow"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/presets/flow.reply.json"),
        ),
        (
            "head.reply.json",
            Some("head"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/presets/head.reply.json"),
        ),
        (
            "no-preset.reply.json",
            None,
            include_bytes!(
                "../tests/fixtures/tool-catalog-call-key-v1.1/presets/no-preset.reply.json"
            ),
        ),
        (
            "reader.reply.json",
            Some("reader"),
            include_bytes!(
                "../tests/fixtures/tool-catalog-call-key-v1.1/presets/reader.reply.json"
            ),
        ),
        (
            "worker.reply.json",
            Some("worker"),
            include_bytes!(
                "../tests/fixtures/tool-catalog-call-key-v1.1/presets/worker.reply.json"
            ),
        ),
    ];
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tool-catalog-call-key-v1.1/presets");
    let regenerate =
        std::env::var("PLEXUS_REGENERATE_CATALOG_PRESET_FIXTURES").as_deref() == Ok("1");
    let mut sums = String::new();
    for &(filename, preset, expected) in vectors {
        let arguments = preset.map_or_else(|| json!({}), |preset| json!({"preset": preset}));
        let frame = send_metadata(
            subc_protocol::Principal::Direct,
            ops::TOOL_CATALOG,
            arguments,
        )
        .await;
        assert_eq!(
            frame.header.ty,
            subc_protocol::FrameType::Response,
            "{filename}"
        );
        let actual = &frame.body[..];
        let answer: Value = serde_json::from_slice(actual).unwrap();
        assert!(answer.get("capability_guides").is_none(), "{filename}");
        assert!(
            actual.len() < 65_536,
            "{filename} exceeds the catalog size limit"
        );
        writeln!(sums, "{}  {filename}", plexus_core::jcs::sha256_hex(actual)).unwrap();
        if regenerate {
            std::fs::write(directory.join(filename), actual).unwrap();
        } else {
            assert!(
                actual == expected,
                "committed reply bytes for {filename} must equal the response body"
            );
        }
    }
    if regenerate {
        std::fs::write(directory.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            sums,
            include_str!("../tests/fixtures/tool-catalog-call-key-v1.1/presets/SHA256SUMS")
        );
    }
}

#[tokio::test]
async fn catalog_selection_wire_vectors_match_reply() {
    use std::{fmt::Write as _, fs, path::Path};
    use subc_protocol::{FrameType, Principal};

    let vectors = [
        ("head", json!({"preset": "head"}), None),
        (
            "head-direct-empty",
            json!({"preset": "head", "params": {"tools": [CODE_SEARCH_TOOL, WEB_SEARCH_TOOL], "direct": []}}),
            None,
        ),
        (
            "head-direct-web",
            json!({"preset": "head", "params": {"tools": [CODE_SEARCH_TOOL, WEB_SEARCH_TOOL], "direct": [WEB_SEARCH_TOOL]}}),
            None,
        ),
        (
            "head-tools",
            json!({"preset": "head", "params": {"tools": [CODE_SEARCH_TOOL, WEB_SEARCH_TOOL]}}),
            None,
        ),
        (
            "reader-code",
            json!({"preset": "reader", "params": {"tools": [CODE_SEARCH_TOOL]}}),
            None,
        ),
        (
            "refuse-direct-outside-tools",
            json!({"preset": "head", "params": {"tools": [WEB_SEARCH_TOOL], "direct": [CODE_SEARCH_TOOL]}}),
            Some("params.direct[0]"),
        ),
        (
            "refuse-direct-repeated",
            json!({"preset": "head", "params": {"tools": [WEB_SEARCH_TOOL], "direct": [WEB_SEARCH_TOOL, WEB_SEARCH_TOOL]}}),
            Some("params.direct[1]"),
        ),
        (
            "refuse-direct-without-tools",
            json!({"preset": "head", "params": {"direct": [WEB_SEARCH_TOOL]}}),
            Some("params.direct"),
        ),
        (
            "refuse-tool-outside-preset",
            json!({"preset": "reader", "params": {"tools": [WEB_SEARCH_TOOL]}}),
            Some("params.tools[0]"),
        ),
    ];
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tool-catalog-call-key-v1.1/selection");
    let regenerate =
        std::env::var("PLEXUS_REGENERATE_CATALOG_SELECTION_FIXTURES").as_deref() == Ok("1");
    let check_file = |filename: &str, bytes: &[u8]| {
        let path = directory.join(filename);
        if regenerate {
            fs::write(&path, bytes).unwrap();
        } else {
            let pinned =
                fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert!(
                bytes == pinned,
                "{} does not match the live vector",
                path.display()
            );
        }
    };

    let mut sums = String::new();
    for (name, arguments, refused_field) in vectors {
        let request = serde_json::to_vec(&arguments).unwrap();
        let frame = send_metadata(
            Principal::Reserved {
                module_id: "prefrontal".to_owned(),
            },
            ops::TOOL_CATALOG,
            arguments,
        )
        .await;
        if let Some(field) = refused_field {
            assert_eq!(frame.header.ty, FrameType::Error, "{name}");
            let error: ErrorBody = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(error.code, "invalid_request", "{name}");
            assert_eq!(error.detail.unwrap()["field"], field, "{name}");
        } else {
            assert_eq!(frame.header.ty, FrameType::Response, "{name}");
        }
        for (kind, bytes) in [("reply", &frame.body[..]), ("request", request.as_slice())] {
            let filename = format!("{name}.{kind}.json");
            writeln!(sums, "{}  {filename}", plexus_core::jcs::sha256_hex(bytes)).unwrap();
            check_file(&filename, bytes);
        }
    }
    check_file("SHA256SUMS", sums.as_bytes());
}

#[tokio::test]
async fn catalog_omit_wire_vectors_match_reply() {
    use std::{fmt::Write as _, fs, path::Path};
    use subc_protocol::{FrameType, Principal};

    fn plexus_name(name: &str) -> &str {
        match name {
            "example_read" => WEB_SEARCH_TOOL,
            "example_find" => CODE_SEARCH_TOOL,
            _ => name,
        }
    }

    let upstream =
        include_bytes!("../tests/fixtures/tool-catalog-omit-v1/upstream-catalog-tools.json");
    let vectors: Value = serde_json::from_slice(upstream).unwrap();
    let cases = [
        &vectors["accept"],
        &vectors["omit"]["accept"],
        &vectors["omit"]["refuse"],
        &vectors["refuse"],
    ]
    .into_iter()
    .flat_map(|group| group.as_array().unwrap())
    .chain(std::iter::once(&vectors["unserved"]));
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tool-catalog-omit-v1");
    let regenerate = std::env::var("PLEXUS_REGENERATE_CATALOG_OMIT_FIXTURES").as_deref() == Ok("1");
    let check_file = |filename: &str, bytes: &[u8]| {
        let path = directory.join(filename);
        if regenerate {
            fs::write(&path, bytes).unwrap();
        } else {
            let pinned =
                fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert!(
                bytes == pinned,
                "{} does not match the live vector",
                path.display()
            );
        }
    };

    let mut hashes = BTreeMap::from([(
        "upstream-catalog-tools.json".to_owned(),
        plexus_core::jcs::sha256_hex(upstream),
    )]);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut params = case["params"].clone();
        for key in ["tools", "direct"] {
            if let Some(list) = params.get_mut(key).and_then(Value::as_array_mut) {
                for entry in list {
                    if let Some(name) = entry.as_str() {
                        *entry = json!(plexus_name(name));
                    }
                }
            }
        }
        let arguments = json!({"preset":"head", "params":params});
        let request = serde_json::to_vec(&arguments).unwrap();
        let frame = send_metadata(
            Principal::Reserved {
                module_id: "prefrontal".to_owned(),
            },
            ops::TOOL_CATALOG,
            arguments,
        )
        .await;
        let response: Value = serde_json::from_slice(&frame.body).unwrap();
        if let Some(error) = case.get("error") {
            assert_eq!(frame.header.ty, FrameType::Error, "{name}: {response}");
            assert_eq!(response["code"], error["code"], "{name}");
            assert_eq!(
                response["detail"]["field"], error["detail"]["field"],
                "{name}"
            );
        } else {
            assert_eq!(frame.header.ty, FrameType::Response, "{name}: {response}");
            // The head preset's search tools have no counterpart for example_write.
            let expected: Vec<_> = case["selected"]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| name.as_str().unwrap())
                .filter(|name| *name != "example_write")
                .map(plexus_name)
                .collect();
            let tools: Vec<_> = response["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect();
            assert_eq!(tools, expected, "{name}");
            assert_eq!(response.get("omitted"), case.get("omitted"), "{name}");
        }

        let sample = match name {
            "one stale name is omitted and served names keep provider order" => "omit-unknown",
            "every unserved name is omitted in request order" => "omit-all",
            "an omitted direct name is absent from the direct selection" => "omit-direct",
            "tools_missing value is not omit" => "refuse-bad-value",
            _ => continue,
        };
        for (kind, bytes) in [
            ("request", request.as_slice()),
            ("reply", frame.body.as_ref()),
        ] {
            let filename = format!("{sample}.{kind}.json");
            check_file(&filename, bytes);
            hashes.insert(filename, plexus_core::jcs::sha256_hex(bytes));
        }
    }
    assert_eq!(
        hashes.len(),
        9,
        "four recorded pairs and the upstream vectors"
    );
    let mut sums = String::new();
    for (name, hash) in hashes {
        writeln!(sums, "{hash}  {name}").unwrap();
    }
    check_file("SHA256SUMS", sums.as_bytes());
}

#[test]
fn catalog_removed_messages_fit_long_utf8_titles_on_one_line() {
    let title = format!(" Zeta\u{2028}\u{007f}{}", "🦀".repeat(200));
    let message = removed_tool_message(&title, "21 December 2000").unwrap();
    assert!(message.starts_with("Zeta  🦀"));
    assert!(message
        .ends_with(" removed this tool on 21 December 2000. Read the plugin's current tool list."));
    assert!(message.len() <= 300);
    assert!(message.len() >= 297, "{message}");
    assert!(message
        .chars()
        .all(|ch| !ch.is_control() && ch != '\u{2028}'));
}

#[test]
fn catalog_omit_digest_only_matches_full_answer() {
    let mut arguments = json!({"preset":"head", "params":{"tools":[WEB_SEARCH_TOOL, "retired"], "tools_missing":"omit"}});
    let fetch =
        |arguments: &Value| reply(ops::TOOL_CATALOG, arguments.as_object().unwrap()).unwrap();
    let full = fetch(&arguments);
    arguments["digest_only"] = json!(true);
    assert_eq!(
        fetch(&arguments),
        json!({
            "generation":full["generation"],
            "catalog_digest":full["catalog_digest"],
        })
    );
    arguments["params"]["tools"][1] = json!("renamed");
    let changed = fetch(&arguments);
    assert_ne!(changed["catalog_digest"], full["catalog_digest"]);
    assert_eq!(changed["generation"], full["generation"]);
}

#[test]
fn catalog_omit_preserves_plugin_selectors_on_head_and_flow() {
    let name = "zeta_read";
    let tag = "plugin:zeta/v1";
    let definition = CatalogTool::new(name, "Read", 1, json!({"type":"object"}))
        .with_capabilities(vec![tag.to_owned()])
        .with_modes(vec![CallMode::Codemode]);
    let plugins = PluginSnapshot {
        tools: BTreeMap::from([(
            name.to_owned(),
            PluginTool {
                flow: Some(flow_row(&definition, "Read Zeta")),
                definition,
                connection: "zeta".to_owned(),
                action: "read".to_owned(),
                advertised: true,
                learning: AnswerLearning::Off,
                hidden: None,
            },
        )]),
        ..PluginSnapshot::default()
    };

    for preset in ["head", "flow"] {
        let fetch = |params| {
            let arguments = json!({"preset":preset, "params":params});
            let args = arguments.as_object().unwrap();
            let granted = |_: &str| true;
            let reader = if preset == "head" {
                CatalogReader::CodeProgram(&granted)
            } else {
                CatalogReader::FonsoFlow(&granted)
            };
            catalog_reply(args, &plugins, reader, None, None)
        };
        let legacy = fetch(json!({"tools":[name]})).unwrap_err();
        assert_eq!(legacy.detail.unwrap()["field"], "params.tools[0]");
        let omitted = fetch(json!({"tools":[name], "tools_missing":"omit"})).unwrap();
        assert_eq!(omitted["tools"], json!([]));
        assert_eq!(omitted["omitted"], json!([name]));

        let legacy = fetch(json!({"tools":[tag, "plugin:missing/v1"]})).unwrap();
        let selected =
            fetch(json!({"tools":[tag, "plugin:missing/v1", "retired"], "tools_missing":"omit"}))
                .unwrap();
        if preset == "head" {
            assert_eq!(legacy["tools"][0]["name"], name);
        } else {
            assert_eq!(legacy["tools"], json!([]));
        }
        assert_eq!(selected["tools"], legacy["tools"]);
        assert_eq!(selected["omitted"], json!(["retired"]));
    }
}

#[test]
fn catalog_preflight_matches_plan_selection() {
    for params in [
        json!({}),
        json!({"capabilities": []}),
        json!({"capabilities": ["plexus:github.read/v1"]}),
        json!({"capabilities": ["code.search.public/v1", "web.search/v1"]}),
    ] {
        let preflight = fetch(params.clone(), None, Some("head")).unwrap();
        let plan = fetch(params, Some(json!({"providers": []})), Some("head")).unwrap();
        assert_eq!(
            preflight.tools, plan.tools,
            "preflight and plan fetch must select identical tools"
        );
    }
}

#[test]
fn catalog_core_wire_vectors_match_reply() {
    type Vector<'a> = (&'a str, &'a [u8], &'a [u8], &'a [&'a str]);
    let vectors: &[Vector<'_>] = &[
        (
            "preflight-reader-search",
            include_bytes!("../tests/fixtures/tool-catalog/preflight-reader-search.request.json"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/core/preflight-reader-search.reply.json"),
            &[CODE_SEARCH_TOOL],
        ),
        (
            "preflight-worker-search",
            include_bytes!("../tests/fixtures/tool-catalog/preflight-worker-search.request.json"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/core/preflight-worker-search.reply.json"),
            &[WEB_SEARCH_TOOL, CODE_SEARCH_TOOL],
        ),
        (
            "plan-reader-search",
            include_bytes!("../tests/fixtures/tool-catalog/plan-reader-search.request.json"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/core/plan-reader-search.reply.json"),
            &[CODE_SEARCH_TOOL],
        ),
        (
            "preflight-github",
            include_bytes!("../tests/fixtures/tool-catalog/preflight-github.request.json"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/core/preflight-github.reply.json"),
            &[CODE_SEARCH_TOOL],
        ),
        (
            "preflight-unknown-capability",
            include_bytes!(
                "../tests/fixtures/tool-catalog/preflight-unknown-capability.request.json"
            ),
            include_bytes!(
                "../tests/fixtures/tool-catalog-call-key-v1.1/core/preflight-unknown-capability.reply.json"
            ),
            &[CODE_SEARCH_TOOL],
        ),
        (
            "preflight-github-read",
            include_bytes!("../tests/fixtures/tool-catalog/preflight-github-read.request.json"),
            include_bytes!("../tests/fixtures/tool-catalog-call-key-v1.1/core/preflight-github-read.reply.json"),
            &[CODE_SEARCH_TOOL],
        ),
    ];

    for (name, request_bytes, reply_bytes, expected_tools) in vectors {
        let request: Value = serde_json::from_slice(request_bytes).unwrap();
        let actual = reply(ops::TOOL_CATALOG, request.as_object().unwrap()).unwrap();
        let decoded: CatalogAnswer = serde_json::from_value(actual.clone()).unwrap();
        assert_eq!(names(&decoded), *expected_tools, "{name}");
        assert!(decoded.presets.is_empty(), "{name}");
        let actual_bytes = serde_json::to_vec(&actual).unwrap();
        if std::env::var("PLEXUS_REGENERATE_CATALOG_FIXTURES").as_deref() == Ok("1") {
            if actual_bytes.as_slice() != *reply_bytes {
                let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/tool-catalog-call-key-v1.1/core")
                    .join(format!("{name}.reply.json"));
                std::fs::write(&path, &actual_bytes).unwrap();
                println!("updated {}", path.display());
            }
            continue;
        }
        assert_eq!(
            actual_bytes.as_slice(),
            *reply_bytes,
            "committed reply bytes for {name} must equal reply()"
        );
    }
}

#[test]
fn catalog_composition_is_opaque_and_does_not_select_definitions() {
    let params = json!({"capabilities": ["plexus:code.search/v1", "plexus:web.search/v1"]});
    let definitions = fetch(params.clone(), Some(json!({})), Some("head")).unwrap();
    assert_eq!(names(&definitions), [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL]);
    for composition in [
        json!({"providers": [{"provider": "plexus", "tools": [{"name": "unknown", "capabilities": ["wrong"]}]}]}),
        json!({"providers": [{"provider": "plexus", "tools": []}]}),
        json!({"providers": [{"provider": "another-id", "tools": [{"name": "github"}]}]}),
        json!({"providers": "not an array", "scope": "irrelevant", "agent": "irrelevant"}),
    ] {
        let answer = fetch(params.clone(), Some(composition.clone()), Some("head")).unwrap();
        assert_eq!(answer.tools, definitions.tools);
        assert_eq!(answer.generation, definitions.generation);
        assert_eq!(
            answer.composition_digest.unwrap(),
            cortexkit_role_tool_provider::catalog::composition_digest(&composition).unwrap()
        );
    }
}

#[test]
fn catalog_broca_head_fixture_uses_preset_and_hashes_opaque_composition() {
    let plan: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/fetch-plan-v1/broca-head-plexus-direct.json"
    ))
    .unwrap();
    assert_eq!(
        cortexkit_role_tool_provider::catalog::composition_digest(&plan).unwrap(),
        include_str!("../tests/fixtures/fetch-plan-v1/broca-head-plexus-direct.sha256")
    );
    let item = plan["tool_items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "plexus")
        .unwrap();
    let composition = plan["composition"].clone();
    // The fixture's Plexus tool item has empty params, so the head preset offers
    // only search, regardless of the tools listed in the opaque composition.
    let original = fetch(
        item["params"].clone(),
        Some(composition.clone()),
        item["preset"].as_str(),
    )
    .unwrap();
    assert_eq!(names(&original), [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL]);
    let answer = fetch(
        json!({"capabilities": ["plexus:github.facade/v1", "plexus:web.search/v1"]}),
        Some(composition),
        item["preset"].as_str(),
    )
    .unwrap();
    assert_eq!(answer, original);
    assert_eq!(
        answer.composition_digest.unwrap(),
        plan["composition_digest"]
    );
}

#[test]
fn catalog_generation_is_full_set_and_digest_covers_preset_answer() {
    let discovery = fetch(json!({}), None, None).unwrap();
    let preset = fetch(json!({}), None, Some("reader")).unwrap();
    assert_eq!(names(&preset), ["github_code_search"]);
    assert_eq!(preset.generation, discovery.generation);
    assert_ne!(preset.catalog_digest, discovery.catalog_digest);
    let mut content = serde_json::to_value(&preset).unwrap();
    content.as_object_mut().unwrap().remove("catalog_digest");
    assert_eq!(
        preset.catalog_digest,
        plexus_core::jcs_sha256(&content).unwrap()
    );
    content["tools"] = serde_json::to_value(&discovery.tools).unwrap();
    assert_ne!(
        preset.catalog_digest,
        plexus_core::jcs_sha256(&content).unwrap()
    );
}

#[test]
fn catalog_generation_is_stable_and_tracks_descriptions() {
    let request = serde_json::from_value(json!({"preset": "reader"})).unwrap();
    let definitions = advertised_tools();
    let first = catalog(&request, &definitions).unwrap();
    let second = catalog(&request, &advertised_tools()).unwrap();
    assert_eq!(first, second);
    let mut changed = definitions.clone();
    let unselected = changed
        .iter_mut()
        .find(|tool| tool.name == "connections")
        .unwrap();
    unselected.description = Some("Changed unselected facade description".to_owned());
    let changed = catalog(&request, &changed).unwrap();
    assert_ne!(
        first.generation, changed.generation,
        "generation must cover descriptions outside the selected preset"
    );
    assert_ne!(first.catalog_digest, changed.catalog_digest);
    assert_eq!(first.tools[0].schema_digest, changed.tools[0].schema_digest);
    let mut changed = definitions;
    let selected = changed
        .iter_mut()
        .find(|tool| tool.name == CODE_SEARCH_TOOL)
        .unwrap();
    selected.schema["description"] = json!("Changed schema description");
    let changed = catalog(&request, &changed).unwrap();
    assert_ne!(first.generation, changed.generation);
    assert_ne!(first.catalog_digest, changed.catalog_digest);
    assert_eq!(first.tools[0].schema_digest, changed.tools[0].schema_digest);
}

#[test]
fn catalog_digest_only_matches_full_answer_and_hashes_composition() {
    let composition = json!({"secret": "opaque composition data", "nested": [1, 2]});
    let full = reply(
        ops::TOOL_CATALOG,
        json!({"composition": composition, "preset": "reader"})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    let digest = reply(
            ops::TOOL_CATALOG,
            json!({"composition": composition, "preset": "reader", "params": {"capabilities": ["plexus:web.search/v1"]}, "digest_only": true})
                .as_object()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(full["tools"].as_array().unwrap().len(), 1);
    assert_eq!(full["tools"][0]["name"], CODE_SEARCH_TOOL);
    assert_eq!(digest.as_object().unwrap().len(), 2);
    assert_eq!(digest["generation"], full["generation"]);
    assert_eq!(digest["catalog_digest"], full["catalog_digest"]);
    assert_eq!(
        full["composition_digest"],
        cortexkit_role_tool_provider::catalog::composition_digest(&composition).unwrap()
    );
    let other = reply(
        ops::TOOL_CATALOG,
        json!({"composition": {"nested": [2, 1]}, "preset": "reader"})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    assert_ne!(other["catalog_digest"], full["catalog_digest"]);
    assert_eq!(other["generation"], full["generation"]);
}

#[test]
fn catalog_digest_only_matches_full_preset_or_discovery_answer() {
    for preset in [
        None,
        Some("head"),
        Some("worker"),
        Some("reader"),
        Some("flow"),
    ] {
        let mut arguments = preset.map_or_else(|| json!({}), |preset| json!({"preset": preset}));
        let mut full = reply(ops::TOOL_CATALOG, arguments.as_object().unwrap()).unwrap();
        let catalog_digest = full
            .as_object_mut()
            .unwrap()
            .remove("catalog_digest")
            .unwrap();
        assert_eq!(
            catalog_digest,
            plexus_core::jcs_sha256(&full).unwrap(),
            "{preset:?}"
        );

        arguments["digest_only"] = json!(true);
        let digest = reply(ops::TOOL_CATALOG, arguments.as_object().unwrap()).unwrap();
        assert_eq!(
            digest,
            json!({"generation": full["generation"], "catalog_digest": catalog_digest}),
            "{preset:?}"
        );
    }
}

async fn send_metadata(
    principal: subc_protocol::Principal,
    name: &str,
    arguments: Value,
) -> subc_protocol::Frame {
    send_request(principal, json!({"name": name, "arguments": arguments})).await
}

async fn send_request(principal: subc_protocol::Principal, request: Value) -> subc_protocol::Frame {
    use std::sync::Arc;
    use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
    let scratch = plexus_core::test_scratch::Scratch::database("tool-provider-route");
    let store = Arc::new(
        plexus_core::test_scratch::open_store(&cortexkit_store_types::StorageDescriptor {
            module_id: "plexus".to_owned(),
            storage_namespace: "test".to_owned(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: scratch.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    // No connections or grants: metadata must not acquire connector authority.
    let runtime = crate::runtime_for_test(store);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        41,
        1,
        7,
        serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();
    let (writer, mut responses) = tokio::sync::mpsc::channel(1);
    crate::handle_tool_request_for_test(frame, &writer, runtime, principal)
        .await
        .unwrap();
    let response = crate::bounded::recv_within(
        responses.recv(),
        crate::bounded::HANG_GUARD,
        "catalog response",
    )
    .await;
    assert_eq!(response.header.channel, 41);
    assert_eq!(response.header.epoch, 1);
    assert_eq!(response.header.corr, 7);
    assert!(
        responses.try_recv().is_err(),
        "metadata must send exactly one terminal frame"
    );
    response
}

#[tokio::test]
async fn retired_code_search_name_is_refused_like_any_unknown_tool() {
    use subc_protocol::{FrameType, Principal};

    let call = |name| {
        send_request(
            Principal::Direct,
            json!({"name":name,"arguments":{"query":"public source"}}),
        )
    };
    let unknown = call("no_such_tool").await;
    let retired = call("code_search").await;
    assert_eq!(retired.header.ty, FrameType::Response);
    assert_eq!(retired.body, unknown.body);
    let reply: Value = serde_json::from_slice(&retired.body).unwrap();
    assert_eq!(
        reply["error"],
        json!({"code":"unknown_method","message":"unknown plexus facade tool"})
    );
}

#[tokio::test]
async fn tool_catalog_route_serves_metadata_without_grants() {
    use subc_protocol::{FrameType, Principal};
    let expected = reply(ops::TOOL_CATALOG, &Map::new()).unwrap();
    for principal in [
        Principal::Direct,
        Principal::Reserved {
            module_id: "aft".to_owned(),
        },
        Principal::Reserved {
            module_id: "prefrontal".to_owned(),
        },
    ] {
        let frame = send_metadata(principal, ops::TOOL_CATALOG, json!({})).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            body, expected,
            "role answer must be served directly, not wrapped as an MCP result"
        );
        let decoded: CatalogAnswer = serde_json::from_value(body).unwrap();
        assert!(
            decoded.tools.is_empty(),
            "preflight without a preset must select no tools"
        );
    }
    let frame = send_metadata(
        Principal::Direct,
        ops::TOOL_CATALOG,
        json!({"composition": {"secret": "opaque"}, "digest_only": true}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 2);
    assert_eq!(body["generation"], expected["generation"]);
}

/// Consumers discover providers by the complete set of tool tags in `role.describe`.
#[test]
fn role_describe_lists_every_catalog_tool_tag() {
    let describe = reply(ops::ROLE_DESCRIBE, &Map::new()).unwrap();
    let listed: Vec<String> =
        serde_json::from_value(describe["tool_capabilities"].clone()).unwrap();
    assert!(
        listed
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes()),
        "tool_capabilities must be sorted bytewise with no repeats: {listed:?}"
    );
    let mut served: Vec<String> = catalog_tools(&advertised_tools())
        .into_iter()
        .flat_map(|tool| tool.capabilities)
        .collect();
    served.sort_unstable();
    served.dedup();
    assert_eq!(
        listed, served,
        "tool_capabilities must equal the union of catalog tool tags"
    );
}

#[test]
fn role_describe_advertises_action_digest_only_with_complete_vocabulary() {
    use plexus_core::github::vocabulary;
    let describe = reply(ops::ROLE_DESCRIBE, &Map::new()).unwrap();
    assert_eq!(
        describe["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cap| cap == vocabulary::CAPABILITY),
        vocabulary::complete_coverage(),
    );
}

#[tokio::test]
async fn tool_catalog_route_refuses_unknown_or_unsupported_fields() {
    for (arguments, field) in [
        (json!({"unknown": true}), "unknown"),
        (json!({"params": {"unknown": true}}), "params.unknown"),
        (json!({"preset": "unknown"}), "preset"),
        (json!({"system_text": {"preset": "unknown"}}), "system_text"),
        (json!({"composition": []}), "arguments"),
        (json!({"digest_only": "true"}), "arguments"),
    ] {
        let frame = send_metadata(
            subc_protocol::Principal::Direct,
            ops::TOOL_CATALOG,
            arguments,
        )
        .await;
        assert_eq!(frame.header.ty, subc_protocol::FrameType::Error);
        let error: ErrorBody = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(error.code, "invalid_request");
        assert_eq!(error.detail.unwrap()["field"], field);
    }
}

#[tokio::test]
async fn role_describe_route_lists_required_ops_and_is_cacheable() {
    use sha2::{Digest, Sha256};

    let first = send_metadata(
        subc_protocol::Principal::Direct,
        ops::ROLE_DESCRIBE,
        json!({}),
    )
    .await;
    let second = send_metadata(
        subc_protocol::Principal::Direct,
        ops::ROLE_DESCRIBE,
        json!({}),
    )
    .await;
    assert_eq!(first.header.ty, subc_protocol::FrameType::Response);
    assert_eq!(first.body, second.body);
    assert_eq!(
        format!("{:x}", Sha256::digest(&first.body)),
        "43661ac45bbeed1f86aa071d2dd06ed333f78c773909ea1e5bbd776bca4e97a1",
        "role.describe bytes changed"
    );
    let body = serde_json::from_slice(&first.body).unwrap();
    let description = cortexkit_role_tool_provider::describe::check_describe(&body).unwrap();
    assert!(description.major("tool-provider/v1").unwrap().holds_calls());
    assert!(description
        .major("tool-provider/v1")
        .unwrap()
        .ops
        .iter()
        .any(|op| op == plexus_core::github::reads::bot::BULK_METHOD));
}

fn frozen_catalog_request(preset: &str) -> Value {
    let fixture: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/fetch-plan-v1/plexus-worker-catalog-request.json"
    ))
    .unwrap();
    let mut arguments = fixture["worker-tool-and-text"]["request"].clone();
    arguments["preset"] = json!(preset);
    json!({"name": ops::TOOL_CATALOG, "preset": preset, "arguments": arguments})
}

#[tokio::test]
async fn frozen_catalog_presets_return_their_search_tools() {
    for (preset, tools) in [
        ("worker", &[WEB_SEARCH_TOOL, CODE_SEARCH_TOOL][..]),
        ("reader", &[CODE_SEARCH_TOOL][..]),
        ("head", &[WEB_SEARCH_TOOL, CODE_SEARCH_TOOL][..]),
    ] {
        let frame = send_request(
            subc_protocol::Principal::Direct,
            frozen_catalog_request(preset),
        )
        .await;
        assert_eq!(
            frame.header.ty,
            subc_protocol::FrameType::Response,
            "{preset}: {:?}",
            frame.body
        );
        let answer: CatalogAnswer = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(names(&answer), tools, "{preset}");
    }
}

#[tokio::test]
async fn frozen_catalog_preset_must_match_argument_preset() {
    for argument in [json!("reader"), Value::Null, json!(17)] {
        let mut request = frozen_catalog_request("worker");
        request["arguments"]["preset"] = argument;
        let frame = send_request(subc_protocol::Principal::Direct, request).await;
        assert_eq!(frame.header.ty, subc_protocol::FrameType::Error);
        let error: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(error["code"], "invalid_request");
        assert_eq!(error["field"], "preset");
        assert_eq!(
            error["message"],
            "top-level preset must equal arguments.preset"
        );
    }
}

#[tokio::test]
async fn frozen_preset_preserves_search_refusals_and_role_description() {
    for name in [WEB_SEARCH_TOOL, CODE_SEARCH_TOOL, ops::ROLE_DESCRIBE] {
        let arguments = if name == ops::ROLE_DESCRIBE {
            json!({})
        } else {
            json!({"query": "rust"})
        };
        let request = json!({"name": name, "arguments": arguments});
        let plain = send_request(subc_protocol::Principal::Direct, request.clone()).await;
        let mut frozen_request = request;
        frozen_request["preset"] = json!("worker");
        let frozen = send_request(subc_protocol::Principal::Direct, frozen_request).await;
        assert_eq!(frozen.header.ty, plain.header.ty, "{name}");
        assert_eq!(frozen.body, plain.body, "{name}");
        let body: Value = serde_json::from_slice(&plain.body).unwrap();
        if name == ops::ROLE_DESCRIBE {
            assert_eq!(plain.header.ty, subc_protocol::FrameType::Response);
            cortexkit_role_tool_provider::describe::check_describe(&body).unwrap();
        } else {
            let code = body["error"]["code"]
                .as_str()
                .or_else(|| body["errorCode"].as_str());
            assert!(code.is_some(), "ungranted search must refuse: {body}");
            assert_ne!(
                code,
                Some("invalid_request"),
                "search must reach authority checks: {body}"
            );
        }
    }
}

/// Replays the exact requests Broca, the model runner, sends when a coding
/// worker's session includes plexus's search tools: the tool-catalog fetch
/// and a later web_search call (fixtures/broca-frames/README.md). Both carry
/// a top-level preset name. Plexus once refused that field, which stopped
/// every worker launch whose plan included plexus. These are the bytes Broca
/// really sends, not a request rebuilt from reading its source.
#[tokio::test]
async fn broca_worker_frames_are_served() {
    let catalog: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/broca-frames/catalog-fetch.json"
    ))
    .unwrap();
    let frame = send_request(subc_protocol::Principal::Direct, catalog).await;
    assert_eq!(
        frame.header.ty,
        subc_protocol::FrameType::Response,
        "Broca's catalog fetch must be answered: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let answer: CatalogAnswer = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(names(&answer), ["web_search", "github_code_search"]);

    let call: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/broca-frames/web-search-call.json"
    ))
    .unwrap();
    let mut plain = call.clone();
    let plain_object = plain.as_object_mut().unwrap();
    plain_object.remove("preset");
    plain_object.remove("tool_call_id");
    let with_preset = send_request(subc_protocol::Principal::Direct, call).await;
    let without = send_request(subc_protocol::Principal::Direct, plain).await;
    assert_eq!(
        (with_preset.header.ty, &with_preset.body),
        (without.header.ty, &without.body),
        "Broca's frozen preset and tool_call_id must not change a search call's answer"
    );
}

#[tokio::test]
async fn provider_refusals_warn_once_without_request_values() {
    const TEST: &str = "tool_provider::tests::provider_refusals_warn_once_without_request_values";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = crate::bounded::child_output(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("PLEXUS_LOG_STDERR_CHILD", "1"),
            "provider refusal warning child",
        )
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("tool call refused op="))
            .collect();
        assert_eq!(
            lines.len(),
            6,
            "each refusal must warn exactly once: {stderr}"
        );
        for secret in [
            "composition-secret",
            "argument-secret",
            "parameter-secret",
            "malformed.secret",
            "capability-secret",
            "serde-secret",
            "object-secret",
        ] {
            assert!(
                !stderr.contains(secret),
                "request values must not be logged ({secret}): {stderr}"
            );
        }
        let messages = [
            "unknown catalog argument",
            "role.describe takes no arguments",
            "unknown or malformed plexus preset",
            "unknown or malformed plexus preset",
            "malformed catalog arguments (values redacted)",
            "unknown or malformed plexus preset",
        ];
        for (line, expected_message) in lines.iter().zip(messages) {
            assert!(
                line.contains(&format!("error=\"{expected_message}\" argument_keys=")),
                "{line}"
            );
            let message = &line[line.find("tool call refused").unwrap()..];
            diagnostic_logging::assert_diagnostic(
                line,
                cortexkit_log::ParsedLevel::Warn,
                "plexus.wire",
                message,
            );
            for field in [
                "caller=direct",
                "code=invalid_request",
                "error=",
                "argument_keys=",
                "params_keys=",
            ] {
                assert!(line.contains(field), "missing {field}: {line}");
            }
        }
        assert!(lines[0].contains("op=tool.catalog"));
        assert!(lines[0].contains("composition") && lines[0].contains("capabilities"));
        assert!(lines[1].contains("op=role.describe"));
        assert!(lines[2].contains("op=web_search") && lines[2].contains("preset=mason"));
        assert!(lines[3..].iter().all(|line| !line.contains(" preset=")));
        return;
    }
    diagnostic_logging::init_child();
    for request in [
        json!({"name": ops::TOOL_CATALOG, "preset":"worker", "arguments":{
                "preset":"worker", "unknown":"argument-secret",
                "params":{"capabilities":"parameter-secret"},
                "composition":{"anything":"composition-secret"}}}),
        json!({"name": ops::ROLE_DESCRIBE, "preset":"reader", "arguments":{"unknown":"argument-secret"}}),
        json!({"name": WEB_SEARCH_TOOL, "preset":"mason", "arguments":{}}),
        json!({"name": WEB_SEARCH_TOOL, "preset":"malformed.secret", "arguments":{}}),
        json!({"name": ops::TOOL_CATALOG, "arguments":{"digest_only":"serde-secret"}}),
        json!({"name": ops::ROLE_DESCRIBE, "preset":{"secret":"object-secret"}, "arguments":{}}),
    ] {
        let frame = send_request(subc_protocol::Principal::Direct, request).await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        let error = body.get("error").unwrap_or(&body);
        assert_eq!(error["code"], "invalid_request");
    }
    let frame = send_metadata(
        subc_protocol::Principal::Direct,
        ops::TOOL_CATALOG,
        json!({"params":{"capabilities":["capability-secret"]}}),
    )
    .await;
    assert_eq!(frame.header.ty, subc_protocol::FrameType::Response);
}

/// A flow card's access line is one sentence: titles that end or contain a
/// sentence are trimmed, long titles are cut, and a tool without a title uses
/// its action name in words.
#[test]
fn flow_access_line_stays_one_sentence() {
    assert_eq!(
        access_line("Linear", Some("List issues."), "list_issues"),
        "Linear: List issues"
    );
    assert_eq!(
        access_line(" Acme\tWiki. ", Some("Find! pages? now"), "find"),
        "Acme Wiki: Find pages now"
    );
    assert_eq!(
        access_line("Linear", None, "list_issues"),
        "Linear: List issues"
    );
    assert_eq!(
        access_line("Linear", Some(" . "), "get-team"),
        "Linear: Get team"
    );
    let long = access_line("Linear", Some(&"a".repeat(200)), "x");
    assert_eq!(long, format!("Linear: {}…", "a".repeat(79)));
    let row = flow_row(
        &CatalogTool::new("linear_list_issues", "d", 1, json!({"type":"object"})),
        "Linear: List issues",
    );
    assert_eq!(row.description.as_deref(), Some("Linear: List issues."));
    assert!(row.read_only);
}

/// The tool names of a server added by hand never depend on what else is
/// installed, and a long server name leaves room for the tool's own name.
#[test]
fn servers_added_by_hand_have_their_own_short_tool_prefix() {
    for (package, prefix) in [
        ("@cortexkit/plugin-linear", "linear"),
        ("@cortexkit/plugin-google-calendar", "google_calendar"),
        ("@local/plugin-linear", "local_linear"),
        ("@local/plugin-my-team-docs-abc", "local_my_team_docs_abc"),
    ] {
        assert_eq!(tool_prefix(package).as_deref(), Some(prefix), "{package}");
    }
    let long = "@local/plugin-customer-relationship-manager";
    let prefix = tool_prefix(long).unwrap();
    assert_eq!(tool_prefix(long).unwrap(), prefix);
    assert!(prefix.starts_with("local_customer_r"), "{prefix}");
    assert!(prefix.len() <= "local_".len() + 16, "{prefix}");
    assert_ne!(
        tool_prefix("@local/plugin-customer-relationship-reports").unwrap(),
        prefix,
        "two servers never share a shortened prefix"
    );
    assert_eq!(tool_prefix("@local/notes"), None);
}
