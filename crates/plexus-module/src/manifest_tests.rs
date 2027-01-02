#[test]
fn provenance_declines_a_dirty_build_and_names_a_missing_git() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let provenance = |commit: &str| {
        serde_json::to_value(
            subc_protocol::manifest::build_provenance_from_source(
                super::build_git_sha_source(commit),
                None,
                None,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let clean = provenance(sha);
    assert_eq!(clean["build_git_sha"], sha);
    assert!(clean.get("build_git_sha_absence_reason").is_none());
    let dirty = provenance(&format!("{sha}-dirty"));
    assert!(dirty.get("build_git_sha").is_none(), "{dirty}");
    assert_eq!(dirty["build_git_sha_absence_reason"], "declined_dirty");
    let missing = provenance("unavailable");
    assert!(missing.get("build_git_sha").is_none(), "{missing}");
    assert_eq!(missing["build_git_sha_absence_reason"], "no_git_dir");
}

#[test]
fn regression_dirty_marker_checks_only_watched_compiled_inputs() {
    let scratch = plexus_core::test_scratch::Scratch::directory("build-dirty-inputs");
    let git = |args: &[&str]| {
        let mut command = std::process::Command::new("git");
        command.current_dir(scratch.path()).args(args);
        let output = crate::bounded::child_output(&mut command, "fixture git").unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    std::fs::create_dir(scratch.join("crates")).unwrap();
    std::fs::write(scratch.join("crates/lib.rs"), "compiled").unwrap();
    std::fs::write(scratch.join("Cargo.toml"), "manifest").unwrap();
    std::fs::write(scratch.join("Cargo.lock"), "lock").unwrap();
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "fixture",
    ]);
    std::fs::write(scratch.join("notes.md"), "not compiled").unwrap();
    let dirty = || {
        let output = crate::bounded::child_output(
            &mut super::build_support::dirty_command(scratch.path()),
            "compiled input status",
        )
        .unwrap();
        assert!(output.status.success());
        !output.stdout.is_empty()
    };
    assert!(!dirty());
    std::fs::write(scratch.join("crates/lib.rs"), "edited").unwrap();
    assert!(dirty());
}

#[test]
fn regression_dirty_command_cannot_refresh_the_watched_index() {
    let command = super::build_support::dirty_command(std::path::Path::new("."));
    assert!(command.get_envs().any(
        |(key, value)| key == "GIT_OPTIONAL_LOCKS" && value == Some(std::ffi::OsStr::new("0"))
    ));
}
#[test]
fn regression_github_and_connection_schemas_admit_handler_fields() {
    let github = tool(
        GITHUB_TOOL,
        "",
        ExecutionMode::Unfenceable,
        &["bot_request", "bindings.read", "bindings.read_for_agent"],
    );
    let connections = tool(
        CONNECTIONS_TOOL,
        "",
        ExecutionMode::Mutating,
        &["configure"],
    );
    // This tool request posts an eyes reaction, matching the existing
    // scoped bot-write handler test.
    let aft = json!({"op":"bot_request","request_nonce":"module-nonce",
            "request":{"action":"issue reaction","repository":"org/repo","target":{"number":"42"},"body":{"reaction":"eyes"}}});
    let reaction = json!({"op":"bot_request","request_nonce":"reaction", "connection_id":"github-bot",
            "request":{"action":"issue reaction","repository":"org/repo","target":{"number":42},"body":{"reaction":"eyes"}}});
    for call in [
        aft,
        reaction,
        json!({"op":"bot_request", "request_nonce":"run", "request":{},
            "run_scope":{"owner":"reserved:aft","ref":"run-1","epoch":0}}),
        json!({"op":"bindings.read", "connection_id":"github-bot"}),
        json!({"op":"bindings.read_for_agent", "agent_id":"registry-agent"}),
    ] {
        assert_object_schema_accepts(&github.schema, &call);
    }
    assert_eq!(
        github.schema["properties"]["run_scope"]["required"],
        json!(["owner", "ref", "epoch"])
    );
    assert_eq!(
        github.schema["properties"]["run_scope"]["additionalProperties"],
        false
    );
    assert_eq!(
        github.schema["properties"]["run_scope"]["properties"]["epoch"],
        json!({"type":"integer", "minimum":0})
    );
    assert!(!github.schema["required"]
        .as_array()
        .unwrap()
        .contains(&json!("run_scope")));
    assert_object_schema_accepts(
        &connections.schema,
        &json!({"op":"configure", "connection":"github-bot", "resource_filters":{"repositories":["org/repo"]}}),
    );
    assert_eq!(
        connections.schema["properties"]["resource_filters"],
        json!({"type": "object"})
    );
}

fn assert_object_schema_accepts(schema: &serde_json::Value, call: &serde_json::Value) {
    assert_eq!(schema["type"], "object");
    for required in schema["required"].as_array().unwrap() {
        assert!(call.get(required.as_str().unwrap()).is_some());
    }
    for (key, value) in call.as_object().unwrap() {
        let property = schema["properties"].get(key);
        assert!(
            property.is_some() || schema["additionalProperties"] != false,
            "field {key} refused by {schema}"
        );
        let Some(property) = property else { continue };
        match property.get("type").and_then(serde_json::Value::as_str) {
            Some("string") => assert!(value.is_string()),
            Some("object") => assert!(value.is_object()),
            None => {}
            other => panic!("unsupported test schema type {other:?}"),
        }
        if let Some(choices) = property.get("enum") {
            assert!(choices.as_array().unwrap().contains(value));
        }
    }
}
use super::*;
use std::collections::BTreeSet;
use subc_protocol::manifest::{ExecutionMode, ProviderRole};

/// The provenance reports exactly the launch-nonce source it was given,
/// on the wire as `fd` / `env`, and leaves the field out when there is none.
#[test]
fn provenance_reports_the_launch_nonce_source_it_is_given() {
    for (source, wire) in [
        (Some(LaunchNonceSource::Fd), Some("fd")),
        (Some(LaunchNonceSource::Env), Some("env")),
        (None, None),
    ] {
        let manifest = build_with_launch_nonce_source("plexus", source.clone());
        let provenance = manifest.provenance.as_ref().expect("provenance declared");
        assert_eq!(provenance.launch_nonce_source, source);
        provenance.validate().expect("provenance stays canonical");
        let encoded = serde_json::to_value(&manifest).expect("manifest serializes");
        assert_eq!(
            encoded["provenance"]["launch_nonce_source"].as_str(),
            wire,
            "{encoded}"
        );
    }
    assert_eq!(
        build("plexus")
            .provenance
            .expect("provenance declared")
            .launch_nonce_source,
        None
    );
}

#[test]
fn manifest_events_match_published_names_and_notice_headers() {
    let manifest = build("plexus");
    let declared = manifest.events.as_ref().expect("events are declared");
    let declared_names = declared
        .iter()
        .map(|event| event.name.as_str())
        .collect::<BTreeSet<_>>();
    let published_names = plexus_core::event_key::PUBLISHED_EVENTS
        .iter()
        .map(|event| event.name)
        .collect::<BTreeSet<_>>();
    assert_eq!(declared_names, published_names);

    let event_headers = plexus_core::EventHeaders {
        repo: "owner/repo".to_string(),
        project: Some("project-id".to_string()),
        pr: Some("12".to_string()),
        branch: Some("main".to_string()),
        conclusion: Some("success".to_string()),
        ..Default::default()
    };
    for published in plexus_core::event_key::PUBLISHED_EVENTS {
        for &version in published.versions() {
            let declaration = declared
                .iter()
                .find(|event| event.name == published.name && event.version == u32::from(version))
                .expect("published event is declared");
            assert_eq!(
                declaration.version,
                u32::from(version),
                "{}",
                published.name
            );
            let schema = declaration
                .body_schema
                .as_ref()
                .unwrap_or_else(|| panic!("missing body schema for {} v{version}", published.name));
            let bytes = serde_json::to_vec(schema).unwrap().len();
            assert!(
                schema.is_object() && bytes <= 8192,
                "{} v{version} body schema must be an object of at most 8192 bytes (got {bytes})",
                published.name
            );
            assert_eq!(
                Some(schema),
                plexus_core::event_body_schema::for_event(published.name, version).as_ref(),
                "{} v{version} must describe that version's body",
                published.name
            );
            assert_eq!(
                declaration.headers.contains(&"event_key".to_owned()),
                version == 2
            );
            assert_eq!(
                declaration.headers.iter().any(|name| name == "agent"),
                matches!(
                    published.name,
                    "github_issue_changed"
                        | "github_pr_changed"
                        | plexus_core::event_key::GITHUB_SECURITY_REPORT_SUBMITTED
                        | plexus_core::event_key::PLUGIN_ACCESS_CHANGED
                        | plexus_core::event_key::PLUGIN_SKILLS_CHANGED
                ),
                "agent filter declaration for {} v{version}",
                published.name
            );
            let declared_headers = declaration
                .headers
                .iter()
                .filter(|name| name.as_str() != "event_key")
                .cloned()
                .collect::<BTreeSet<_>>();
            let emitted_headers: BTreeSet<_> = if published.name
                == plexus_core::event_key::PLUGIN_ACCESS_CHANGED
            {
                crate::bus::plugin_access_headers("synthetic-agent", "@cortexkit/plugin-example")
                    .unwrap()
                    .into_iter()
                    .map(|(key, _)| key.to_owned())
                    .collect()
            } else if published.name == plexus_core::event_key::PLUGIN_SKILLS_CHANGED {
                crate::bus::plugin_skills_headers("synthetic-agent")
                    .unwrap()
                    .into_iter()
                    .map(|(key, _)| key.to_owned())
                    .collect()
            } else {
                crate::bus::notice_headers(published.name, &event_headers, Some("synthetic-agent"))
                    .expect("published event")
                    .into_keys()
                    .filter(|name| name != "kind")
                    .collect()
            };
            assert_eq!(
                declared_headers, emitted_headers,
                "header labels for {} must match its notices",
                published.name
            );
        }
    }
}

#[test]
fn manifest_event_declarations_pass_subc_protocol_validation() {
    let wire = serde_json::to_value(build("plexus")).expect("manifest serializes");
    subc_protocol::manifest::validate_hello_event_declarations(&wire)
        .expect("subc-protocol accepts the declared events");
}

/// Every `events` op the facade serves is in the advertised `op` enum.
/// The schema is closed (`additionalProperties: false`), so a schema-
/// validating caller, such as a model's tool call, cannot send an op or
/// field the enum and properties leave out, however well the handler
/// serves it. The served ops are read from the handler's own match arms,
/// so a new op added there without the schema fails here.
#[test]
fn every_served_events_op_and_its_fields_are_advertised() {
    let manifest = build("plexus");
    let ProviderRole::ToolProvider { tools, .. } = &manifest.provides[0] else {
        panic!("plexus must expose a ToolProvider role");
    };
    let schema = &tools
        .iter()
        .find(|tool| tool.name == EVENTS_TOOL)
        .expect("events is advertised")
        .schema;
    let advertised: Vec<&str> = schema["properties"]["op"]["enum"]
        .as_array()
        .expect("op enum")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let marker = "(manifest::EVENTS_TOOL, Some(\"";
    let served: Vec<&str> = include_str!("facade.rs")
        .split(marker)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert!(
        served.len() >= 9,
        "the handler scan found only {served:?}; the match-arm shape changed"
    );
    for op in &served {
        assert!(
            advertised.contains(op),
            "events op {op} is served but missing from the advertised enum {advertised:?}"
        );
    }
    // The schema must declare every field set_deliver_to reads: both
    // spellings of the subscription id, and deliver_to, whose null value
    // clears the target.
    for field in ["subscription_id", "subscription", "deliver_to"] {
        assert!(
            schema["properties"].get(field).is_some(),
            "set_deliver_to reads {field}, which the closed schema must declare"
        );
    }
    assert_eq!(
        schema["properties"]["deliver_to"]["type"],
        json!(["string", "null"]),
        "deliver_to takes an agent id, or null to clear"
    );
}

#[test]
fn advertised_code_search_schema_matches_parser_acceptance() {
    use plexus_core::code_search::CodeSearchQuery;
    let schema = code_search_tool().schema;
    let properties = &schema["properties"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"], json!(["query"]));
    assert_eq!(properties["query"]["type"], "string");
    assert_eq!(properties["query"]["minLength"], 1);
    assert_eq!(properties["query"]["maxLength"], 500);
    assert!(properties["query"].get("pattern").is_none());
    // The limits count characters, not bytes.
    for query in ["x".to_owned(), "x".repeat(500), "xé".repeat(250)] {
        let args = json!({"query":query});
        let parsed = CodeSearchQuery::parse(args.as_object().unwrap()).unwrap();
        assert_eq!(parsed.vendor_args()["query"], args["query"]);
    }
    for field in [
        "regex",
        "match_case",
        "whole_words",
        "repo",
        "path",
        "language",
    ] {
        let kind = match field {
            "repo" | "path" => "string",
            "language" => "array",
            _ => "boolean",
        };
        assert_eq!(properties[field]["type"], json!([kind, "null"]));
        let mut args = json!({"query":"x"});
        args[field] = serde_json::Value::Null;
        let null = CodeSearchQuery::parse(args.as_object().unwrap())
            .unwrap()
            .vendor_args();
        let absent = CodeSearchQuery::parse(json!({"query":"x"}).as_object().unwrap())
            .unwrap()
            .vendor_args();
        assert_eq!(null, absent, "{field}: null is absent");
    }
    for field in ["repo", "path", "language"] {
        let limit = if field == "language" {
            &properties[field]["items"]["maxLength"]
        } else {
            &properties[field]["maxLength"]
        };
        assert_eq!(*limit, 500);
        let mut args = json!({"query":"x"});
        args[field] = if field == "language" {
            json!(["é".repeat(500)])
        } else {
            json!("é".repeat(500))
        };
        assert!(CodeSearchQuery::parse(args.as_object().unwrap()).is_ok());
        args[field] = if field == "language" {
            json!(["é".repeat(501)])
        } else {
            json!("é".repeat(501))
        };
        let refusal = CodeSearchQuery::parse(args.as_object().unwrap())
            .err()
            .unwrap()
            .to_wire();
        assert_eq!(refusal["error"]["field"], field);
    }
    assert_eq!(properties["language"]["maxItems"], 10);
    assert_eq!(properties["language"]["items"]["type"], "string");
    for args in [
        json!({"query":"x","language":[null]}),
        json!({"query":"x","language":vec!["Rust";11]}),
    ] {
        let refusal = CodeSearchQuery::parse(args.as_object().unwrap())
            .err()
            .unwrap()
            .to_wire();
        assert_eq!(refusal["error"]["field"], "language");
    }
    let trimmed =
        CodeSearchQuery::parse(json!({"query":"  needle\t"}).as_object().unwrap()).unwrap();
    assert_eq!(trimmed.vendor_args()["query"], "needle");
    let blank = CodeSearchQuery::parse(json!({"query":" \t\n"}).as_object().unwrap())
        .err()
        .unwrap()
        .to_wire();
    assert_eq!(blank["error"]["code"], "invalid_query");
    assert_eq!(blank["error"]["field"], "query");
}

fn advertised_web_search() -> Tool {
    let manifest = build("plexus");
    let ProviderRole::ToolProvider { tools, .. } = &manifest.provides[0] else {
        panic!("plexus must expose a ToolProvider role");
    };
    tools
        .iter()
        .find(|tool| tool.name == WEB_SEARCH_TOOL)
        .expect("web_search is advertised")
        .clone()
}

#[test]
fn web_search_description_matches_core_fixture() {
    let expected: String = serde_json::from_str(include_str!(
        "../tests/fixtures/core-web-search/description.json"
    ))
    .unwrap();
    assert_eq!(
        advertised_web_search().description,
        Some(expected),
        "web_search description must match the pinned core contract"
    );
}

#[test]
fn web_search_schema_matches_core_fixture_without_agent_assertion() {
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/web-search-card-wait-v1/schema.json"
    ))
    .unwrap();
    let schema = advertised_web_search().schema;
    assert_eq!(
        schema, expected,
        "web_search schema must match the pinned core contract without agent_assertion"
    );
    assert!(schema["properties"].get("agent_assertion").is_none());
}

#[test]
fn all_tool_schemas_exclude_retired_identity_tokens() {
    let manifest = build("plexus");
    let ProviderRole::ToolProvider { tools, .. } = &manifest.provides[0] else {
        panic!("tool-provider role required");
    };
    for tool in tools {
        for field in ["assertion", "agent_assertion"] {
            assert!(
                tool.schema["properties"].get(field).is_none(),
                "{} must not advertise {field}",
                tool.name
            );
        }
        assert_eq!(
            tool.schema["additionalProperties"], false,
            "{} keeps a closed argument schema",
            tool.name
        );
    }
}

/// The privileged ceremony must never appear on the tool surface: anything
/// advertised there is reachable by an agent through the MCP gateway. This
/// fails if a future change moves or copies an admin op into the facade.
#[test]
fn privileged_ops_are_absent_from_the_tool_surface() {
    let manifest = build("plexus");
    let ProviderRole::ToolProvider { tools, .. } = &manifest.provides[0] else {
        panic!("plexus must expose a ToolProvider role");
    };
    for tool in tools {
        assert!(
            !tool.name.contains("admin"),
            "privileged op leaked onto the tool surface: {}",
            tool.name
        );
        let rendered = tool.schema.to_string();
        for privileged in [
            "issue_ticket",
            "grant",
            "revoke_grant",
            "set_policy",
            "list_policies",
            "remove_policy",
            "review_action",
            "repin_action",
            "delete_connection",
            "set_web_search_limit",
            "set_web_search_allowance",
            "handle.import",
            "handle.probe",
            "handle.grant",
            "handle.bind",
        ] {
            assert!(
                !rendered.contains(privileged),
                "tool {} advertises privileged operation {privileged}",
                tool.name
            );
        }
    }
}

#[test]
fn every_phone_operation_has_words_a_person_can_read() {
    let wire = serde_json::to_value(build("plexus")).unwrap();
    let rows = wire["provider_declarations"]["callosum"]["phone_operations"]
        .as_array()
        .expect("phone operations");
    let mut titles = std::collections::BTreeSet::new();
    assert_eq!(rows.len(), 21);
    for row in rows {
        // Connected Devices ignores a longer text and falls back to the name.
        for (field, limit) in [("title", 60), ("description", 120)] {
            let text = row[field].as_str().unwrap_or_default();
            assert!(
                (1..=limit).contains(&text.chars().count()),
                "{field}: {row}"
            );
        }
        assert!(titles.insert(row["title"].as_str().unwrap()), "{row}");
    }
}
/// Connected Devices leaves a watch out of what it offers to a phone or another
/// computer if the module takes one management request at a time.
#[test]
fn a_watch_reaches_phones_and_other_computers() {
    let wire = serde_json::to_value(build("plexus")).unwrap();
    let watches = wire["operation_delivery"].as_object().unwrap();
    let offered = wire["provider_declarations"]["callosum"]["phone_operations"]
        .as_array()
        .unwrap();
    for watch in [crate::connections_app::WATCH, crate::mail::WATCH] {
        assert_eq!(watches[watch], "watch");
        assert!(offered.iter().any(|row| row["name"] == watch));
    }
    let management = wire["provides"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["role"] == "management_surface")
        .unwrap();
    assert_ne!(management["concurrency"], "serial");
}

/// The vault reads exactly this shape. Anything wider would hand Plexus records
/// it has no use for, above all the private keys of the Fonsos' bots: those it
/// only lists, to find new bots. The two exact names are the credentials of the
/// webhook relay.
#[test]
fn declares_only_the_vault_groups_plexus_reads() {
    let manifest = serde_json::to_value(build("plexus")).unwrap();
    assert_eq!(
        manifest["provider_declarations"]["claustrum"],
        json!({"v":1,"grants":[
            {"category":"connector","operation":"read"},
            {"category":"connector","operation":"list"},
            {"category":"web-search","operation":"read"},
            {"category":"github-app-native","operation":"list"},
            {"exact":"relay-own:github","operation":"read"},
            {"exact":"relay-own:github-apps","operation":"read"},
            {"exact":"relay:github","operation":"read"},
            {"exact":"relay:github-apps","operation":"read"}
        ]})
    );
    assert_eq!(manifest["hosts_third_party_code"], false);
}
