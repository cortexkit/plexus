use super::*;
use crate::manifest::{CODE_SEARCH_TOOL, WEB_SEARCH_TOOL};
use serde_json::json;

#[test]
fn tool_display_record_shapes_fit_their_view_schemas() {
    let web = record_body(
        WEB_SEARCH_TOOL,
        &json!({"result":{"results":[{}, {}],"backend":"exa","cached":false}}),
        &json!({"isError":false}),
        std::time::Duration::from_millis(17),
    );
    assert_eq!(
        web,
        json!({
            "durationMs":17,
            "outcome":"success",
            "results":2,
            "provider":"exa"
        })
        .as_object()
        .unwrap()
        .clone()
    );

    let code = record_body(
        CODE_SEARCH_TOOL,
        &json!({"result":{"matches":[],"truncated":false}}),
        &json!({"isError":false}),
        std::time::Duration::ZERO,
    );
    assert_eq!(code["durationMs"], 0);
    assert_eq!(code["outcome"], "success");
    assert_eq!(code["matches"], 0);
    assert!(code.get("provider").is_none());

    let refused = record_body(
        WEB_SEARCH_TOOL,
        &json!({"error":{"code":"rate_limited","retry_after_ms":1000}}),
        &json!({"isError":true,"errorCode":"rate_limited"}),
        std::time::Duration::from_millis(3),
    );
    assert_eq!(refused["outcome"], "error");
    assert_eq!(refused["refusal"], "rate_limited");
    assert_eq!(refused["retryable"], true);
    assert!(refused.get("results").is_none());
    assert!(refused.get("query").is_none());

    let partial = record_body(
        CODE_SEARCH_TOOL,
        &json!({"result":{"matches":[{}],"truncated":true}}),
        &json!({"isError":false}),
        Duration::from_millis(4),
    );
    assert_eq!(partial["outcome"], "partial");
    assert_eq!(partial["matches"], 1);

    let held = record_body(
        WEB_SEARCH_TOOL,
        &json!({"error":{"code":"access_pending"}}),
        &json!({"isError":true,"errorCode":"access_pending"}),
        Duration::from_millis(5),
    );
    assert_eq!(held["outcome"], "held");
    assert!(held.get("refusal").is_none());
    assert!(held.get("retryable").is_none());

    let final_error = record_body(
        WEB_SEARCH_TOOL,
        &json!({"result":{"results":[{}],"backend":"exa"}}),
        &json!({"isError":true,"errorCode":"response_too_large"}),
        Duration::from_millis(6),
    );
    assert_eq!(final_error["outcome"], "error");
    assert_eq!(final_error["refusal"], "response_too_large");
    assert_eq!(final_error["retryable"], false);
    assert_eq!(final_error["provider"], "exa");

    let no_answer = record_body(
        WEB_SEARCH_TOOL,
        &json!({"error":{"code":"backend_unavailable","backend":"routing"}}),
        &json!({"isError":true,"errorCode":"backend_unavailable"}),
        Duration::ZERO,
    );
    assert!(no_answer.get("provider").is_none());
}

#[test]
fn tool_display_write_uses_direct_and_relay_call_identity() {
    let produced = json!({"result":{"matches":[],"truncated":false}});
    let served = json!({"isError":false});
    let direct = write_for_call(
        json!({
            "call_key":"direct-key",
            "schema_pin":CODE_SEARCH_PIN,
        })
        .as_object()
        .unwrap(),
        &Principal::Direct,
        CODE_SEARCH_TOOL,
        &produced,
        &served,
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(direct.runner, Principal::Direct);
    assert_eq!(direct.call_key, "direct-key");
    assert_eq!(direct.schema_pin, CODE_SEARCH_PIN);

    let origin = subc_protocol::tool_call::CallOrigin::new(
        Principal::Reserved {
            module_id: "broca".to_owned(),
        },
        "origin-key",
    )
    .with_schema_pin(CODE_SEARCH_PIN);
    let relayed = json!({
        "call_key":"forwarder-key",
        "schema_pin":"tp1:ignored:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1",
        "origin":origin,
    });
    let object = relayed.as_object().unwrap();
    crate::routes::relay_origin_of(object).unwrap();
    let relayed = write_for_call(
        object,
        &Principal::Reserved {
            module_id: "prefrontal".to_owned(),
        },
        CODE_SEARCH_TOOL,
        &produced,
        &served,
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(
        relayed.runner,
        Principal::Reserved {
            module_id: "broca".to_owned()
        }
    );
    assert_eq!(relayed.call_key, "origin-key");
    assert_eq!(relayed.schema_pin, CODE_SEARCH_PIN);

    for missing in [
        json!({"schema_pin":CODE_SEARCH_PIN}),
        json!({"call_key":"unpinned"}),
        json!({"call_key":"unknown","schema_pin":"tp1:unknown:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1"}),
    ] {
        assert!(write_for_call(
            missing.as_object().unwrap(),
            &Principal::Direct,
            CODE_SEARCH_TOOL,
            &produced,
            &served,
            Duration::ZERO,
        )
        .is_none());
    }
}

#[test]
fn tool_display_requires_exactly_one_live_display_module() {
    use test_support::display_catalog;

    assert_eq!(
        display_module(&display_catalog(&["occipital"])).as_deref(),
        Some("occipital")
    );
    assert!(display_module(&display_catalog(&[])).is_none());
    assert!(display_module(&display_catalog(&["one", "two"])).is_none());
    let mut stopped = display_catalog(&["occipital"]);
    stopped[0]["state"] = Value::from("stopped");
    assert!(display_module(&stopped).is_none());
}

#[test]
fn tool_display_conflict_is_an_expected_single_write() {
    use test_support::{display_catalog, stub, Event};

    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    peer.refuse_writes(DISPLAY_WRITE_CONFLICT);
    let write = DisplayWrite::new(
        Principal::Direct,
        "conflict-key",
        DisplayKind::Record,
        CODE_SEARCH_PIN,
        record_body(
            CODE_SEARCH_TOOL,
            &json!({"result":{"matches":[],"truncated":false}}),
            &json!({"isError":false}),
            Duration::ZERO,
        ),
    );
    write_record(peer.as_ref(), write);
    assert!(matches!(events.try_recv().unwrap(), Event::Catalog));
    assert!(matches!(events.try_recv().unwrap(), Event::Write { .. }));
    assert!(matches!(events.try_recv().unwrap(), Event::Finished));
    assert!(events.try_recv().is_err(), "a conflict is not retried");
}

#[test]
fn tool_display_sample_checksums_and_directory_are_pinned() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plexus-tool-views-v1");
    let mut members: Vec<String> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .file_name()
                .into_string()
                .expect("sample names are UTF-8")
        })
        .collect();
    members.sort();
    assert_eq!(
        members,
        [
            "README.md",
            "SHA256SUMS",
            "code-search-refused.json",
            "code-search-results.json",
            "code-search-zero.json",
            "views.reply.json",
            "web-search-refused.json",
            "web-search-results.json",
            "web-search-zero.json",
        ]
    );
    let mut sums = String::new();
    for filename in members.iter().filter(|name| name.ends_with(".json")) {
        let bytes = std::fs::read(directory.join(filename)).unwrap();
        sums.push_str(&format!(
            "{}  {filename}\n",
            plexus_core::jcs::sha256_hex(&bytes)
        ));
    }
    assert_eq!(
        sums,
        include_str!("../tests/fixtures/plexus-tool-views-v1/SHA256SUMS")
    );
}
