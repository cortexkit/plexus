use super::*;
use crate::manifest::{CODE_SEARCH_TOOL, WEB_SEARCH_TOOL};
use crate::recv_within;
use serde_json::json;
use test_support::Event;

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
fn tool_display_query_label_normalizes_and_bounds_redacted_text() {
    assert_eq!(query_label("  \t\r\n\u{200d}\u{1b}  "), None);
    assert_eq!(
        query_label("  café  \t\nlan\u{0000}g\u{200d}uage  ").as_deref(),
        Some("café language")
    );
    assert_eq!(
        query_label("docs for gh\u{200d}p_abcdefghijklmnop").as_deref(),
        Some("docs for [redacted]")
    );

    let exact = "界".repeat(200);
    assert_eq!(query_label(&exact).as_deref(), Some(exact.as_str()));

    let prefix = "界".repeat(184);
    assert_eq!(
        query_label(&format!(" {prefix} ghp_abcdefghijklmnop trailing ")),
        Some(format!("{prefix} [redacted] tra…"))
    );
}

#[test]
fn tool_display_write_uses_direct_and_relay_call_identity() {
    let produced = json!({"result":{"matches":[],"truncated":false}});
    let served = json!({"isError":false});
    let direct = write_for_call(
        json!({
            "call_key":"direct-key",
            "schema_pin":CODE_SEARCH_PIN,
            "arguments":{"query":42},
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
    assert!(!direct.body.contains_key("query"));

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
        "arguments":{"query":"  utf8 check  "},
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
    assert_eq!(relayed.body["query"], "utf8 check");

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
fn tool_display_logs_skips_once_without_call_content() {
    const TEST: &str = "tool_display::tests::tool_display_logs_skips_once_without_call_content";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = crate::bounded::child_output(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("PLEXUS_LOG_STDERR_CHILD", "1"),
            "display diagnostics child",
        )
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let skips: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("search display write skipped:"))
            .collect();
        assert_eq!(skips.len(), 7, "{stderr}");
        for (line, (principal, reason)) in skips.into_iter().zip([
            ("reserved:broca", "schema_pin is missing"),
            ("direct", "schema_pin is missing"),
            (
                "direct",
                "call_key is missing call_key_present=false schema_pin_present=true origin_present=false",
            ),
            (
                "reserved:broca",
                "call_key is missing call_key_present=true schema_pin_present=false origin_present=true",
            ),
            ("direct", "no served search view matches the schema pin"),
            ("direct", "display server refused the write"),
            ("reserved:broca", "display server refused the write"),
        ]) {
            crate::test_logging::assert_diagnostic(
                line,
                cortexkit_log::ParsedLevel::Info,
                "plexus.wire",
                &format!("search display write skipped: principal={principal} reason={reason}"),
            );
        }
        assert!(!stderr.contains("private-"), "{stderr}");
        return;
    }

    crate::test_logging::init_child();
    let runner = Principal::Reserved {
        module_id: "broca".into(),
    };
    for (principal, object) in [
        (&runner, json!({"call_key":"private-no-pin"})),
        (
            &runner,
            json!({"call_key":"private-null-pin","schema_pin":null}),
        ),
        (&Principal::Direct, json!({"call_key":"private-no-pin"})),
        (
            &Principal::Direct,
            json!({"schema_pin":"private-keyless-pin"}),
        ),
        (&Principal::Direct, json!({"origin":null})),
        (&runner, json!({"call_key":null,"origin":null})),
        (&runner, json!({})),
        (
            &Principal::Direct,
            json!({"call_key":"private-key","schema_pin":"private-unknown-pin"}),
        ),
        (
            &Principal::Direct,
            json!({"call_key":"private-other-key","schema_pin":"private-other-pin"}),
        ),
    ] {
        assert!(write_for_call(
            object.as_object().unwrap(),
            principal,
            CODE_SEARCH_TOOL,
            &json!({"result":{"matches":[]}}),
            &json!({"isError":false}),
            Duration::ZERO,
        )
        .is_none());
    }
    let (peer, _events) = test_support::stub(test_support::display_catalog(&["occipital"]));
    peer.refuse_writes("private-peer-code");
    let discovery = DisplayDiscovery::default();
    for principal in [&Principal::Direct, &runner] {
        for key in ["private-first", "private-second"] {
            write_record(peer.as_ref(), &discovery, principal, discovery_write(key));
        }
    }
}

#[test]
fn tool_display_logs_unexpected_reply_once_per_principal_and_outcome() {
    const TEST: &str =
        "tool_display::tests::tool_display_logs_unexpected_reply_once_per_principal_and_outcome";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = crate::bounded::child_output(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("PLEXUS_LOG_STDERR_CHILD", "1"),
            "display reply diagnostics child",
        )
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("search display write unexpected reply:"))
            .collect();
        let expected = [
            r#"principal=direct result="duplicate""#,
            r#"principal=reserved:broca result="duplicate""#,
            r#"principal=reserved:broca error_code="invalid_params""#,
            "principal=reserved:broca result=<object>",
            "principal=reserved:broca result=<redacted>",
        ];
        assert_eq!(lines.len(), expected.len(), "{stderr}");
        for (line, outcome) in lines.into_iter().zip(expected) {
            crate::test_logging::assert_diagnostic(
                line,
                cortexkit_log::ParsedLevel::Info,
                "plexus.wire",
                &format!("search display write unexpected reply: {outcome}"),
            );
        }
        assert!(!stderr.contains("private-"), "{stderr}");
        return;
    }

    crate::test_logging::init_child();
    let runner = Principal::Reserved {
        module_id: "broca".into(),
    };
    let (peer, _events) = test_support::stub(test_support::display_catalog(&["occipital"]));
    let discovery = DisplayDiscovery::default();
    for (principal, reply) in [
        (&Principal::Direct, json!({"result":"stored"})),
        (&Principal::Direct, json!({"result":"duplicate"})),
        (&runner, json!({"result":"duplicate"})),
        (
            &runner,
            json!({"error":{"code":"invalid_params","message":"private-message","detail":"private-detail"}}),
        ),
        (&runner, json!({"result":{"body":"private-body"}})),
        (&runner, json!({"result":"private-result with spaces"})),
    ] {
        peer.reply_to_writes(reply);
        for key in ["private-first", "private-second"] {
            write_record(peer.as_ref(), &discovery, principal, discovery_write(key));
        }
    }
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
    write_record(
        peer.as_ref(),
        &DisplayDiscovery::default(),
        &Principal::Direct,
        write,
    );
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
            "catalog.reply.json",
            "catalog.request.json",
            "code-search-refused.json",
            "code-search-results.json",
            "code-search-zero.json",
            "views.reply.json",
            "web-search-refused-redacted.json",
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

fn discovery_write(call_key: &str) -> DisplayWrite {
    DisplayWrite::new(
        Principal::Direct,
        call_key,
        DisplayKind::Record,
        CODE_SEARCH_PIN,
        record_body(
            CODE_SEARCH_TOOL,
            &json!({"result":{"matches":[],"truncated":false}}),
            &json!({"isError":false}),
            Duration::ZERO,
        ),
    )
}

fn drain_events(events: &mut tokio::sync::mpsc::UnboundedReceiver<Event>) -> (usize, usize, usize) {
    std::iter::from_fn(|| events.try_recv().ok()).fold(
        (0, 0, 0),
        |(catalog, writes, finished), event| match event {
            Event::Catalog => (catalog + 1, writes, finished),
            Event::Write { .. } => (catalog, writes + 1, finished),
            Event::Finished => (catalog, writes, finished + 1),
        },
    )
}

#[test]
fn tool_display_start_obeys_the_display_servers_advertised_limits() {
    use test_support::{display_catalog, stub};

    for (limit, expected) in [(None, 0), (Some(1), 0), (Some(MAX_RECORD_BYTES), 1)] {
        let (peer, mut events) = stub(display_catalog(&["occipital"]));
        if let Some(limit) = limit {
            peer.serve_starts(limit);
        }
        write_start(
            peer.as_ref(),
            &DisplayDiscovery::default(),
            &Principal::Direct,
            code_start(),
            &AtomicBool::new(false),
        );
        assert_eq!(
            drain_events(&mut events),
            (1, expected, expected),
            "{limit:?}"
        );
    }
}

#[tokio::test]
async fn tool_display_skips_a_start_when_the_search_ends_during_discovery() {
    use test_support::{display_catalog, stub};

    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    peer.serve_starts(MAX_RECORD_BYTES);
    let release = peer.block_catalogs();
    let ended = Arc::new(AtomicBool::new(false));
    let search = SearchStart(Arc::clone(&ended));
    let start = tokio::task::spawn_blocking(move || {
        write_start(
            peer.as_ref(),
            &DisplayDiscovery::default(),
            &Principal::Direct,
            code_start(),
            &ended,
        );
    });
    let event = tokio::time::timeout(Duration::from_secs(5), events.recv()).await;
    assert!(matches!(event, Ok(Some(Event::Catalog))));
    drop(search);
    release.send(()).unwrap();
    start.await.unwrap();
    assert_eq!(drain_events(&mut events), (0, 0, 0));
}

fn code_start() -> DisplayWrite {
    write_for_body(
        json!({
            "name": CODE_SEARCH_TOOL,
            "call_key": "code-start",
            "schema_pin": CODE_SEARCH_PIN,
            "arguments": {"query":"  pub fn with_capacity  "},
        })
        .as_object()
        .unwrap(),
        &Principal::Direct,
        DisplayKind::Start,
        Map::new,
    )
    .unwrap()
}

#[test]
fn tool_display_discovery_reuses_one_catalog_read_within_sixty_seconds() {
    use test_support::{display_catalog, stub};

    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    let discovery = DisplayDiscovery::default();
    for key in ["first", "second"] {
        write_record(
            peer.as_ref(),
            &discovery,
            &Principal::Direct,
            discovery_write(key),
        );
    }
    assert_eq!(drain_events(&mut events), (1, 2, 2));
}

#[test]
fn tool_display_discovery_refusal_forces_a_fresh_read() {
    use test_support::{display_catalog, stub};

    for code in [
        subc_protocol::error_codes::UNKNOWN_MODULE,
        subc_protocol::error_codes::TARGET_UNAVAILABLE,
        subc_protocol::error_codes::MODULE_WARMING,
    ] {
        let (peer, mut events) = stub(display_catalog(&["occipital"]));
        let discovery = DisplayDiscovery::default();
        write_record(
            peer.as_ref(),
            &discovery,
            &Principal::Direct,
            discovery_write("first"),
        );
        peer.refuse_writes(code);
        write_record(
            peer.as_ref(),
            &discovery,
            &Principal::Direct,
            discovery_write("refused"),
        );
        write_record(
            peer.as_ref(),
            &discovery,
            &Principal::Direct,
            discovery_write("after-refusal"),
        );
        assert_eq!(drain_events(&mut events), (2, 3, 3), "{code}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_display_discovery_concurrent_writes_share_one_catalog_read() {
    use test_support::{display_catalog, stub, Event};

    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    let release = peer.block_catalogs();
    let discovery = Arc::new(DisplayDiscovery::default());
    let first = {
        let peer = Arc::clone(&peer);
        let discovery = Arc::clone(&discovery);
        std::thread::spawn(move || {
            write_record(
                peer.as_ref(),
                discovery.as_ref(),
                &Principal::Direct,
                discovery_write("first"),
            );
        })
    };
    assert!(matches!(
        recv_within(
            events.recv(),
            std::time::Duration::from_secs(5),
            "first catalog read"
        )
        .await,
        Event::Catalog
    ));
    let second = {
        let peer = Arc::clone(&peer);
        let discovery = Arc::clone(&discovery);
        std::thread::spawn(move || {
            write_record(
                peer.as_ref(),
                discovery.as_ref(),
                &Principal::Direct,
                discovery_write("second"),
            );
        })
    };
    // A second release also frees an incorrect second reader, so a broken
    // implementation fails the count instead of hanging the test.
    let _ = release.send(());
    let _ = release.send(());
    crate::blocking_section(|| {
        first.join().unwrap();
        second.join().unwrap();
    });
    assert_eq!(drain_events(&mut events), (0, 2, 2));
}

#[test]
fn tool_display_discovery_reads_again_after_sixty_seconds() {
    use test_support::{display_catalog, stub};

    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    let discovery = DisplayDiscovery::default();
    write_record(
        peer.as_ref(),
        &discovery,
        &Principal::Direct,
        discovery_write("first"),
    );
    discovery.lock().entry.as_mut().unwrap().completed =
        Instant::now() - DISCOVERY_TTL - Duration::from_millis(1);
    write_record(
        peer.as_ref(),
        &discovery,
        &Principal::Direct,
        discovery_write("expired"),
    );
    assert_eq!(drain_events(&mut events), (2, 2, 2));
}

#[test]
fn tool_display_discovery_caches_missing_and_ambiguous_outcomes() {
    use test_support::{display_catalog, stub};

    for modules in [display_catalog(&[]), display_catalog(&["one", "two"])] {
        let (peer, mut events) = stub(modules.clone());
        let discovery = DisplayDiscovery::default();
        for key in ["first", "second"] {
            write_record(
                peer.as_ref(),
                &discovery,
                &Principal::Direct,
                discovery_write(key),
            );
        }
        assert_eq!(drain_events(&mut events), (1, 0, 0), "{modules}");
    }
}
