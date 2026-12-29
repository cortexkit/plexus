use super::*;

#[test]
fn declaration_matches_schema_rules_and_wire_fixture() {
    let config_home = Scratch::directory("settings-declaration");
    let declaration = config_declaration(config_home.path(), "plexus").unwrap();
    let schema = Schema::new(declaration.schema.clone()).unwrap();
    assert_eq!(
        schema.defaults(),
        json!({
            "audit_retention_days": 30,
            "catalog_dir": "catalog",
            "confirm": {"repeat_choices": true},
            "approvals": {"ask_first_writes": "ask", "remote_reads": "ask", "card_check": "tap"}
        })
    );
    assert_eq!(schema.normalized()["unevaluatedProperties"], false);
    // The desktop Settings page heads the page with the root title and labels
    // each setting with its title, falling back to the raw key without one.
    assert_eq!(declaration.schema["title"], "Service Connections");
    for (field, kind, apply, title) in [
        (
            "audit_retention_days",
            "integer",
            "live",
            "Keep the history (days)",
        ),
        (
            "catalog_dir",
            "string",
            "module_restart",
            "Folder with the service descriptions",
        ),
    ] {
        let property = &declaration.schema["properties"][field];
        assert_eq!(property["title"], title);
        assert_eq!(property["type"], kind);
        assert_eq!(property["x-ck-apply"], apply);
        assert_eq!(property["x-ck-layers"], json!(["user"]));
        assert!(property["description"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
    }
    for (path, values) in [
        ("/confirm/properties/repeat_choices", json!([false, true])),
        (
            "/approvals/properties/ask_first_writes",
            json!(["allow", "ask"]),
        ),
        (
            "/approvals/properties/remote_reads",
            json!(["allow", "ask"]),
        ),
    ] {
        let property = declaration.schema["properties"].pointer(path).unwrap();
        assert_eq!(property["x-ck-bound"], "raise_only", "{path}");
        assert_eq!(property["x-ck-ordering"], values, "{path}");
        assert_eq!(property["x-ck-apply"], "live", "{path}");
    }
    // PLEXUS_REGENERATE_SETTINGS_FIXTURE=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib declaration_matches_schema_rules_and_wire_fixture
    if std::env::var_os("PLEXUS_REGENERATE_SETTINGS_FIXTURE").is_some() {
        let declaration = config_declaration(Path::new("/operator/config"), "plexus").unwrap();
        let payload = serde_json::to_string(&declaration).unwrap();
        std::fs::write(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/settings/config-declare.json"),
            format!("{payload}\n"),
        )
        .unwrap();
        return;
    }
    let expected = include_str!("../../tests/fixtures/settings/config-declare.json");
    let user_file = config_home.join("cortexkit").join("plexus.jsonc");
    let user_file = serde_json::to_string(user_file.to_str().unwrap()).unwrap();
    // Substitute only the platform-specific path; compare the rest byte for byte.
    let expected = expected.trim_end().replacen(
        r#""/operator/config/cortexkit/plexus.jsonc""#,
        &user_file,
        1,
    );
    assert_eq!(serde_json::to_string(&declaration).unwrap(), expected);
}

#[test]
fn only_ask_first_writes_declares_all_four_safety_levels() {
    fn safety_mark_count(value: &Value) -> usize {
        match value {
            Value::Object(fields) => {
                usize::from(fields.contains_key("x-ck-safety"))
                    + fields.values().map(safety_mark_count).sum::<usize>()
            }
            Value::Array(items) => items.iter().map(safety_mark_count).sum(),
            _ => 0,
        }
    }

    let schema = settings_schema();
    let mark = schema
        .pointer("/properties/approvals/properties/ask_first_writes/x-ck-safety")
        .expect("ask_first_writes must declare the safety presets");
    let ask =
        json!({"value": "ask", "line": "Fonsos ask you before they change something at a service"});
    assert_eq!(
        mark,
        &json!({
            "open": {"value": "allow", "line": "Fonsos change things at services without asking; deleting and emails still ask"},
            "balanced": ask,
            "careful": ask,
            "locked": ask,
        })
    );
    assert_eq!(safety_mark_count(&schema), 1);
    // `ck` and the apps work the safety level out from the values, and a new
    // computer starts at Balanced. Another default would show no level there.
    assert_eq!(
        schema.pointer("/properties/approvals/properties/ask_first_writes/default"),
        Some(&mark["balanced"]["value"])
    );
}

#[test]
fn review_reports_each_safety_setting_as_live() {
    let reply = review(
        br#"{"confirm":{"repeat_choices":false},"approvals":{"ask_first_writes":"allow","remote_reads":"allow"}}"#,
        None,
    );
    assert!(reply.refusals.is_empty(), "{:?}", reply.refusals);
    for (path, expected) in [
        ("/confirm/repeat_choices", json!(false)),
        ("/approvals/ask_first_writes", json!("allow")),
        ("/approvals/remote_reads", json!("allow")),
    ] {
        let change = reply
            .fields
            .iter()
            .find(|field| field.path == path)
            .unwrap();
        assert_eq!(change.apply, ApplyKind::Live, "{path}");
        assert_eq!(change.new, RecordedValue::new(expected), "{path}");
    }
}

#[test]
fn settings_docs_cover_declared_schema() {
    let page = include_str!("../../../../docs/module/plexus.md");
    let mut public_schema = settings_schema();
    let approvals = public_schema
        .pointer_mut("/properties/approvals/properties")
        .unwrap()
        .as_object_mut()
        .unwrap();
    approvals.retain(|_, property| property["x-ck-hidden"] != true);
    let coverage = subc_config::settings_coverage(&public_schema, page).unwrap();
    assert!(coverage.section_found, "missing ## Settings section");
    assert!(
        coverage.missing.is_empty() && coverage.unknown.is_empty() && coverage.duplicate.is_empty(),
        "settings headings: missing {:?}, unknown {:?}, duplicate {:?}",
        coverage.missing,
        coverage.unknown,
        coverage.duplicate
    );
}

/// The customer page names the search providers that this program can use.
#[test]
fn docs_page_names_every_web_search_provider() {
    use plexus_core::web_search::providers::{searchable_titles, SEARCH_ROUTES};
    let page = include_str!("../../../../docs/module/plexus.md");
    for expected in [
        format!("{} web search providers", SEARCH_ROUTES.len()),
        format!("This works for {}.", searchable_titles()),
    ] {
        assert!(page.contains(&expected), "the page must say: {expected}");
    }
}

fn review(bytes: &[u8], base: Option<ConfigView>) -> ConfigReviewReply {
    config_review(
        "plexus",
        ConfigReviewRequest::new(
            base.as_ref().map_or(0, |view| view.generation),
            vec![ConfigLayerSnapshot::file(
                "plexus",
                ConfigLayer::User,
                "/operator/config/cortexkit/plexus.jsonc",
                Some(bytes.to_vec()),
            )],
            base,
        ),
    )
}

#[test]
fn review_refuses_each_invalid_field_at_its_pointer() {
    for (input, pointer) in [
        (r#"{"audit_retention_days":6}"#, "/audit_retention_days"),
        (r#"{"audit_retention_days":7}"#, "/audit_retention_days"),
        (r#"{"audit_retention_days":"30"}"#, "/audit_retention_days"),
        (r#"{"catalog_dir":42}"#, "/catalog_dir"),
        (
            r#"{"confirm":{"repeat_choices":"false"}}"#,
            "/confirm/repeat_choices",
        ),
        (
            r#"{"approvals":{"card_check":"id"}}"#,
            "/approvals/card_check",
        ),
        (r#"{"unknown":true}"#, "/unknown"),
    ] {
        let reply = review(input.as_bytes(), None);
        assert!(reply.fields.is_empty(), "{input}");
        assert_eq!(reply.refusals.len(), 1, "{input}");
        assert_eq!(reply.refusals[0].code, "value_invalid", "{input}");
        assert_eq!(reply.refusals[0].paths, [pointer], "{input}");
    }
}

#[test]
fn review_preserves_old_values_and_reports_source_only_changes() {
    let before = ConfigView::new(
        3,
        json!({
            "audit_retention_days":30,"catalog_dir":"old",
            "confirm":{"repeat_choices":true},
            "approvals":{"ask_first_writes":"ask","remote_reads":"ask"}
        }),
        [
            ("/audit_retention_days".into(), Layer::Default),
            ("/catalog_dir".into(), Layer::User),
        ]
        .into(),
        vec![],
        ConfigStatus::Active,
    );
    let reply = review(
        b"{ // retain the default explicitly\n\"audit_retention_days\":30,}",
        Some(before),
    );
    assert!(reply.refusals.is_empty());
    assert_eq!(reply.fields.len(), 2);
    let retention = &reply.fields[0];
    assert_eq!(retention.path, "/audit_retention_days");
    assert_eq!(retention.apply, ApplyKind::Live);
    assert_eq!(retention.old, retention.new);
    assert_eq!(
        (retention.old_source, retention.new_source),
        (Layer::Default, Layer::User)
    );
    let catalog = &reply.fields[1];
    assert_eq!(catalog.path, "/catalog_dir");
    assert_eq!(catalog.apply, ApplyKind::ModuleRestart);
    assert_eq!(catalog.old, RecordedValue::new(json!("old")));
    assert_eq!(catalog.new, RecordedValue::new(json!("catalog")));
    assert_eq!(
        (catalog.old_source, catalog.new_source),
        (Layer::User, Layer::Default)
    );
}

#[test]
fn applied_repeat_choice_setting_changes_live_confirmation_and_can_be_reset() {
    let scratch = Scratch::database("managed-repeat-choice");
    let store = Arc::new(crate::test_support::open_file_store(scratch.path()));
    let state = ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(store),
    };
    let live = LiveSettings {
        catalog_dir: scratch.owned_directory().join("catalog"),
        audit_retention: AuditRetention::new(30 * AUDIT_MILLIS_PER_DAY),
        safety: state.runtime.engine.safety_settings().clone(),
        pending_report: None,
    };
    assert!(operator_confirmation::should_prompt(&state, true));
    for repeat in [false, true] {
        live.apply(&ConfigView::new(
            1,
            json!({"catalog_dir":"catalog","audit_retention_days":30,"confirm":{"repeat_choices":repeat}}),
            Default::default(), vec![], ConfigStatus::Pending,
        ), Some(scratch.owned_directory())).unwrap();
        assert_eq!(operator_confirmation::should_prompt(&state, true), repeat);
        assert!(operator_confirmation::should_prompt(&state, false));
    }
}

#[test]
fn saved_card_check_is_hidden_and_does_not_block_other_settings() {
    let data_dir = Scratch::directory("previous-saved-settings");
    let settings = data_dir.join("plexus.jsonc");
    let saved = br#"{
        // Only Approvals decides whether everyday cards need a check now.
        "audit_retention_days": 12,
        "approvals": {"card_check": "tap_and_id", "remote_reads": "allow"}
    }"#;
    std::fs::write(&settings, saved).unwrap();
    let boot = offline_boot_settings(&settings, "plexus", data_dir.path()).unwrap();
    assert_eq!(boot.catalog_dir, data_dir.join("catalog"));
    assert_eq!(boot.audit_window_ms, 12 * AUDIT_MILLIS_PER_DAY);
    assert!(boot.safety.allow_remote_reads);

    let schema = settings_schema();
    let retired = &schema["properties"]["approvals"]["properties"]["card_check"];
    assert_eq!(retired["x-ck-hidden"], true);
    assert!(retired.get("x-ck-safety").is_none());
    let reply = review(saved, None);
    assert!(reply.refusals.is_empty(), "{:?}", reply.refusals);
    assert!(reply
        .fields
        .iter()
        .any(|field| field.path == "/approvals/remote_reads"
            && field.new == RecordedValue::new(json!("allow"))));
    assert!(reply
        .fields
        .iter()
        .all(|field| field.path != "/approvals/card_check"));
}

#[test]
fn applied_retention_reaches_the_running_schedulers_next_pass() {
    let scratch = Scratch::database("managed-retention");
    let store = Arc::new(crate::test_support::open_file_store(scratch.path()));
    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    let now = plexus_core::storage::now_ms();
    for (age_days, reason) in [(12, "over-the-new-window"), (3, "inside-the-new-window")] {
        db.execute("INSERT INTO audit_journal (ts, principal, actor, acting_principal, decision, reason_code) VALUES (?1, 'direct', 'test', 'direct', 'allow', ?2)",
            rusqlite::params![now - age_days * AUDIT_MILLIS_PER_DAY, reason]).unwrap();
    }
    assert_eq!(store.list_audit("direct").unwrap().len(), 2);
    let state = Arc::new(ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(Arc::clone(&store)),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let window = AuditRetention::new(30 * AUDIT_MILLIS_PER_DAY);
        let (stop, rx) = mpsc::channel(1);
        let task = spawn_trigger_scheduler_every(
            // The first pass is immediate; do not let a later tick prune the row.
            crate::bounded::HANG_GUARD * 2,
            Arc::clone(&state),
            rx,
            window.clone(),
        );
        // The scheduler captured the old window at construction, but has not
        // reached its first housekeeping pass on this current-thread runtime.
        let delivered = ConfigView::new(
            1,
            json!({"catalog_dir":"catalog","audit_retention_days":8}),
            Default::default(),
            vec![],
            ConfigStatus::Pending,
        );
        let module_data = scratch.owned_directory();
        let live = LiveSettings {
            catalog_dir: module_data.join("catalog"),
            audit_retention: window,
            safety: state.runtime.engine.safety_settings().clone(),
            pending_report: None,
        };
        live.apply(&delivered, Some(module_data)).unwrap();
        tokio::time::timeout(crate::bounded::HANG_GUARD, async {
            loop {
                let count = store.list_audit("direct").unwrap().len();
                if count != 2 {
                    assert_eq!(count, 1);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the scheduler did not prune the row outside the applied window");
        drop(stop);
        task.await.unwrap();
    });
}
