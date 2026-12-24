mod security_report_tests {
    use super::*;
    use cortexkit_bus_naming::AccountNames;
    use plexus_core::event_key::{derive_event_key, GITHUB_SECURITY_REPORT_SUBMITTED};
    use plexus_core::storage::event_outbox::{EventLookupOutcome, EventReader};
    use plexus_core::storage::hub_events::HubConsumeOutcome;
    use plexus_core::storage::relay::{
        AppRelayMetadata, CommitOutcome, DropReason, Event, Hello, GITHUB_APPS_SOURCE,
    };
    use plexus_core::GrantInput;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use subc_protocol::Principal;
    use tracing_subscriber::layer::SubscriberExt;

    const ADVISORY_REPO: &str = "example-org/example";
    const ADVISORY_REPO_ID: i64 = 2002;
    const SAMPLE_GHSA: &str = "GHSA-2222-3333-4444";
    const SAMPLE_RECEIVED_AT: &str = "2026-12-23T10:00:05.000Z";
    const ORG_APP_ID: i64 = 42;
    const BOUND_AGENT: &str = "agent-example";

    fn shortened_sample() -> Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/github-security-report-v1/webhook-shortened.json"
        ))
        .unwrap()
    }

    fn full_sample() -> Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/github-security-report-v1/webhook-full.json"
        ))
        .unwrap()
    }

    fn seed_handle(
        scratch: &Scratch,
        handle_id: &str,
        agent_id: &str,
        app_id: i64,
        status: &str,
        bound: bool,
    ) {
        let conn = Connection::open(scratch.path()).unwrap();
        conn.execute(
            "INSERT INTO github_app_handle
                (app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
             VALUES (?1,?2,?3,?4,?5,'direct','conn-1')",
            rusqlite::params![handle_id, agent_id, app_id, format!("github_app:{handle_id}"), status],
        )
        .unwrap();
        if bound {
            conn.execute(
                "INSERT INTO github_repo_binding(repository,app_handle_id) VALUES (?1,?2)",
                rusqlite::params![ADVISORY_REPO, handle_id],
            )
            .unwrap();
        }
    }

    /// Store watching ADVISORY_REPO through paired list_issues/list_pull_requests
    /// watches with project `p1`, optionally with a bot handle bound to it.
    fn security_store(label: &str) -> (Scratch, Arc<PlexusStore>, PathBuf) {
        let (scratch, store, _) = fixture(label);
        sql(
            &scratch,
            "UPDATE trigger_subscriptions SET fixed_args='{\"owner\":\"example-org\",\"repo\":\"example\"}'",
        );
        let path = scratch.path().to_path_buf();
        (scratch, store, path)
    }

    fn seed_bound_bot(scratch: &Scratch) {
        seed_handle(scratch, "bot-handle-77", BOUND_AGENT, 77, "enabled", true);
    }

    fn open_apps(store: &PlexusStore, next_seq: u64) {
        let hello: Hello = serde_json::from_value(json!({
            "v": 1, "source": GITHUB_APPS_SOURCE, "stream_id": ORIGINAL_STREAM,
            "next_seq": next_seq, "oldest_seq": 1, "last_acked_seq": 0
        }))
        .unwrap();
        store.relay_hello(GITHUB_APPS_SOURCE, &hello).unwrap();
    }

    fn advisory_frame(seq: u64, body: Value, app_id: &str) -> Value {
        json!({
            "type": "event", "seq": seq,
            "delivery_id": format!("advisory-delivery-{seq}"),
            "event": "repository_advisory",
            "action": body.get("action").cloned().unwrap_or(Value::Null),
            "installation_id": 7,
            "app_id": app_id,
            "received_at": SAMPLE_RECEIVED_AT,
            "stub": null,
            "body": body,
        })
    }

    fn commit_apps(
        store: &PlexusStore,
        frame: &Value,
        app_id: Option<i64>,
        metadata: &AppRelayMetadata,
    ) -> CommitOutcome {
        let event: Event<Option<i64>> = serde_json::from_value(frame.clone()).unwrap();
        store
            .commit_app_relay_event(ORIGINAL_STREAM, &event, app_id, metadata)
            .unwrap()
    }

    async fn run_apps_exchange(store: Arc<PlexusStore>, frames: Vec<Value>) {
        let (socket, mut peer) = memory_sockets().await;
        let home = RoleLease::test_admitted();
        let status = Status::default();
        let send = async {
            let hello = json!({
                "type":"hello", "v":1, "source":"github-apps", "stream_id":ORIGINAL_STREAM,
                "next_seq":1, "oldest_seq":1, "last_acked_seq":0
            })
            .to_string();
            peer.send(Message::Text(hello.into())).await.unwrap();
            for frame in frames {
                let seq = frame["seq"].as_u64().unwrap();
                peer.send(Message::Text(frame.to_string().into()))
                    .await
                    .unwrap();
                let reply = bounded(peer.next()).await.unwrap().unwrap();
                assert_eq!(
                    reply,
                    Message::Text(format!("{{\"type\":\"ack\",\"through_seq\":{seq}}}").into())
                );
            }
            peer.close(None).await.unwrap();
        };
        let sign_in = status.app().sign_in_use(SignIn::Bots);
        let (failure, ()) = bounded(async {
            tokio::join!(
                consume_source(Source::Apps, socket, store, &status, &home, false, sign_in),
                send
            )
        })
        .await;
        assert_eq!(failure, Failure::Reconnecting);
    }

    fn expected_sample_body(event_key: &str) -> Value {
        json!({
            "event_key": event_key,
            "kind": "security_report",
            "repo": ADVISORY_REPO,
            "ghsa_id": SAMPLE_GHSA,
            "url": format!("https://github.com/{ADVISORY_REPO}/security/advisories/{SAMPLE_GHSA}"),
            "severity": "high",
            "reported_at": "2026-12-23T10:00:00Z",
            "observed_at": SAMPLE_RECEIVED_AT,
        })
    }

    /// Run a webhook body through the real `github-apps` websocket reader, store
    /// commit, hub consumer and outbox drain, returning the wire-shaped notice
    /// capture for comparison with `notice-publish.json`.
    async fn produce_sample_notice(body: Value, label: &str) -> Value {
        let (scratch, store, _) = security_store(label);
        seed_bound_bot(&scratch);
        run_apps_exchange(
            store.clone(),
            vec![advisory_frame(1, body, &ORG_APP_ID.to_string())],
        )
        .await;
        assert_eq!(count(&scratch, "trigger_events WHERE kind='event'"), 1);
        assert_eq!(count(&scratch, "event_outbox"), 1);

        let expected_key = derive_event_key(
            GITHUB_SECURITY_REPORT_SUBMITTED,
            &json!({"repo_id": ADVISORY_REPO_ID, "ghsa_id": SAMPLE_GHSA}),
        )
        .unwrap();
        let rows = store.drain_event_outbox(10).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.event_name, GITHUB_SECURITY_REPORT_SUBMITTED);
        assert_eq!(row.event_key, expected_key);
        assert_eq!(row.headers.repo, ADVISORY_REPO);
        assert_eq!(row.headers.project.as_deref(), Some("p1"));
        assert_eq!(row.headers.pr, None);
        assert_eq!(row.notice_agent.as_deref(), Some(BOUND_AGENT));
        assert!(row.envelope_v2.is_none(), "security notices are v1 only");
        assert!(
            store.drain_event_outbox_version(10, 2).unwrap().is_empty(),
            "v2 drain must stay empty"
        );
        let body_string = row.body.clone();

        let pending = store.pending_hub_events(64).unwrap();
        assert_eq!(pending.len(), 1);
        for hub_event in &pending {
            assert_eq!(
                store.consume_hub_event(hub_event).unwrap(),
                HubConsumeOutcome::Committed
            );
        }

        let account = AccountNames::derive("box_example").unwrap();
        let publisher = crate::bus::tests::MockPublisher::default();
        assert_eq!(
            crate::bus::drain_pass(&store, &account, &publisher, 64)
                .await
                .unwrap(),
            1,
            "only v1 is published"
        );
        let messages = publisher.published.lock().unwrap();
        assert_eq!(messages.len(), 1);
        let message = &messages[0];
        assert_eq!(
            message.subject,
            "ck.box_example.event.plexus.github_security_report_submitted.v1"
        );
        assert_eq!(message.id, expected_key);
        assert_eq!(
            message.digest.to_string(),
            plexus_core::jcs::sha256_hex(body_string.as_bytes()),
            "digest header hashes the exact stored body bytes"
        );
        assert_eq!(
            message.headers,
            BTreeMap::from([
                (
                    "kind".to_string(),
                    GITHUB_SECURITY_REPORT_SUBMITTED.to_string()
                ),
                ("repo".to_string(), ADVISORY_REPO.to_string()),
                ("project".to_string(), "p1".to_string()),
                ("agent".to_string(), BOUND_AGENT.to_string()),
            ])
        );

        // The body in the capture is exactly what an authorized events_get serves.
        match store
            .event_by_key_version(
                &expected_key,
                EventReader::AgentFlow {
                    agent_id: BOUND_AGENT,
                    flow_id: "flow-sample",
                    projects: None,
                },
                now_ms(),
                1,
            )
            .unwrap()
        {
            EventLookupOutcome::Found(found) => {
                assert_eq!(found.body, body_string);
            }
            other => panic!("expected events_get body, got {other:?}"),
        }

        let mut wire_headers: BTreeMap<String, Vec<String>> = message
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), vec![value.clone()]))
            .collect();
        wire_headers.insert(
            "Ck-Content-Digest".to_string(),
            vec![message.digest.to_string()],
        );
        wire_headers.insert("Nats-Msg-Id".to_string(), vec![message.id.clone()]);
        json!({
            "subject": message.subject,
            "headers": wire_headers,
            "payload": Vec::<u8>::new(),
            "body": body_string,
        })
    }

    #[tokio::test]
    async fn security_report_both_inputs_produce_identical_fixture_notice() {
        let from_short = produce_sample_notice(shortened_sample(), "security-sample-short").await;
        let from_full = produce_sample_notice(full_sample(), "security-sample-full").await;
        assert_eq!(
            from_short, from_full,
            "shortened and full bodies must give identical notices"
        );
        let body: Value = serde_json::from_str(from_short["body"].as_str().unwrap()).unwrap();
        let expected_key = derive_event_key(
            GITHUB_SECURITY_REPORT_SUBMITTED,
            &json!({"repo_id": ADVISORY_REPO_ID, "ghsa_id": SAMPLE_GHSA}),
        )
        .unwrap();
        assert_eq!(body, expected_sample_body(&expected_key));
        crate::test_fixtures::check_captured_samples(
            "github-security-report-v1",
            "PLEXUS_REGENERATE_GITHUB_SECURITY_REPORT_SAMPLES",
            vec![("notice-publish.json", from_short)],
        );
    }

    fn columns_containing(conn: &Connection, needle: &str) -> Vec<String> {
        let mut tables_stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            )
            .unwrap();
        let tables: Vec<String> = tables_stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        let mut hits = Vec::new();
        for table in tables {
            let quoted_table = format!("\"{}\"", table.replace('\"', "\"\""));
            let mut cols_stmt = conn
                .prepare(&format!("PRAGMA table_info({quoted_table})"))
                .unwrap();
            let cols: Vec<String> = cols_stmt
                .query_map([], |row| row.get(1))
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            for col in cols {
                let quoted_col = format!("\"{}\"", col.replace('\"', "\"\""));
                let found: bool = conn
                    .query_row(
                        &format!(
                            "SELECT EXISTS(SELECT 1 FROM {quoted_table} WHERE instr(CAST({quoted_col} AS TEXT), ?1) > 0)"
                        ),
                        [&needle],
                        |row| row.get(0),
                    )
                    .unwrap();
                if found {
                    hits.push(format!("{table}.{col}"));
                }
            }
        }
        hits
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    #[test]
    fn security_report_full_body_secrets_stay_out_of_store_and_logs() {
        let (scratch, store, db_path) = security_store("security-secrets");
        seed_bound_bot(&scratch);
        open_apps(&store, 1);

        let mut full = full_sample();
        let title = "TITLE-SECRET-aa91bc22";
        let description = "DESCRIPTION-SECRET-bb82cd33";
        let sender_login = "sender-reporter-secret-cc73de44";
        let author_login = "author-login-secret-dd64ef55";
        let html_host = "secret-host-ee55fa66.invalid";
        let credit_login = "credit-login-secret-ff44ab77";
        let cwe_name = "CWE-SECRET-998877";
        let package_name = "package-secret-112233";
        full["repository_advisory"]["summary"] = json!(title);
        full["repository_advisory"]["description"] = json!(description);
        full["sender"]["login"] = json!(sender_login);
        full["sender"]["name"] = json!("Sender Display Secret 4455");
        full["repository_advisory"]["author"]["login"] = json!(author_login);
        full["repository_advisory"]["html_url"] = json!(format!(
            "https://{html_host}/security/advisories/{SAMPLE_GHSA}"
        ));
        full["repository_advisory"]["credits"] = json!([{"login": credit_login}]);
        full["repository_advisory"]["cwes"] = json!([{"name": cwe_name}]);
        full["repository_advisory"]["vulnerabilities"][0]["package"]["name"] = json!(package_name);

        let mut published_body = full.clone();
        published_body["action"] = json!("published");
        let mut bad_id_body = full.clone();
        bad_id_body["repository_advisory"]["ghsa_id"] = json!(format!("GHSA-bad-{title}"));
        let mut unknown_body = full.clone();
        unknown_body["action"] = json!("edited");

        let frames = vec![
            advisory_frame(1, full, "42"),
            advisory_frame(2, published_body, "42"),
            advisory_frame(3, bad_id_body, "42"),
            advisory_frame(4, unknown_body, "42"),
        ];
        let sentinels = [
            title,
            description,
            sender_login,
            author_login,
            "Sender Display Secret 4455",
            html_host,
            credit_login,
            cwe_name,
            package_name,
        ];
        let input_text = serde_json::to_string(&frames).unwrap();
        for sentinel in sentinels {
            assert!(
                input_text.contains(sentinel),
                "positive control: input carries {sentinel}"
            );
        }

        let log_dir = Scratch::directory("security-report-logs");
        let mut config = cortexkit_log::Config::in_dir("plexus", log_dir.path());
        config.spec = Some("debug".into());
        let (layer, handle) = crate::bus::safe_log_layer(config).unwrap();
        let (outcomes, hub_snapshot) = tracing::subscriber::with_default(
            tracing_subscriber::Registry::default().with(layer),
            || {
                let metadata = AppRelayMetadata::default();
                let outcomes: Vec<CommitOutcome> = frames
                    .iter()
                    .map(|frame| commit_apps(&store, frame, Some(ORG_APP_ID), &metadata))
                    .collect();
                let pending = store.pending_hub_events(64).unwrap();
                let hub_snapshot = serde_json::to_string(&pending).unwrap();
                for hub_event in &pending {
                    store.consume_hub_event(hub_event).unwrap();
                }
                (outcomes, hub_snapshot)
            },
        );

        assert_eq!(outcomes[0], CommitOutcome::Stored);
        assert_eq!(
            outcomes[1],
            CommitOutcome::Dropped(DropReason::UnsupportedEvent)
        );
        assert_eq!(
            outcomes[2],
            CommitOutcome::Dropped(DropReason::InvalidPayload)
        );
        assert_eq!(
            outcomes[3],
            CommitOutcome::Dropped(DropReason::UnsupportedEvent)
        );

        // Positive control: the capture contains the relay drop lines it should see.
        let logs_text = std::fs::read_to_string(handle.path()).unwrap();
        assert!(
            logs_text.contains("relay event dropped")
                && logs_text.contains("relay_drop_invalid_payload"),
            "log capture must record the relay drops: {logs_text}"
        );
        for sentinel in sentinels {
            assert!(
                !logs_text.contains(sentinel),
                "captured log must not contain {sentinel}: {logs_text}"
            );
        }

        assert!(hub_snapshot.contains("security_report"));
        for sentinel in sentinels {
            assert!(
                !hub_snapshot.contains(sentinel),
                "hub event stream must not contain {sentinel}"
            );
        }

        let conn = Connection::open(&db_path).unwrap();
        // Positive control: the column scan finds the watched repository name.
        assert!(
            !columns_containing(&conn, "example-org/example").is_empty(),
            "column search must find the repository name"
        );
        for sentinel in sentinels {
            assert_eq!(
                columns_containing(&conn, sentinel),
                Vec::<String>::new(),
                "no database column may contain {sentinel}"
            );
        }

        // Also scan the raw SQLite bytes after a checkpoint.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(conn);
        let raw = std::fs::read(&db_path).unwrap();
        assert!(
            contains_bytes(&raw, b"example-org/example"),
            "raw db file positive control"
        );
        for sentinel in sentinels {
            assert!(
                !contains_bytes(&raw, sentinel.as_bytes()),
                "raw database file must not contain {sentinel}"
            );
        }

        assert_eq!(count(&scratch, "trigger_events WHERE kind='event'"), 1);
        assert_eq!(count(&scratch, "event_outbox"), 1);
        assert_eq!(
            stored_actor_fields(&scratch),
            (None, None),
            "no reporter or sender may be stored in actor columns"
        );
        let row = store.drain_event_outbox(10).unwrap().pop().unwrap();
        for sentinel in sentinels {
            assert!(!row.body.contains(sentinel));
        }
    }

    #[test]
    fn security_report_published_and_unknown_actions_give_nothing() {
        let (scratch, store, _) = security_store("security-actions");
        seed_bound_bot(&scratch);
        open_apps(&store, 1);
        let cases = [
            ("published", "published"),
            ("unlisted_action", "unlisted_action"),
            ("published", "reported"),
            ("reported", "published"),
            ("reported", "unlisted_action"),
        ];
        let metadata = AppRelayMetadata::default();
        for (index, (frame_action, body_action)) in cases.iter().enumerate() {
            let seq = index as u64 + 1;
            let mut body = full_sample();
            body["action"] = json!(body_action);
            let mut frame = advisory_frame(seq, body, "42");
            frame["action"] = json!(frame_action);
            assert_eq!(
                commit_apps(&store, &frame, Some(ORG_APP_ID), &metadata),
                CommitOutcome::Dropped(DropReason::UnsupportedEvent),
                "frame action {frame_action}, body action {body_action}"
            );
        }
        assert_eq!(count(&scratch, "trigger_events"), 0);
        assert_eq!(count(&scratch, "event_outbox"), 0);
        assert_eq!(
            store
                .relay_cursor(GITHUB_APPS_SOURCE)
                .unwrap()
                .unwrap()
                .committed_seq,
            cases.len() as u64
        );
    }

    #[test]
    fn security_report_redelivery_and_new_delivery_id_give_no_second_notice() {
        let (scratch, store, _) = security_store("security-redelivery");
        seed_bound_bot(&scratch);
        open_apps(&store, 1);
        let metadata = AppRelayMetadata::default();

        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "42"),
                Some(ORG_APP_ID),
                &metadata,
            ),
            CommitOutcome::Stored
        );
        let first_body = store.drain_event_outbox(10).unwrap()[0].body.clone();

        let mut same_delivery = advisory_frame(2, full_sample(), "42");
        same_delivery["delivery_id"] = json!("advisory-delivery-1");
        assert_eq!(
            commit_apps(&store, &same_delivery, Some(ORG_APP_ID), &metadata),
            CommitOutcome::Dropped(DropReason::AlreadyDelivered),
            "same delivery id at a new sequence is a redelivery"
        );

        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(3, full_sample(), "42"),
                Some(ORG_APP_ID),
                &metadata,
            ),
            CommitOutcome::Dropped(DropReason::AlreadyDelivered),
            "a second delivery id for the same report gives no second notice"
        );
        assert_eq!(count(&scratch, "trigger_events WHERE kind='event'"), 1);
        assert_eq!(count(&scratch, "event_outbox"), 1);
        assert_eq!(
            store.drain_event_outbox(10).unwrap()[0].body,
            first_body,
            "duplicate must not rewrite the first stored body"
        );

        let mut other_report = shortened_sample();
        other_report["repository_advisory"]["ghsa_id"] = json!("GHSA-5555-6666-7777");
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(4, other_report, "42"),
                Some(ORG_APP_ID),
                &metadata,
            ),
            CommitOutcome::Stored,
            "a different GHSA id is a distinct report"
        );
        assert_eq!(count(&scratch, "trigger_events WHERE kind='event'"), 2);
        assert_eq!(count(&scratch, "event_outbox"), 2);
    }

    #[test]
    fn security_report_malformed_ghsa_id_gives_nothing() {
        let (scratch, store, _) = security_store("security-bad-ghsa");
        seed_bound_bot(&scratch);
        open_apps(&store, 1);
        let metadata = AppRelayMetadata::default();

        let bad_values = [
            json!("GHSA-aaaa-bbbb-cccc"),
            json!("GHSA-AAAA-BBBB-CCCC"),
            json!("GHSA-0000-1111-2222"),
            json!("GHSA-2222-3333-444"),
            json!("GHSA-2222-3333-44444"),
            json!("GHSA-2222-3333"),
            json!("GHSA-2222-3333-4444-5555"),
            json!("GHSA2222-3333-4444"),
            json!("ghsa-2222-3333-4444"),
            json!("GHSA-2222-3333-444e"),
            json!("GHSA-2222-3333-444\n"),
            json!("GHSA-2222-3333-4444/extra"),
            json!(12345),
            Value::Null,
            Value::String(String::new()),
        ];
        let mut bodies: Vec<Value> = bad_values
            .into_iter()
            .map(|id| {
                let mut body = full_sample();
                body["repository_advisory"]["ghsa_id"] = id;
                body
            })
            .collect();
        let mut null_advisory = full_sample();
        null_advisory["repository_advisory"] = Value::Null;
        bodies.push(null_advisory);
        let mut missing_ghsa = full_sample();
        missing_ghsa["repository_advisory"]
            .as_object_mut()
            .unwrap()
            .remove("ghsa_id");
        bodies.push(missing_ghsa);
        let mut null_repo_name = full_sample();
        null_repo_name["repository"]["full_name"] = Value::Null;
        let mut null_repo_id = full_sample();
        null_repo_id["repository"]["id"] = Value::Null;

        for (index, body) in bodies.iter().enumerate() {
            let frame = advisory_frame(index as u64 + 1, body.clone(), "42");
            assert_eq!(
                commit_apps(&store, &frame, Some(ORG_APP_ID), &metadata),
                CommitOutcome::Dropped(DropReason::InvalidPayload),
                "case {index} must be refused as invalid payload"
            );
        }
        let count_cases = bodies.len() as i64;
        assert_eq!(count(&scratch, "trigger_events"), 0);
        assert_eq!(count(&scratch, "event_outbox"), 0);
        let invalid_drops: i64 = Connection::open(scratch.path())
            .unwrap()
            .query_row(
                "SELECT value FROM event_outbox_counters WHERE name='relay_drop_invalid_payload'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(invalid_drops, count_cases);

        // Null repository identity members can arrive in GitHub's payload; they
        // are dropped before any insert without panicking, whatever app admits them.
        for (offset, body) in [null_repo_name, null_repo_id].into_iter().enumerate() {
            let seq = count_cases as u64 + 1 + offset as u64;
            assert!(matches!(
                commit_apps(
                    &store,
                    &advisory_frame(seq, body, "42"),
                    Some(ORG_APP_ID),
                    &metadata,
                ),
                CommitOutcome::Dropped(_)
            ));
        }
        assert_eq!(count(&scratch, "trigger_events"), 0);
        assert_eq!(count(&scratch, "event_outbox"), 0);

        let mut valid_body = shortened_sample();
        valid_body["repository_advisory"]["ghsa_id"] = json!("GHSA-jmpx-wvqr-2345");
        let next_seq = count_cases as u64 + 3;
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(next_seq, valid_body, "42"),
                Some(ORG_APP_ID),
                &metadata,
            ),
            CommitOutcome::Stored,
            "cursor kept advancing and a valid id after malformed ones is stored"
        );
        assert_eq!(count(&scratch, "event_outbox"), 1);
    }

    fn issue_frame(seq: u64, app_id: &str) -> Value {
        json!({
            "type":"event", "seq":seq, "delivery_id":format!("issue-delivery-{seq}"),
            "event":"issues", "action":"opened", "installation_id":7, "app_id":app_id,
            "received_at":SAMPLE_RECEIVED_AT, "stub":null,
            "body":{
                "action":"opened",
                "repository":{"id":ADVISORY_REPO_ID,"full_name":ADVISORY_REPO},
                "issue":{"id":9,"number":3,"created_at":"2026-12-23T10:00:00Z","updated_at":"2026-12-23T10:00:00Z","title":"synthetic issue"},
                "sender":{"login":"issue-actor"}
            }
        })
    }

    #[test]
    fn security_report_unknown_app_admitted_but_refused_for_issues_with_bot_bound() {
        let (scratch, store, _) = security_store("security-unknown-app");
        seed_bound_bot(&scratch);
        open_apps(&store, 1);
        let metadata = AppRelayMetadata::default();

        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "99"),
                Some(99),
                &metadata,
            ),
            CommitOutcome::Stored,
            "unknown org App id is admitted on a watched repository even with a bot bound"
        );
        assert_eq!(count(&scratch, "trigger_events WHERE kind='event'"), 1);
        assert_eq!(count(&scratch, "event_outbox"), 1);

        assert_eq!(
            commit_apps(&store, &issue_frame(2, "99"), Some(99), &metadata),
            CommitOutcome::Dropped(DropReason::UnknownAppId),
            "the same unknown App id stays refused for issues when a bot is bound"
        );
        assert_eq!(count(&scratch, "trigger_events WHERE kind='event'"), 1);
        assert_eq!(count(&scratch, "event_outbox"), 1);
        let row = store.drain_event_outbox(10).unwrap().pop().unwrap();
        assert_eq!(row.event_name, GITHUB_SECURITY_REPORT_SUBMITTED);
        assert_eq!(row.notice_agent.as_deref(), Some(BOUND_AGENT));
    }

    #[test]
    fn security_report_known_app_admission_and_unwatched_repository() {
        let metadata = AppRelayMetadata::default();

        for (label, status, bound, expected_reason) in [
            (
                "security-disabled-bound",
                "disabled",
                true,
                DropReason::DisabledAppHandle,
            ),
            (
                "security-disabled-unbound",
                "disabled",
                false,
                DropReason::DisabledAppHandle,
            ),
            (
                "security-enabled-unbound",
                "enabled",
                false,
                DropReason::UnboundAppRepository,
            ),
        ] {
            let (scratch, store, _) = security_store(label);
            seed_handle(&scratch, "known-handle-55", "agent-55", 55, status, bound);
            open_apps(&store, 1);
            assert_eq!(
                commit_apps(
                    &store,
                    &advisory_frame(1, shortened_sample(), "55"),
                    Some(55),
                    &metadata,
                ),
                CommitOutcome::Dropped(expected_reason),
                "{label}"
            );
            assert_eq!(count(&scratch, "trigger_events"), 0, "{label}");
            assert_eq!(count(&scratch, "event_outbox"), 0, "{label}");
        }

        // A known enabled App with a relay/vault App-id mismatch is still refused.
        let (scratch, store, _) = security_store("security-app-mismatch");
        seed_handle(&scratch, "known-handle-57", "agent-57", 57, "enabled", true);
        open_apps(&store, 1);
        store
            .observe_relay_app_ids(
                &metadata,
                BTreeMap::from([("github_app:known-handle-57".to_string(), 58)]),
            )
            .unwrap();
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "57"),
                Some(57),
                &metadata,
            ),
            CommitOutcome::Dropped(DropReason::AppIdMismatch)
        );
        assert_eq!(count(&scratch, "event_outbox"), 0);

        // A known enabled App bound to the repository is admitted as before.
        let (scratch, store, _) = security_store("security-known-bound");
        seed_handle(&scratch, "known-handle-58", "agent-58", 58, "enabled", true);
        open_apps(&store, 1);
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "58"),
                Some(58),
                &metadata,
            ),
            CommitOutcome::Stored
        );
        assert_eq!(count(&scratch, "event_outbox"), 1);

        // Unwatched repository: dropped for unknown Apps and for known Apps alike.
        for (label, app_id, expected_reason) in [
            (
                "security-unwatched-unknown-app",
                Some(99),
                DropReason::UnknownAppId,
            ),
            (
                "security-unwatched-bound-app",
                Some(77),
                DropReason::UnwatchedRepository,
            ),
        ] {
            let (scratch, store, _) = security_store(label);
            seed_bound_bot(&scratch);
            sql(&scratch, "DELETE FROM trigger_subscriptions");
            open_apps(&store, 1);
            let outcome = commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "77"),
                app_id,
                &metadata,
            );
            assert_eq!(outcome, CommitOutcome::Dropped(expected_reason), "{label}");
            assert_eq!(count(&scratch, "trigger_events"), 0, "{label}");
            assert_eq!(count(&scratch, "event_outbox"), 0, "{label}");
        }

        // Suspended (not active) watches do not receive issue notices either.
        let (scratch, store, _) = security_store("security-suspended-watch");
        seed_handle(&scratch, "bot-77", BOUND_AGENT, 77, "enabled", true);
        sql(
            &scratch,
            "UPDATE trigger_subscriptions SET status='suspended'",
        );
        open_apps(&store, 1);
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "77"),
                Some(77),
                &metadata,
            ),
            CommitOutcome::Dropped(DropReason::UnwatchedRepository)
        );
        assert_eq!(count(&scratch, "trigger_events"), 0);
        assert_eq!(count(&scratch, "event_outbox"), 0);
    }

    #[tokio::test]
    async fn security_report_agent_header_and_nullable_fields() {
        let (scratch, store, _) = security_store("security-agent-nulls");
        seed_handle(
            &scratch,
            "bot-handle-88",
            "fonso-bot-agent",
            88,
            "enabled",
            true,
        );
        open_apps(&store, 1);
        let metadata = AppRelayMetadata::default();

        let mut body = full_sample();
        body["repository"]["full_name"] = json!("Example-Org/Example");
        body["repository_advisory"]["severity"] = json!("informational");
        body["repository_advisory"]["created_at"] = json!("not-a-timestamp");
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, body, "42"),
                Some(ORG_APP_ID),
                &metadata,
            ),
            CommitOutcome::Stored,
            "unreadable created_at and unknown severity must not drop the report"
        );

        for pending in store.pending_hub_events(64).unwrap() {
            store.consume_hub_event(&pending).unwrap();
        }
        let row = store.drain_event_outbox(10).unwrap().pop().unwrap();
        let account = AccountNames::derive("box_example").unwrap();
        let publisher = crate::bus::tests::MockPublisher::default();
        assert_eq!(
            crate::bus::drain_pass(&store, &account, &publisher, 10)
                .await
                .unwrap(),
            1
        );
        {
            let messages = publisher.published.lock().unwrap();
            assert_eq!(messages.len(), 1);
            assert_eq!(
                messages[0].headers.get("agent").map(String::as_str),
                Some("fonso-bot-agent")
            );
            assert_eq!(
                messages[0].headers.get("repo").map(String::as_str),
                Some(ADVISORY_REPO)
            );
            assert_eq!(messages[0].headers.get("pr"), None);
        }

        let body: Value = serde_json::from_str(&row.body).unwrap();
        assert_eq!(body["repo"], ADVISORY_REPO);
        assert_eq!(body["severity"], Value::Null);
        assert!(body["reported_at"].is_null());
        assert_eq!(
            body["url"],
            format!("https://github.com/{ADVISORY_REPO}/security/advisories/{SAMPLE_GHSA}")
        );
        assert_eq!(body["observed_at"], SAMPLE_RECEIVED_AT);
        let (item_kind, activity): (Option<String>, Option<i64>) = Connection::open(&scratch)
            .unwrap()
            .query_row(
                "SELECT item_kind, activity_at_ms FROM trigger_events WHERE kind='event'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(item_kind.as_deref(), Some("security_report"));
        assert_eq!(activity, None);

        // A disabled bot binding gives no agent header, just as for issue changes.
        let (scratch2, store2, _) = security_store("security-disabled-bot-agent");
        seed_handle(
            &scratch2,
            "disabled-bot",
            "disabled-agent",
            91,
            "disabled",
            true,
        );
        open_apps(&store2, 1);
        assert_eq!(
            commit_apps(
                &store2,
                &advisory_frame(1, shortened_sample(), "99"),
                Some(99),
                &metadata,
            ),
            CommitOutcome::Stored
        );
        for pending in store2.pending_hub_events(64).unwrap() {
            store2.consume_hub_event(&pending).unwrap();
        }
        let publisher2 = crate::bus::tests::MockPublisher::default();
        assert_eq!(
            crate::bus::drain_pass(&store2, &account, &publisher2, 10)
                .await
                .unwrap(),
            1
        );
        assert!(!publisher2.published.lock().unwrap()[0]
            .headers
            .contains_key("agent"));
    }

    #[tokio::test]
    async fn security_report_events_get_serves_v1_under_review_rules() {
        let (scratch, store, _) = security_store("security-events-get");
        seed_bound_bot(&scratch);
        open_apps(&store, 1);
        let metadata = AppRelayMetadata::default();
        assert_eq!(
            commit_apps(
                &store,
                &advisory_frame(1, shortened_sample(), "42"),
                Some(ORG_APP_ID),
                &metadata,
            ),
            CommitOutcome::Stored
        );
        let row = store.drain_event_outbox(10).unwrap().pop().unwrap();

        let bound_agent = crate::events_get_tests::execute_tool_call(
            store.clone(),
            Principal::Reserved {
                module_id: "basal".into(),
            },
            Some(crate::events_get_tests::basal_flow_scope(Some(BOUND_AGENT))),
            crate::manifest::EVENTS_GET_TOOL,
            json!({"event_key": row.event_key, "event_name": GITHUB_SECURITY_REPORT_SUBMITTED}),
        )
        .await;
        assert_eq!(bound_agent["result"]["body"], row.body, "{bound_agent}");
        assert_eq!(bound_agent["result"]["digest"], row.digest);
        assert_eq!(bound_agent["result"]["repo"], ADVISORY_REPO);

        let v2 = crate::events_get_tests::execute_tool_call(
            store.clone(),
            Principal::Reserved {
                module_id: "basal".into(),
            },
            Some(crate::events_get_tests::basal_flow_scope(Some(BOUND_AGENT))),
            crate::manifest::EVENTS_GET_TOOL,
            json!({"event_key": row.event_key, "event_name": GITHUB_SECURITY_REPORT_SUBMITTED, "version": 2}),
        )
        .await;
        assert_eq!(v2["error"]["code"], "event_not_visible", "{v2}");

        let unbound_agent = crate::events_get_tests::execute_tool_call(
            store.clone(),
            Principal::Reserved {
                module_id: "basal".into(),
            },
            Some(crate::events_get_tests::basal_flow_scope(Some(
                "unbound-agent",
            ))),
            crate::manifest::EVENTS_GET_TOOL,
            json!({"event_key": row.event_key, "event_name": GITHUB_SECURITY_REPORT_SUBMITTED}),
        )
        .await;
        assert_eq!(unbound_agent["error"]["code"], "event_not_visible");

        // Prefrontal (consumer) needs an events_consume grant on list_issues, the
        // same watch action that receives issue changes and review notices.
        let before_grant = crate::events_get_tests::execute_tool_call(
            store.clone(),
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            None,
            crate::manifest::EVENTS_TOOL,
            json!({"op":"get", "event_key": row.event_key, "event_name": GITHUB_SECURITY_REPORT_SUBMITTED}),
        )
        .await;
        assert_eq!(before_grant["error"]["code"], "event_not_visible");

        store
            .insert_grant(&GrantInput {
                grant_id: "security-events-consume".into(),
                principal: "direct".into(),
                connection_id: "conn-1".into(),
                grantee_principal: "reserved:prefrontal".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["list_issues".into()],
                authority_kind: "events_consume".into(),
                expires_at: Some(i64::MAX / 2),
            })
            .unwrap();
        let after_grant = crate::events_get_tests::execute_tool_call(
            store.clone(),
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            None,
            crate::manifest::EVENTS_TOOL,
            json!({"op":"get", "event_key": row.event_key, "event_name": GITHUB_SECURITY_REPORT_SUBMITTED}),
        )
        .await;
        assert_eq!(after_grant["result"]["body"], row.body, "{after_grant}");
    }
}
