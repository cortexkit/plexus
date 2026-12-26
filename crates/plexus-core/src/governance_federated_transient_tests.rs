//! A paired computer's card carries a temporary preview, whatever the service,
//! and binds approval to its digest. Without that ability in Approvals the call
//! is refused and no card is filed.

use super::*;

fn plugin_setup(
    advertised: bool,
    declared: bool,
) -> (Engine, rusqlite::Connection, Arc<Requester>) {
    let (engine, db, requester, _) = setup();
    list_from_server(&engine, declared);
    requester
        .supports_transient_preview
        .store(advertised, Ordering::SeqCst);
    (engine, db, requester)
}

/// Make the fixture's connection one whose tools come from its server's list.
fn list_from_server(engine: &Engine, declared: bool) {
    let manifest = engine
        .store()
        .parsed_manifest(crate::storage::CATALOG_PRINCIPAL, "mock")
        .unwrap()
        .unwrap()
        .unwrap();
    let mut manifest = serde_json::to_value(manifest.as_ref()).unwrap();
    manifest["tools"] = json!("from_server");
    manifest["actions_baseline"] = if declared {
        json!([{"name": "write_item", "risk": "read", "transient_preview": true}])
    } else {
        json!([])
    };
    manifest["resource_filters"] = json!({"required": [], "optional": [], "write_enabling": []});
    engine
        .store()
        .upsert_manifest(
            crate::storage::CATALOG_PRINCIPAL,
            &crate::ingest_value(manifest).unwrap(),
        )
        .unwrap();
}

fn card(requester: &Requester, index: usize) -> Value {
    requester.cards.lock().unwrap()[index].clone()
}

/// Run the held call with time left to refile a card, but not to wait on it.
fn run_briefly(engine: &Engine, req: AuthorizationRequest) -> Result<DispatchOutcome, Denial> {
    engine.invoke_held(req, Instant::now() + Duration::from_secs(1))
}

fn engine_clock_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn lose_preview(requester: &Requester, index: usize) {
    let mut cards = requester.cards.lock().unwrap();
    cards[index]["state"] = json!("withdrawn");
    cards[index]["withdrawn_reason"] = json!("preview_unavailable");
    cards[index]["expires_at_ms"] = json!(engine_clock_ms() + 60_000);
}

#[test]
fn a_paired_plugin_card_files_the_call_arguments_as_a_transient_preview() {
    for declared in [false, true] {
        let (engine, _db, requester) = plugin_setup(true, declared);
        requester.supports_everyday.store(true, Ordering::SeqCst);
        pending(&engine, req(None));
        let filed = card(&requester, 0);
        assert!(filed.get("preview").is_none(), "{filed}");
        assert_eq!(
            filed["filed_transient_preview"],
            json!({"label": "Write item in mock", "text": "repo: o/r"})
        );
        requester.answer(0, "answered", Some("allow_once"));
        sent(&engine, req(None));
        assert_eq!(engine.transport().requests().len(), 1);

        let mut sent = requester.filed.lock().unwrap()[0].clone();
        assert!(sent["requester_ref"]
            .as_str()
            .is_some_and(|id| id.starts_with("fedcard")));
        sent["requester_ref"] = json!("fedcard_fixture");
        pin_paired_filing(&sent);
    }
}

#[test]
fn a_paired_tool_renamed_while_its_card_is_open_still_runs_when_approved() {
    let (engine, db, requester) = plugin_setup(true, false);
    pending(&engine, req(None));
    db.execute_batch("UPDATE catalog_actions SET title='Send it'")
        .unwrap();
    requester.answer(0, "answered", Some("allow_once"));
    sent(&engine, req(None));
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
}

/// The actions of a reviewed catalog file go the same way as a server's tools.
#[test]
fn a_paired_card_for_a_reviewed_action_files_a_temporary_preview() {
    let (engine, _db, requester, _) = setup();
    pending(&engine, req(None));
    let filed = requester.filed.lock().unwrap()[0].clone();
    assert!(filed.get("preview").is_none(), "{filed}");
    assert_eq!(
        filed["transient_preview"],
        json!({"label": "Will send", "text": "repo: o/r"})
    );
    requester.answer(0, "answered", Some("allow_once"));
    requester.cards.lock().unwrap()[0]["preview_digest"] = json!("0".repeat(64));
    assert_eq!(
        run(&engine, req(None)).unwrap_err().reason_code(),
        "consent_unavailable"
    );
    assert!(engine.transport().requests().is_empty());
}

/// An older version kept in the record that the card has a stored preview. A
/// card that it filed keeps its answer, which has no digest.
fn recorded_by_an_older_version(db: &rusqlite::Connection) {
    db.execute_batch(
        "UPDATE federated_card_records SET offered_rules_json=
            json_set(offered_rules_json, '$.paired_email_transient', json('false'))",
    )
    .unwrap();
}

#[test]
fn a_paired_card_filed_by_an_older_version_keeps_its_answer() {
    let (engine, db, requester, _) = setup();
    pending(&engine, req(None));
    recorded_by_an_older_version(&db);
    requester.answer(0, "answered", Some("allow_once"));
    requester.cards.lock().unwrap()[0]
        .as_object_mut()
        .unwrap()
        .remove("preview_digest");
    sent(&engine, req(None));
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
}

/// Filing can fail after the record of the call was made. When a newer version
/// files the card, it must carry a temporary preview although the record says
/// otherwise.
#[test]
fn a_paired_card_never_filed_by_an_older_version_gets_a_temporary_preview() {
    let (engine, db, requester, _) = setup();
    *requester.fail.lock().unwrap() = Some("consent.request".into());
    assert_eq!(
        run(&engine, req(None)).unwrap_err().reason_code(),
        "consent_unavailable"
    );
    *requester.fail.lock().unwrap() = None;
    recorded_by_an_older_version(&db);
    pending(&engine, req(None));
    assert!(card(&requester, 0).get("filed_transient_preview").is_some());
    let kept: bool = db
        .query_row(
            "SELECT json_extract(offered_rules_json, '$.paired_email_transient')
             FROM federated_card_records",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(kept, "the answer must be checked against the digest");
    requester.answer(0, "answered", Some("allow_once"));
    sent(&engine, req(None));
}

#[test]
fn a_paired_plugin_call_is_refused_when_approvals_has_no_temporary_previews() {
    let (engine, db, requester) = plugin_setup(false, false);
    let mut result = None;
    let logs = crate::test_log_capture::capture_logs(|| {
        result = Some(run(&engine, req(None)));
    });
    assert_eq!(
        result.unwrap().unwrap_err().reason_code(),
        "consent_unavailable"
    );
    assert_eq!(logs.lines().count(), 1, "{logs}");
    assert!(
        logs.contains("missing_capability=transient-preview/v1"),
        "{logs}"
    );
    assert!(requester.filed.lock().unwrap().is_empty());
    assert!(engine.transport().requests().is_empty());
    // A paired call's arguments are never held: its record has their digest.
    let kept: String = db
        .query_row(
            "SELECT concat_ws(' ', args_digest, filed_scope_json, offered_rules_json)
             FROM federated_card_records",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!kept.contains("o/r"), "{kept}");

    // The same call works again once Approvals has the ability.
    requester
        .supports_transient_preview
        .store(true, Ordering::SeqCst);
    pending(&engine, req(None));
    requester.answer(0, "answered", Some("allow_once"));
    sent(&engine, req(None));
}

/// A card that was filed keeps its answer, whatever Approvals advertises when
/// the caller comes back for it.
#[test]
fn an_answered_paired_card_counts_after_approvals_stops_advertising_the_ability() {
    let (engine, _db, requester) = plugin_setup(true, false);
    pending(&engine, req(None));
    requester.answer(0, "answered", Some("allow_once"));
    requester
        .supports_transient_preview
        .store(false, Ordering::SeqCst);
    sent(&engine, req(None));
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
}

/// Pin the paired card's `consent.request` params beside the local one in
/// the module's `plugin-transient-preview-v1` fixtures, or rewrite them when
/// `PLEXUS_REGENERATE_TRANSIENT_PREVIEW_FIXTURES` is set.
fn pin_paired_filing(body: &Value) {
    let file = "paired-consent-request.json";
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../plexus-module/tests/fixtures/plugin-transient-preview-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(body).unwrap());
    let checksum = format!("{}  {file}", jcs::sha256_hex(bytes.as_bytes()));
    if std::env::var_os("PLEXUS_REGENERATE_TRANSIENT_PREVIEW_FIXTURES").is_some() {
        std::fs::write(root.join(file), &bytes).unwrap();
        let sums_path = root.join("SHA256SUMS");
        let prior = std::fs::read_to_string(&sums_path).unwrap_or_default();
        let mut sums = prior
            .lines()
            .filter(|line| !line.ends_with(&format!("  {file}")))
            .chain(std::iter::once(checksum.as_str()))
            .collect::<Vec<_>>();
        sums.sort_by_key(|line| line.split_once("  ").unwrap().1);
        std::fs::write(sums_path, format!("{}\n", sums.join("\n"))).unwrap();
    }
    assert_eq!(std::fs::read_to_string(root.join(file)).unwrap(), bytes);
    assert!(std::fs::read_to_string(root.join("SHA256SUMS"))
        .unwrap()
        .lines()
        .any(|line| line == checksum));
}

/// The first card kept the arguments out of what Approvals stores, so the second
/// one must as well.
#[test]
fn a_lost_paired_preview_is_not_refiled_as_a_card_that_approvals_would_store() {
    let (engine, _db, requester) = plugin_setup(true, true);
    pending(&engine, req(None));
    lose_preview(&requester, 0);
    requester
        .supports_transient_preview
        .store(false, Ordering::SeqCst);
    assert_eq!(
        run_briefly(&engine, req(None)).unwrap_err().reason_code(),
        "consent_unavailable"
    );
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn a_paired_plugin_approval_counts_only_for_the_digest_of_the_held_preview() {
    for digest in [Some(json!("0".repeat(64))), None] {
        let (engine, _db, requester) = plugin_setup(true, true);
        pending(&engine, req(None));
        requester.answer(0, "answered", Some("allow_once"));
        {
            let mut cards = requester.cards.lock().unwrap();
            match &digest {
                Some(digest) => cards[0]["preview_digest"] = digest.clone(),
                None => {
                    cards[0].as_object_mut().unwrap().remove("preview_digest");
                }
            }
        }
        assert_eq!(
            run(&engine, req(None)).unwrap_err(),
            Denial::ConsentUnavailable {
                action: "Write item".into()
            },
            "{digest:?}"
        );
        assert!(engine.transport().requests().is_empty(), "{digest:?}");
    }
}

#[test]
fn a_paired_card_whose_preview_was_lost_is_refiled_once() {
    let (engine, db, requester) = plugin_setup(true, true);
    requester.supports_everyday.store(true, Ordering::SeqCst);
    requester.supports_presence.store(true, Ordering::SeqCst);
    pending(&engine, req(None));
    lose_preview(&requester, 0);
    requester.supports_everyday.store(false, Ordering::SeqCst);
    assert_eq!(
        run_briefly(&engine, req(None)).unwrap_err().reason_code(),
        "access_pending"
    );
    assert_eq!(requester.cards.lock().unwrap().len(), 2);
    let (first, second) = (card(&requester, 0), card(&requester, 1));
    assert_eq!(first["everyday"], true);
    assert!(first.get("require_presence").is_none());
    assert_eq!(second["require_presence"], true);
    assert!(second.get("everyday").is_none());
    assert_eq!(
        first["filed_transient_preview"],
        second["filed_transient_preview"]
    );
    assert_eq!(first["dedup_key"], second["dedup_key"]);
    assert_eq!(first["requester_ref"], second["requester_ref"]);
    let refiles: Option<i64> = db
        .query_row(
            "SELECT transient_preview_refiles FROM federated_card_records",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(refiles, Some(1));

    lose_preview(&requester, 1);
    let refused = run_briefly(&engine, req(None)).unwrap_err();
    assert_eq!(refused.reason_code(), "consent_withdrawn", "{refused:?}");
    assert_eq!(requester.cards.lock().unwrap().len(), 2);
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn a_paired_card_nobody_waits_for_is_not_refiled() {
    for gave_up in [true, false] {
        let (engine, _db, requester) = plugin_setup(true, true);
        pending(&engine, req(None));
        lose_preview(&requester, 0);
        let engine = if gave_up {
            engine.with_caller_waits(Arc::new(|| false))
        } else {
            // The pairing ends while the lost card is read.
            let reader = Arc::new(Reader {
                status: Mutex::new(ScopeStatus::Live),
                calls: AtomicUsize::new(0),
                unsynced: false.into(),
            });
            let ended = reader.clone();
            *requester.before_read.lock().unwrap() = Some(Box::new(move || {
                *ended.status.lock().unwrap() = ScopeStatus::Ended;
            }));
            engine.with_scope_reader(reader)
        };
        assert!(run_briefly(&engine, req(None)).is_err());
        assert_eq!(requester.cards.lock().unwrap().len(), 1, "{gave_up}");
        assert!(engine.transport().requests().is_empty());
    }
}

#[test]
fn a_paired_card_lost_after_its_window_closed_is_not_refiled() {
    let (engine, _db, requester) = plugin_setup(true, true);
    pending(&engine, req(None));
    lose_preview(&requester, 0);
    requester.cards.lock().unwrap()[0]["expires_at_ms"] = json!(1);
    let refused = run_briefly(&engine, req(None)).unwrap_err();
    assert_ne!(refused.reason_code(), "access_pending", "{refused:?}");
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
    assert!(engine.transport().requests().is_empty());
}
