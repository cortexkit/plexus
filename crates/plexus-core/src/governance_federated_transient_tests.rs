//! Paired-computer cards for server-listed plugin tools carry the call's own
//! arguments as a temporary preview, and an approval counts only for that
//! preview's digest.

use super::*;

/// Make the fixture's connector server-listed and Approvals able to show
/// temporary previews (unless `advertised` is false).
fn plugin_setup(advertised: bool) -> (Engine, rusqlite::Connection, Arc<Requester>) {
    let (engine, db, requester, _) = setup();
    let manifest = engine
        .store()
        .parsed_manifest(crate::storage::CATALOG_PRINCIPAL, "mock")
        .unwrap()
        .unwrap()
        .unwrap();
    let mut manifest = serde_json::to_value(manifest.as_ref()).unwrap();
    manifest["tools"] = json!("from_server");
    manifest["actions_baseline"] = json!([]);
    manifest["resource_filters"] = json!({"required": [], "optional": [], "write_enabling": []});
    engine
        .store()
        .upsert_manifest(
            crate::storage::CATALOG_PRINCIPAL,
            &crate::ingest_value(manifest).unwrap(),
        )
        .unwrap();
    requester
        .supports_transient_preview
        .store(advertised, Ordering::SeqCst);
    (engine, db, requester)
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
    let (engine, _db, requester) = plugin_setup(true);
    pending(&engine, req(None));
    let filed = card(&requester, 0);
    assert!(filed.get("preview").is_none(), "{filed}");
    assert_eq!(
        filed["filed_transient_preview"],
        json!({"label": "What it sends", "text": "repo: o/r"})
    );
    requester.answer(0, "answered", Some("allow_once"));
    sent(&engine, req(None));
    assert_eq!(engine.transport().requests().len(), 1);
}

#[test]
fn a_paired_plugin_card_is_refused_unsent_without_the_capability() {
    let (engine, _db, requester) = plugin_setup(false);
    assert_eq!(
        run(&engine, req(None)).unwrap_err(),
        Denial::ConsentUnavailable {
            action: "write_item".into()
        }
    );
    assert!(requester.cards.lock().unwrap().is_empty());
    assert!(engine.transport().requests().is_empty());
}

#[test]
fn a_paired_plugin_approval_counts_only_for_the_digest_of_the_held_preview() {
    for digest in [Some(json!("0".repeat(64))), None] {
        let (engine, _db, requester) = plugin_setup(true);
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
    let (engine, db, requester) = plugin_setup(true);
    pending(&engine, req(None));
    lose_preview(&requester, 0);
    assert_eq!(
        run_briefly(&engine, req(None)).unwrap_err().reason_code(),
        "access_pending"
    );
    assert_eq!(requester.cards.lock().unwrap().len(), 2);
    let (first, second) = (card(&requester, 0), card(&requester, 1));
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
fn a_paired_card_lost_after_its_window_closed_is_not_refiled() {
    let (engine, _db, requester) = plugin_setup(true);
    pending(&engine, req(None));
    lose_preview(&requester, 0);
    requester.cards.lock().unwrap()[0]["expires_at_ms"] = json!(1);
    let refused = run_briefly(&engine, req(None)).unwrap_err();
    assert_ne!(refused.reason_code(), "access_pending", "{refused:?}");
    assert_eq!(requester.cards.lock().unwrap().len(), 1);
    assert!(engine.transport().requests().is_empty());
}
