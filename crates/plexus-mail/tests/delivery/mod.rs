use super::*;
use plexus_mail::{
    google,
    look::{CallError, Error},
    store::{Batch, BatchResult, FILE_NAME},
};

fn next(
    setup: &mut Setup,
    revision: &str,
    position: Option<i64>,
    discard: Option<&str>,
) -> BatchResult {
    look::next_batch(
        &setup.db,
        &mut setup.gmail,
        &setup.clock,
        ASSIGNMENT,
        revision,
        position,
        discard,
    )
    .unwrap()
}

fn batch(result: BatchResult) -> Batch {
    match result {
        BatchResult::Batch(batch) => batch,
        other => panic!("expected batch, got {other:?}"),
    }
}

fn page(setup: &mut Setup, revision: &str, batch_ref: Option<&str>) -> look::ListPage {
    look::list(
        &setup.db,
        &mut setup.gmail,
        &setup.clock,
        ListScope {
            assignment_id: ASSIGNMENT,
            revision,
            batch_ref,
            cursor: None,
        },
    )
    .unwrap()
}

#[test]
fn widening_cannot_open_old_mail_and_narrowing_invalidates_existing_references() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    let old = setup.clock.now_ms();
    setup.put("a");
    setup.gmail.put("a", json!({"sender":BO}));
    setup.scan();
    let reference = page(&mut setup, "1", None).messages.remove(0).message_ref;
    let original = batch(next(&mut setup, "1", None, None));

    setup.clock.advance(MINUTE);
    let widen = setup.clock.now_ms();
    let v1 = version("1", START, Some(widen), rule(&[ADA], Some("Invoice")));
    let v2 = version("2", widen, None, rule(&[ADA, BO], Some("Invoice")));
    let wide = History::new(ADDRESS.into(), START, vec![v1.clone(), v2.clone()]).unwrap();
    setup
        .db
        .apply_assignment(ACCOUNT, ASSIGNMENT, Some("1"), &wide, widen)
        .unwrap();
    assert_eq!(
        next(&mut setup, "2", None, None),
        BatchResult::BatchChanged {
            batch_ref: original.batch_ref.clone(),
            position: original.position
        }
    );
    assert_eq!(
        next(&mut setup, "2", None, Some("not-this-batch")),
        BatchResult::BatchChanged {
            batch_ref: original.batch_ref.clone(),
            position: original.position
        }
    );
    let wide_batch = batch(next(&mut setup, "2", None, Some(&original.batch_ref)));
    assert_ne!(wide_batch.batch_ref, original.batch_ref);
    assert_eq!(
        next(&mut setup, "2", None, Some(&original.batch_ref)),
        BatchResult::Batch(wide_batch.clone())
    );
    setup.clock.advance(MINUTE);
    let later = setup.clock.now_ms();
    setup.gmail.put("a", json!({"sender":BO}));
    setup.scan();
    assert_eq!(setup.listed("2"), vec![old, later]);
    let old_under_wide = page(&mut setup, "2", None).messages.remove(0).message_ref;
    assert_ne!(old_under_wide, reference);

    setup.clock.advance(MINUTE);
    let narrow = setup.clock.now_ms();
    let narrow_history = History::new(
        ADDRESS.into(),
        START,
        vec![
            v1,
            Version {
                until_ms: Some(narrow),
                ..v2
            },
            version("3", narrow, None, rule(&[BO], Some("Invoice"))),
        ],
    )
    .unwrap();
    setup
        .db
        .apply_assignment(ACCOUNT, ASSIGNMENT, Some("2"), &narrow_history, narrow)
        .unwrap();
    for (revision, message_ref) in [
        ("2", old_under_wide.as_str()),
        ("3", old_under_wide.as_str()),
        ("3", "unknown"),
    ] {
        assert!(matches!(
            look::open(
                &setup.db,
                &mut setup.gmail,
                &setup.clock,
                ASSIGNMENT,
                revision,
                message_ref
            ),
            Err(Error::Unavailable)
        ));
    }
    assert_eq!(setup.listed("3"), vec![later]);
}

#[test]
fn reopen_after_admission_freeze_and_delivery_is_one_notice() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    setup.put("t");
    setup.scan();
    let Setup {
        mut db,
        scratch,
        mut gmail,
        clock,
    } = setup;
    drop(db);
    db = Store::open(scratch.path()).unwrap();
    let first =
        batch(look::next_batch(&db, &mut gmail, &clock, ASSIGNMENT, "1", None, None).unwrap());
    drop(db);
    db = Store::open(scratch.path()).unwrap();
    let delivered =
        batch(look::next_batch(&db, &mut gmail, &clock, ASSIGNMENT, "1", None, None).unwrap());
    assert_eq!(first, delivered);
    drop(db);
    db = Store::open(scratch.path()).unwrap();
    assert_eq!(
        look::next_batch(
            &db,
            &mut gmail,
            &clock,
            ASSIGNMENT,
            "1",
            Some(delivered.position),
            None
        )
        .unwrap(),
        BatchResult::Nothing {
            position: delivered.position
        }
    );
    let page = look::list(
        &db,
        &mut gmail,
        &clock,
        ListScope {
            assignment_id: ASSIGNMENT,
            revision: "1",
            batch_ref: Some(&first.batch_ref),
            cursor: None,
        },
    )
    .unwrap();
    assert_eq!(page.messages.len(), 1);
    assert_eq!(
        look::next_batch(
            &db,
            &mut gmail,
            &clock,
            ASSIGNMENT,
            "1",
            Some(delivered.position + 10),
            None
        )
        .unwrap(),
        BatchResult::PositionReset
    );
    assert_eq!(
        look::next_batch(&db, &mut gmail, &clock, ASSIGNMENT, "1", None, None).unwrap(),
        BatchResult::Nothing {
            position: delivered.position
        }
    );
}

#[test]
fn cannot_shrink_frozen_batch_and_preserves_a_delivered_scope() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    let gone = setup.put("a");
    setup.put("b");
    setup.scan();
    let original = batch(next(&mut setup, "1", None, None));
    assert_eq!(original.count, 2);
    setup.gmail.set_labels(&gone, &["TRASH"]);
    let changed = BatchResult::BatchChanged {
        batch_ref: original.batch_ref.clone(),
        position: original.position,
    };
    assert_eq!(next(&mut setup, "1", None, None), changed);
    assert_eq!(next(&mut setup, "1", None, Some("other")), changed);
    assert_eq!(
        next(&mut setup, "1", Some(original.position), None),
        BatchResult::Nothing {
            position: original.position
        }
    );
    assert_eq!(
        page(&mut setup, "1", Some(&original.batch_ref))
            .messages
            .len(),
        1
    );
    setup.gmail.set_labels(&gone, &["INBOX"]);
    setup.scan();
    assert_eq!(
        next(&mut setup, "1", None, None),
        BatchResult::Nothing {
            position: original.position
        }
    );
}

#[test]
fn discarded_and_undelivered_gone_mail_can_return_at_a_new_position() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    let id = setup.put("a");
    setup.scan();
    let first = batch(next(&mut setup, "1", None, None));
    setup.gmail.set_labels(&id, &["SPAM"]);
    assert!(matches!(
        next(&mut setup, "1", None, None),
        BatchResult::BatchChanged { .. }
    ));
    assert_eq!(
        next(&mut setup, "1", None, Some(&first.batch_ref)),
        BatchResult::Nothing { position: 0 }
    );
    setup.gmail.set_labels(&id, &["INBOX"]);
    setup.scan();
    let next = batch(next(&mut setup, "1", None, Some(&first.batch_ref)));
    assert!(next.position > first.position);
    assert_ne!(next.batch_ref, first.batch_ref);
}

#[test]
fn expired_frozen_batch_requires_settlement_and_leaves_a_gap() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    setup.put("a");
    setup.scan();
    let first = batch(next(&mut setup, "1", None, None));
    setup.clock.advance(30 * DAY);
    assert!(matches!(
        next(&mut setup, "1", None, None),
        BatchResult::BatchChanged { .. }
    ));
    assert!(setup.db.gap(ASSIGNMENT, "1").unwrap().is_none());
    assert_eq!(
        next(&mut setup, "1", None, Some(&first.batch_ref)),
        BatchResult::Nothing { position: 0 }
    );
    assert!(setup.db.gap(ASSIGNMENT, "1").unwrap().is_some());
}

#[test]
fn list_refills_and_does_not_advance_on_provider_failure() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    let gone: Vec<_> = (0..41).map(|i| setup.put(&format!("gone-{i}"))).collect();
    (0..24).for_each(|i| {
        setup.put(&format!("keep-{i}"));
    });
    setup.scan();
    for id in gone {
        setup.gmail.remove(&id);
    }
    let scope = ListScope {
        assignment_id: ASSIGNMENT,
        revision: "1",
        batch_ref: None,
        cursor: None,
    };
    setup.gmail.fail_call(4, CallError::Temporary);
    assert!(matches!(
        look::list(&setup.db, &mut setup.gmail, &setup.clock, scope),
        Err(Error::Temporary)
    ));
    let before = setup.gmail.calls().len();
    let first = look::list(&setup.db, &mut setup.gmail, &setup.clock, scope).unwrap();
    assert!(first.messages.is_empty());
    assert_eq!(setup.gmail.calls().len() - before, 40);
    let scope = ListScope {
        cursor: first.next_cursor.as_deref(),
        ..scope
    };
    let second = look::list(&setup.db, &mut setup.gmail, &setup.clock, scope).unwrap();
    assert_eq!(second.messages.len(), 20);
    let third = look::list(
        &setup.db,
        &mut setup.gmail,
        &setup.clock,
        ListScope {
            cursor: second.next_cursor.as_deref(),
            ..scope
        },
    )
    .unwrap();
    assert_eq!(third.messages.len(), 4);
    assert!(third.next_cursor.is_none());
}

#[test]
fn minimal_state_and_debug_never_include_mail_contents() {
    let mut setup = Setup::at(START, history(Rule::all_new()));
    setup.clock.advance(MINUTE);
    let addr = "private-sender@example.org";
    let bcc = "private-bcc@example.org";
    let subject = "Private subject marker";
    let preview = "Private preview marker";
    let body = format!(
        "Private body marker{}é",
        "x".repeat(65_535 - "Private body marker".len())
    );
    let payload = json!({"sender":addr,"subject":subject,"bccRecipients":[bcc],"plaintextBody":body,"snippet":preview});
    setup.gmail.put("a", payload.clone());
    setup.scan();
    let output = page(&mut setup, "1", None);
    let opened = look::open(
        &setup.db,
        &mut setup.gmail,
        &setup.clock,
        ASSIGNMENT,
        "1",
        &output.messages[0].message_ref,
    )
    .unwrap();
    assert!(opened.text_shortened);
    assert_eq!(opened.text.len(), 65_535);
    assert_eq!(opened.metadata.from.as_ref().unwrap().address, addr);
    let message = google::get_message(payload, true).unwrap().unwrap();
    let debug = format!("{output:?} {opened:?} {message:?}");
    for marker in [addr, bcc, subject, preview, "Private body marker"] {
        assert!(!debug.contains(marker), "Debug included a mail field");
        for entry in std::fs::read_dir(setup.scratch.path()).unwrap().flatten() {
            if entry.path().is_file() {
                let bytes = std::fs::read(entry.path()).unwrap();
                assert!(
                    !bytes
                        .windows(marker.len())
                        .any(|window| window == marker.as_bytes()),
                    "database or sidecar included a mail field"
                );
            }
        }
    }
    let path = setup.scratch.path().join(FILE_NAME);
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT module_id || ':' || storage_namespace FROM cortexkit_owner",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "plexus:mail-gmail"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn missing_subject_and_sender_are_returned_without_fabrication() {
    let mut setup = Setup::at(START, history(Rule::all_new()));
    setup.clock.advance(MINUTE);
    let id = setup.put("a");
    let fields = setup.gmail.message_mut(&id).as_object_mut().unwrap();
    fields.remove("subject");
    fields.remove("sender");
    setup.scan();
    assert_eq!(batch(next(&mut setup, "1", None, None)).count, 1);
    let listed = page(&mut setup, "1", None).messages.remove(0);
    assert_eq!(listed.subject, "");
    assert!(listed.from.is_none());
    let opened = look::open(
        &setup.db,
        &mut setup.gmail,
        &setup.clock,
        ASSIGNMENT,
        "1",
        &listed.message_ref,
    )
    .unwrap();
    assert_eq!(opened.metadata.subject, "");
    assert!(opened.metadata.from.is_none());
}
