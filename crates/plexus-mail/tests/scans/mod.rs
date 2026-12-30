use super::*;
use plexus_mail::{
    look::{CallError, Error},
    store::{FILE_NAME, State},
    test_support::Call,
};
use std::collections::BTreeSet;

fn newly_admitted(setup: &Setup, after: i64) -> Vec<(i64, String)> {
    let db = rusqlite::Connection::open(setup.scratch.path().join(FILE_NAME)).unwrap();
    db.prepare("SELECT position,message FROM admissions WHERE position>?1 ORDER BY position")
        .unwrap()
        .query_map([after], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn eight_in_one_thread_and_only_matching_siblings_once() {
    let mut setup = Setup::new();
    let old = setup
        .gmail
        .put("busy", json!({"internalDate":(START - MINUTE).to_string()}));
    setup.clock.advance(MINUTE);
    let wanted: BTreeSet<_> = (0..8).map(|_| setup.put("busy")).collect();
    setup.gmail.put("busy", json!({"subject":"Payment terms"}));
    setup
        .gmail
        .put("busy", json!({"labelIds":["SENT","INBOX"]}));
    setup.gmail.put("busy", json!({"labelIds":["DRAFT"]}));
    let archived = setup.gmail.put("busy", json!({"labelIds":["UNREAD"]}));
    setup.scan();
    let rows = newly_admitted(&setup, 0);
    assert_eq!(
        rows.iter()
            .map(|(_, id)| id.clone())
            .collect::<BTreeSet<_>>(),
        wanted
    );
    assert!(setup.gmail.calls().contains(&Call::Thread));
    setup.gmail.set_labels(&old, &["UNREAD"]);
    setup.gmail.set_labels(&old, &["INBOX", "UNREAD"]);
    setup.gmail.set_labels(&archived, &["INBOX"]);
    setup.scan();
    assert_eq!(
        newly_admitted(&setup, rows.last().unwrap().0),
        vec![(9, archived)]
    );
    setup.scan();
    assert!(newly_admitted(&setup, 9).is_empty());
}

#[test]
fn page_two_failure_commits_no_admissions_or_watermark() {
    let mut setup = Setup::new();
    setup.scan();
    let first = setup.clock.now_ms();
    setup.clock.advance(5 * DAY);
    let want: BTreeSet<_> = (0..120).map(|n| setup.put(&format!("thread{n}"))).collect();
    setup.clock.advance(4 * DAY);
    setup.gmail.fail_call(1, CallError::Temporary);
    assert_eq!(
        look::run(&setup.db, &mut setup.gmail, &setup.clock, ACCOUNT, true),
        Err(Error::Temporary)
    );
    assert!(newly_admitted(&setup, 0).is_empty());
    assert_eq!(
        setup.db.status(ACCOUNT).unwrap().unwrap().last_finished_ms,
        Some(first)
    );
    assert!(setup.db.gap(ASSIGNMENT, "1").unwrap().is_none());
    setup.clock.advance(3 * DAY);
    let before = setup.gmail.calls().len();
    setup.scan();
    assert_eq!(
        &setup.gmail.calls()[before..],
        &[Call::Search, Call::Search, Call::Search]
    );
    assert_eq!(
        newly_admitted(&setup, 0)
            .into_iter()
            .map(|(_, id)| id)
            .collect::<BTreeSet<_>>(),
        want
    );
    setup.scan();
    assert!(newly_admitted(&setup, 120).is_empty());
}

#[test]
fn old_siblings_never_borrow_timestamps_and_late_inbox_has_two_day_overlap() {
    let mut setup = Setup::new();
    setup.gmail.set_mailbox_offset(-11 * 3600);
    setup.clock.advance(MINUTE);
    let early = setup.gmail.put("busy", json!({"labelIds":["SPAM"]}));
    let archived = setup.put("archived");
    setup.gmail.set_labels(&archived, &[]);
    setup.scan();
    assert!(newly_admitted(&setup, 0).is_empty());
    setup.clock.advance(HOUR);
    setup.gmail.set_labels(&early, &["INBOX"]);
    setup.scan();
    assert_eq!(newly_admitted(&setup, 0), vec![(1, early)]);
    let late = setup.gmail.put("busy", json!({"labelIds":["SPAM"]}));
    let imported = setup.gmail.put(
        "busy",
        json!({"internalDate":(START-30*DAY).to_string(),"date":"2027-01-15T12:00:00Z"}),
    );
    setup.clock.advance(3 * DAY);
    setup.scan();
    setup.gmail.set_labels(&late, &["INBOX"]);
    for _ in 0..6 {
        setup.gmail.put("busy", json!({"labelIds":["SENT"]}));
    }
    let new = setup.put("busy");
    setup.scan();
    assert_eq!(newly_admitted(&setup, 1), vec![(2, new)]);
    assert!(
        !newly_admitted(&setup, 0)
            .iter()
            .any(|(_, id)| id == &imported)
    );
}

#[test]
fn clock_an_hour_off_is_not_an_empty_success() {
    let mut setup = Setup::new();
    setup.clock.advance(MINUTE);
    setup.put("t");
    setup.gmail.set_server_offset(HOUR);
    assert_eq!(
        look::run(&setup.db, &mut setup.gmail, &setup.clock, ACCOUNT, true),
        Err(Error::ClockWrong)
    );
    let status = setup.db.status(ACCOUNT).unwrap().unwrap();
    assert_eq!(status.state, State::ClockWrong);
    assert_eq!(status.last_finished_ms, None);
    assert!(newly_admitted(&setup, 0).is_empty());
    setup.gmail.set_server_offset(0);
    setup.scan();
    assert_eq!(newly_admitted(&setup, 0).len(), 1);
}

#[test]
fn uncertainty_excludes_start_and_both_sides_of_edit() {
    let mut setup = Setup::new();
    let change = START + 10 * MINUTE;
    let old = rule(&[ADA], Some("Invoice"));
    let both = rule(&[ADA, BO], Some("Invoice"));
    let edited = History::new(
        ADDRESS.into(),
        START,
        vec![
            version("1", START, Some(change), old),
            version("2", change, None, both),
        ],
    )
    .unwrap();
    setup.clock.advance(11 * MINUTE);
    setup
        .db
        .apply_assignment(
            ACCOUNT,
            ASSIGNMENT,
            Some("1"),
            &edited,
            setup.clock.now_ms(),
        )
        .unwrap();
    setup.gmail.set_server_offset(5_000);
    for receipt in [START + 5_000, change - 5_000, change + 5_000] {
        setup
            .gmail
            .put("t", json!({"internalDate":receipt.to_string()}));
    }
    let safe = setup.gmail.put(
        "t",
        json!({"internalDate":(change+7_000).to_string(),"sender":BO}),
    );
    setup.scan();
    assert_eq!(newly_admitted(&setup, 0), vec![(1, safe)]);
}

#[test]
fn restore_floor_is_per_assignment_and_gap_survives_unreadable_pages() {
    let mut setup = Setup::at(START + HOUR, history(Rule::all_new()));
    let floor = setup.clock.now_ms();
    let restored = setup.db.gap(ASSIGNMENT, "1").unwrap().unwrap();
    assert_eq!((restored.from_ms, restored.until_ms), (START, floor));
    setup
        .db
        .apply_assignment(
            ACCOUNT,
            "other",
            None,
            &History::new(
                "other@example.com".into(),
                floor - MINUTE,
                vec![version("3", floor - MINUTE, None, Rule::all_new())],
            )
            .unwrap(),
            floor,
        )
        .unwrap();
    setup
        .gmail
        .put("t", json!({"internalDate":(floor-3_000).to_string()}));
    setup.clock.advance(MINUTE);
    let new = setup.put("t");
    setup.gmail.replace_reply(0, json!({"threads":23}));
    assert_eq!(
        look::run(&setup.db, &mut setup.gmail, &setup.clock, ACCOUNT, true),
        Err(Error::Unreadable)
    );
    let gap = setup.db.gap(ASSIGNMENT, "1").unwrap().unwrap();
    assert_ne!(gap.id, restored.id);
    assert!(!setup.db.gap_seen(ASSIGNMENT, "1", &restored.id).unwrap());
    setup.scan();
    setup.scan();
    assert_eq!(newly_admitted(&setup, 0), vec![(1, new)]);
    assert!(setup.db.gap_seen(ASSIGNMENT, "1", &gap.id).unwrap());
    let last = setup
        .db
        .status(ACCOUNT)
        .unwrap()
        .unwrap()
        .last_finished_ms
        .unwrap();
    setup.clock.advance(35 * DAY);
    setup.scan();
    let gap = setup.db.gap(ASSIGNMENT, "1").unwrap().unwrap();
    assert_eq!((gap.from_ms, gap.until_ms), (last, last + 5 * DAY));
}

#[test]
fn four_hundred_seeded_arrival_runs_match_the_model() {
    // Independent model: the test puts each ID into `expected` only when
    // the event elected an eligible arrival. It does not inspect the query,
    // replay window, parser, or store to determine what should be seen.
    let mut setup = Setup::new();
    setup.db.skip_disk_sync_for_model().unwrap();
    setup.db.remove_account(ACCOUNT).unwrap();
    for seed in 0..400_u64 {
        let mut rng = seed + 1;
        let mut random = |bound| {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (rng >> 32) % bound
        };
        setup.clock.advance(DAY);
        let first = setup.clock.now_ms();
        setup
            .db
            .apply_assignment(
                ACCOUNT,
                ASSIGNMENT,
                None,
                &History::new(
                    ADDRESS.into(),
                    first,
                    vec![version("1", first, None, rule(&[ADA], Some("Invoice")))],
                )
                .unwrap(),
                first,
            )
            .unwrap();
        setup.gmail = Mailbox::new(ACCOUNT, setup.clock.clone());
        let mut expected = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut high = 0;
        let mut last = first;
        for _ in 0..60 {
            let event = random(10);
            let delay = if event < 3 {
                [MINUTE, HOUR, DAY, 9 * DAY][random(4) as usize]
            } else {
                MINUTE
            };
            if setup.clock.now_ms() + delay - last > 20 * DAY {
                setup.scan();
                last = setup.clock.now_ms();
                observe_positions(&setup, &mut high, &mut seen, seed);
            }
            setup.clock.advance(delay);
            let thread = format!("t{}", random(5));
            match event {
                0..=5 => {
                    expected.insert(setup.put(&thread));
                }
                6 => {
                    setup.gmail.put(&thread, json!({"sender":BO}));
                }
                _ => {
                    setup.scan();
                    last = setup.clock.now_ms();
                    observe_positions(&setup, &mut high, &mut seen, seed);
                }
            }
        }
        setup.scan();
        observe_positions(&setup, &mut high, &mut seen, seed);
        assert_eq!(seen, expected, "seed {seed}");
        model_delivery(&mut setup, first, seed);
        setup.db.remove_account(ACCOUNT).unwrap();
    }
}

fn model_delivery(setup: &mut Setup, start: i64, seed: u64) {
    use plexus_mail::store::{BatchRequest, BatchResult, PreviousDisposition, PreviousSettlement};

    fn draw(
        setup: &mut Setup,
        revision: &str,
        position: Option<&str>,
        settle: Option<PreviousSettlement<'_>>,
    ) -> BatchResult {
        look::next_batch(
            &setup.db,
            &mut setup.gmail,
            &setup.clock,
            BatchRequest {
                assignment_id: ASSIGNMENT,
                revision,
                accepted_position: position,
                discard_batch_ref: None,
                settle_previous: settle,
            },
        )
        .unwrap()
    }
    let nothing = BatchResult::Nothing {
        position: None,
        more: false,
    };
    assert_eq!(
        draw(setup, "1", Some("foreign-position"), None),
        BatchResult::PositionReset,
        "seed {seed}"
    );
    assert!(setup.db.gap(ASSIGNMENT, "1").unwrap().is_some());
    assert_eq!(
        draw(setup, "1", None, None),
        nothing,
        "pre-reset mail in seed {seed}"
    );
    setup.clock.advance(MINUTE);
    setup.put("post-reset");
    setup.scan();
    let BatchResult::Batch(old) = draw(setup, "1", None, None) else {
        panic!("lost post-reset mail in seed {seed}");
    };
    assert_eq!(old.count, 1);

    setup.clock.advance(MINUTE);
    let edited = setup.clock.now_ms();
    setup
        .db
        .apply_assignment(
            ACCOUNT,
            ASSIGNMENT,
            Some("1"),
            &History::new(
                ADDRESS.into(),
                start,
                vec![
                    version("1", start, Some(edited), rule(&[ADA], Some("Invoice"))),
                    version("2", edited, None, rule(&[ADA], Some("Invoice"))),
                ],
            )
            .unwrap(),
            edited,
        )
        .unwrap();
    let settle = PreviousSettlement {
        revision: "1",
        position: &old.position,
        batch_ref: &old.batch_ref,
        disposition: if seed.is_multiple_of(2) {
            PreviousDisposition::Accepted
        } else {
            PreviousDisposition::Discard
        },
    };
    if seed % 4 >= 2 {
        setup.clock.advance(30 * DAY - MINUTE);
        setup.put("waiting-after-expiry");
        setup.scan();
        assert_eq!(
            draw(setup, "2", None, Some(settle)),
            BatchResult::PositionReset,
            "expired proof in seed {seed}"
        );
        assert_eq!(
            draw(setup, "2", None, Some(settle)),
            BatchResult::SettlementRefused
        );
        let current = draw(setup, "2", None, None);
        let BatchResult::Batch(new) = current else {
            panic!("lost newer mail in seed {seed}");
        };
        assert_eq!(new.count, 1);
        assert_ne!(new.position, old.position);
    } else {
        assert_eq!(
            draw(setup, "2", None, None),
            BatchResult::BatchChanged {
                revision: "1".into(),
                position: old.position.clone(),
                batch_ref: old.batch_ref.clone(),
            }
        );
        let current = draw(setup, "2", None, Some(settle));
        if seed.is_multiple_of(2) {
            assert_eq!(current, nothing, "accepted mail replayed in seed {seed}");
        } else {
            let BatchResult::Batch(ref replacement) = current else {
                panic!("discarded mail lost in seed {seed}");
            };
            assert_eq!(replacement.count, 1);
            assert_ne!(replacement.position, old.position);
        }
        assert_eq!(draw(setup, "2", None, Some(settle)), current);
    }
}

fn observe_positions(setup: &Setup, high: &mut i64, seen: &mut BTreeSet<String>, seed: u64) {
    for (position, id) in newly_admitted(setup, *high) {
        assert!(seen.insert(id), "repeated admission in seed {seed}");
        *high = position;
    }
}
