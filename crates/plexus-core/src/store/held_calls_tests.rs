use super::*;

const BASAL: &str = "reserved:basal";
const DAY: i64 = AUDIT_MILLIS_PER_DAY;

fn store() -> PlexusStore {
    crate::test_scratch::open_store(&plexus_store_descriptor(crate::test_scratch::store_path()))
        .unwrap()
}

/// `count` results of the same size, for the calls `k1`, `k2` and so on.
fn add_results(store: &PlexusStore, custodian: &str, count: i64, bytes: usize) {
    let result = format!("\"{}\"", "x".repeat(bytes - 2));
    store.sql_for_test(|conn| {
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?2)
             INSERT INTO late_results(custodian, event_id, kind, call_key, scope_owner, scope_ref,
                                      scope_epoch, result, outcome, settled_at_ms)
             SELECT ?1, 'held:' || ?1 || ':k' || i, 'result', 'k' || i, 'reserved:prefrontal',
                    'program', 1, ?3, 'ok', ?4 FROM n",
            (custodian, count, &result, now_ms()),
        )
    });
}

fn seqs(page: &LatePage) -> Vec<u64> {
    page.rows.iter().map(|row| row.seq).collect()
}

/// Results of forty calls can be large together, and one alone can be larger than a page.
#[test]
fn a_page_ends_at_its_limit_or_when_it_is_full() {
    let store = store();
    add_results(&store, BASAL, 40, 1_000);
    let first = store.late_results(BASAL, 0, 100, 10_500).unwrap();
    assert_eq!((seqs(&first).len(), first.more), (10, true));
    let next = store.late_results(BASAL, 10, 5, 1 << 20).unwrap();
    assert_eq!(seqs(&next), [11, 12, 13, 14, 15]);
    assert!(next.more);
    let one = store.late_results(BASAL, 39, 100, 10).unwrap();
    assert_eq!((seqs(&one), one.more), (vec![40], false));
}

#[test]
fn an_acknowledged_result_is_gone_and_the_cursor_stays_known() {
    let store = store();
    add_results(&store, BASAL, 3, 10);
    add_results(&store, "reserved:other", 1, 10);
    store.acknowledge_late_results(BASAL, 2).unwrap();
    let left = store.late_results(BASAL, 0, 100, 1 << 20).unwrap();
    assert_eq!(seqs(&left), [3]);
    store.acknowledge_late_results(BASAL, 3).unwrap();
    // An older acknowledgement that arrives late takes nothing back.
    store.acknowledge_late_results(BASAL, 1).unwrap();
    assert_eq!(store.late_results_head(BASAL).unwrap(), 3);
    let other = store.late_results("reserved:other", 0, 100, 1 << 20);
    assert_eq!(seqs(&other.unwrap()), [4]);
    assert_eq!(store.late_results_head("reserved:other").unwrap(), 4);
}

#[test]
fn a_result_that_nobody_collects_is_dropped_after_a_day() {
    let store = store();
    add_results(&store, BASAL, 1_001, 10);
    store.prune_late_results(now_ms()).unwrap();
    let kept = store.late_results(BASAL, 0, 2_000, 1 << 20).unwrap();
    assert_eq!((kept.rows.len(), kept.rows[0].seq), (1_000, 2));
    assert!(kept.rows.iter().all(|row| row.result.is_some()));

    store.prune_late_results(now_ms() + DAY).unwrap();
    let kept = store.late_results(BASAL, 0, 2_000, 1 << 20).unwrap();
    assert_eq!(kept.rows.len(), 1_000);
    assert!(kept
        .rows
        .iter()
        .all(|row| row.kind == "expired" && row.result.is_none()));
    // Another pass finds nothing to do.
    let before = store.sql_for_test(|conn| Ok(conn.total_changes()));
    store.prune_late_results(now_ms() + DAY).unwrap();
    assert_eq!(store.sql_for_test(|conn| Ok(conn.total_changes())), before);
}

#[test]
fn each_result_is_announced_until_it_was_noted() {
    let store = store();
    add_results(&store, BASAL, 2, 10);
    assert_eq!(store.unannounced_late_results(10).unwrap().len(), 2);
    store.late_result_announced(1).unwrap();
    let left = store.unannounced_late_results(10).unwrap();
    assert_eq!((left.len(), left[0].call_key.as_str()), (1, "k2"));
}
