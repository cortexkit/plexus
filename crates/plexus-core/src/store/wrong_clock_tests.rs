//! Times that were stored while the clock was a day ahead must not hold anything
//! up after the clock was set right.

use super::event_outbox::QuotaAdmission;
use super::github_bot_reads_store::BotReadAdmission;
use super::*;

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const NOW: i64 = 1_790_000_000_000;

fn store() -> PlexusStore {
    crate::test_scratch::open_store(&plexus_store_descriptor(crate::test_scratch::store_path()))
        .unwrap()
}

/// Catches builds that nobody polls, and bots that read nothing, for a day.
#[test]
fn requests_from_the_future_count_for_an_hour() {
    let store = store();
    let ahead = NOW + DAY;
    store.sql_for_test(|conn| {
        conn.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<75)
             INSERT INTO github_actions_quota SELECT 'full-' || i, {ahead}, 8 FROM n;
             WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<219)
             INSERT INTO github_bot_read_ledger SELECT 'bot', {ahead}, 16 FROM n;"
        ))
    });
    let build = |now| store.reserve_github_actions_flow_read_quota(now).unwrap();
    assert_eq!(
        build(NOW),
        QuotaAdmission::Deferred {
            retry_at_ms: NOW + HOUR + 1
        }
    );
    assert!(matches!(
        build(NOW + HOUR + 1),
        QuotaAdmission::Reserved { requests: 1, .. }
    ));
    let bot = |now| store.reserve_github_bot_read("bot", 1, now).unwrap();
    assert_eq!(
        bot(NOW),
        BotReadAdmission::Exhausted {
            retry_after_ms: HOUR
        }
    );
    assert_eq!(bot(NOW + HOUR), BotReadAdmission::Reserved);
}

/// Catches a repository without notices for a day, because nobody asks GitHub
/// again for the number that identifies it.
#[test]
fn a_look_at_a_repository_from_the_future_is_made_again() {
    let looked = |last_attempt_at_ms, resolved_at_ms: Option<i64>| event_outbox::RepoIdCacheEntry {
        repo: "owner/repo".into(),
        repo_id: resolved_at_ms.map(|_| 7),
        last_attempt_at_ms,
        resolved_at_ms,
        refused_at_ms: None,
    };
    assert!(looked(NOW + DAY, None).resolution_due(NOW));
    assert!(looked(NOW + DAY, Some(NOW + DAY)).resolution_due(NOW));
    assert!(!looked(NOW, None).resolution_due(NOW));
    assert!(!looked(NOW, Some(NOW)).resolution_due(NOW));
}
