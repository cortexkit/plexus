//! Durable ownership and recovery of a priced web search that has not run.

use super::{PlexusStore, StoreError};
use rusqlite::OptionalExtension;

pub(crate) struct WaitingSearchRow {
    pub resume_id: String,
    pub caller: String,
    pub payload: String,
    pub budget_owner: String,
    pub request_id: String,
    pub first_pending_at_ms: i64,
    pub expires_at_ms: i64,
    pub next_check_at_ms: i64,
}

pub(crate) struct PendingWithdrawal {
    pub resume_id: String,
    pub owner: String,
    pub request_id: String,
}

impl PlexusStore {
    pub(crate) fn insert_search_card(&self, row: &WaitingSearchRow) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO web_search_card_wait
                   (resume_id, caller, payload, budget_owner, request_id,
                    first_pending_at_ms, expires_at_ms, next_check_at_ms, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'in_flight')",
                (
                    &row.resume_id,
                    &row.caller,
                    &row.payload,
                    &row.budget_owner,
                    &row.request_id,
                    row.first_pending_at_ms,
                    row.expires_at_ms,
                    row.next_check_at_ms,
                ),
            )?;
            Ok(())
        })
    }

    pub(crate) fn claim_search_card(
        &self,
        resume_id: &str,
        caller: &str,
        now_ms: i64,
    ) -> Result<Option<(String, i64, i64)>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            // Claim and read in the same statement. A lost process may have sent
            // the search already, so startup never promotes a claim back to ready.
            conn.query_row(
                "UPDATE web_search_card_wait SET state = 'in_flight'
                 WHERE resume_id = ?1 AND caller = ?2 AND expires_at_ms > ?3 AND state = 'ready'
                 RETURNING payload, expires_at_ms, next_check_at_ms",
                (resume_id, caller, now_ms),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
        })
    }

    pub(crate) fn keep_search_card(
        &self,
        resume_id: &str,
        payload: &str,
        next_check_at_ms: i64,
        handed_out: bool,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE web_search_card_wait SET state = ?4, payload = ?2, next_check_at_ms = ?3
                 WHERE resume_id = ?1 AND state = 'in_flight'",
                (
                    resume_id,
                    payload,
                    next_check_at_ms,
                    if handed_out { "ready" } else { "in_flight" },
                ),
            )
            .map(|changed| changed != 0)
        })
    }

    pub(crate) fn hand_out_search_card(&self, resume_id: &str) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE web_search_card_wait SET state = 'ready' WHERE resume_id = ?1 AND state = 'in_flight'", [resume_id])
                .map(|changed| changed != 0)
        })
    }

    pub(crate) fn remove_search_card(&self, resume_id: &str) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM web_search_card_wait WHERE resume_id = ?1",
                [resume_id],
            )?;
            Ok(())
        })
    }

    pub(crate) fn abandon_search_card(
        &self,
        resume_id: &str,
        retry_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE web_search_card_wait SET state = 'withdraw', payload = '', caller = '', next_check_at_ms = ?2
                 WHERE resume_id = ?1 AND state = 'in_flight'",
                (resume_id, retry_at_ms),
            )?;
            Ok(())
        })
    }

    pub(crate) fn recover_search_cards(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            // A claim may have died before revealing its id or after dispatch.
            // Recover only the withdrawal, not authority to run the search.
            conn.execute(
                "UPDATE web_search_card_wait SET state = 'withdraw', payload = '', caller = '', next_check_at_ms = 0
                 WHERE state = 'in_flight'",
                [],
            )?;
            Ok(())
        })
    }

    pub(crate) fn pending_search_card_withdrawals(
        &self,
        limit: u32,
        at_ms: i64,
    ) -> Result<Vec<PendingWithdrawal>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT resume_id, budget_owner, request_id FROM web_search_card_wait
                 WHERE state = 'withdraw' AND (next_check_at_ms <= ?2
                     -- No try is put off for longer, so this was set with a wrong clock.
                     OR next_check_at_ms > ?2 + 30000)
                 ORDER BY next_check_at_ms, resume_id LIMIT ?1",
            )?;
            let rows = statement.query_map((limit, at_ms), |row| {
                Ok(PendingWithdrawal {
                    resume_id: row.get(0)?,
                    owner: row.get(1)?,
                    request_id: row.get(2)?,
                })
            })?;
            rows.collect()
        })
    }

    pub(crate) fn defer_search_card_withdrawal(
        &self,
        resume_id: &str,
        at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("UPDATE web_search_card_wait SET next_check_at_ms = ?2 WHERE resume_id = ?1 AND state = 'withdraw'",
                (resume_id, at_ms.saturating_add(30_000)))?;
            Ok(())
        })
    }

    pub(crate) fn count_search_card_withdrawals(&self) -> Result<i64, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT count(*) FROM web_search_card_wait WHERE state = 'withdraw'",
                [],
                |row| row.get(0),
            )
        })
    }

    pub(crate) fn prune_search_cards(&self, now_ms: i64) -> Result<usize, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            // A live claim may already be sending. Its owner settles it, or
            // startup recovers it after a crash. Keep queued retries intact.
            conn.execute(
                "UPDATE web_search_card_wait
                 SET state = 'withdraw', payload = '', caller = '', next_check_at_ms = ?1
                 WHERE state = 'ready' AND expires_at_ms <= ?1",
                [now_ms],
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches a card that stays open for a day after the clock was a day ahead.
    #[test]
    fn a_withdrawal_that_was_planned_in_the_future_is_due() {
        const DAY: i64 = 86_400_000;
        let path = crate::test_scratch::Scratch::database("search-card-clock");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            path.to_string_lossy(),
        ))
        .unwrap();
        let row = WaitingSearchRow {
            resume_id: "wsr-clock".into(),
            caller: "caller".into(),
            payload: "reviewed search".into(),
            budget_owner: "tracker".into(),
            request_id: "request".into(),
            first_pending_at_ms: 10,
            expires_at_ms: 20,
            next_check_at_ms: 19,
        };
        store.insert_search_card(&row).unwrap();
        store
            .abandon_search_card(&row.resume_id, DAY + 30_000)
            .unwrap();
        let due = |now| store.pending_search_card_withdrawals(8, now).unwrap().len();
        assert_eq!(due(DAY), 0, "it waits half a minute");
        assert_eq!(due(20), 1);
    }

    #[test]
    fn expiry_preserves_a_live_claim_until_restart_recovery() {
        let path = crate::test_scratch::Scratch::database("search-card-live-claim");
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            path.to_string_lossy(),
        ))
        .unwrap();
        let row = WaitingSearchRow {
            resume_id: "wsr-claim".into(),
            caller: "caller".into(),
            payload: "reviewed search".into(),
            budget_owner: "tracker".into(),
            request_id: "request".into(),
            first_pending_at_ms: 10,
            expires_at_ms: 20,
            next_check_at_ms: 19,
        };
        store.insert_search_card(&row).unwrap();
        assert!(store.hand_out_search_card(&row.resume_id).unwrap());
        assert_eq!(
            store
                .claim_search_card(&row.resume_id, "caller", 19)
                .unwrap(),
            Some((row.payload, 20, 19))
        );

        assert_eq!(store.prune_search_cards(20).unwrap(), 0);
        assert!(store
            .pending_search_card_withdrawals(8, 20)
            .unwrap()
            .is_empty());

        store.recover_search_cards().unwrap();
        let queued = store.pending_search_card_withdrawals(8, 20).unwrap();
        assert_eq!(queued.len(), 1, "the claim must still exist for recovery");
        assert_eq!(queued[0].resume_id, row.resume_id);
        assert_eq!(queued[0].request_id, row.request_id);
    }
}
