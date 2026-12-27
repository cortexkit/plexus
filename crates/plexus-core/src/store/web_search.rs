//! Store access shared by search facades: monthly allowances,
//! per-backend rate limits, query audit rows and candidate connections.

use cortexkit_store::StoreError;
use rusqlite::OptionalExtension;

use super::{default_search, now_ms, AuditRecord, LooseningWrite, PlexusStore};
use crate::web_search::connection_status_can_search;
use crate::web_search::providers::{provider_named, ProviderName, PROVIDER_NAMES};

pub const MAX_WEB_SEARCH_ALLOWANCE: u32 = 10_000_000;

impl PlexusStore {
    pub(crate) fn web_search_spend_memory(&self) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT state FROM web_search_spend_memory WHERE id=1",
                [],
                |row| row.get(0),
            )
            .optional()
        })
    }

    pub(crate) fn save_web_search_spend_memory(&self, state: &str) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO web_search_spend_memory (id, state) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET state=excluded.state",
                [state],
            )?;
            Ok(())
        })
    }
}

/// A counted attempt is reserved unless the configured allowance is exhausted.
#[derive(Debug, PartialEq, Eq)]
pub enum WebSearchAllowanceAdmission {
    Reserved(WebSearchAllowanceReservation),
    Exhausted,
}

/// A counted attempt, bound to the UTC month in which it was admitted. Keep it
/// for Sent/OutcomeUnknown; consume it with `release_web_search_allowance` when
/// nothing was sent. It is deliberately not Clone, so settlement owns the receipt.
#[derive(Debug, PartialEq, Eq)]
pub struct WebSearchAllowanceReservation {
    owner_principal: String,
    provider: String,
    month_utc: String,
}

fn validate_provider(provider: &str) -> Result<(), StoreError> {
    if provider_named(provider).is_none() {
        return Err(StoreError::Backend("unknown web search provider".into()));
    }
    Ok(())
}

pub(super) fn allowance_on_conn(
    conn: &rusqlite::Connection,
    provider: &str,
) -> rusqlite::Result<Option<u32>> {
    conn.query_row(
        "SELECT allowance FROM web_search_allowances WHERE provider = ?1",
        [provider],
        |row| row.get(0),
    )
    .optional()
}

pub(super) fn month_on_conn(conn: &rusqlite::Connection, at_ms: i64) -> rusqlite::Result<String> {
    conn.query_row(
        "SELECT strftime('%Y-%m', ?1 / 1000.0, 'unixepoch')",
        [at_ms],
        |row| row.get(0),
    )
}

pub(super) fn allowance_used_on_conn(
    conn: &rusqlite::Connection,
    provider: &str,
    owner_principal: &str,
    month: &str,
) -> rusqlite::Result<u32> {
    Ok(conn
        .query_row(
            "SELECT used FROM web_search_allowance_counts
         WHERE principal = ?1 AND provider = ?2 AND month_utc = ?3",
            (owner_principal, provider, month),
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

/// Operator-set per-minute limits for one web search backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSearchLimits {
    /// Calls one caller (a principal, plus its verified agent when present)
    /// may make per minute.
    pub per_caller_per_minute: u32,
    /// Calls every caller together may make per minute.
    pub per_backend_per_minute: u32,
}

fn limits_on_conn(
    conn: &rusqlite::Connection,
    backend: &str,
) -> rusqlite::Result<Option<WebSearchLimits>> {
    conn.query_row(
        "SELECT per_caller_per_minute, per_backend_per_minute
         FROM web_search_limits WHERE backend = ?1",
        [backend],
        |row| {
            Ok(WebSearchLimits {
                per_caller_per_minute: row.get(0)?,
                per_backend_per_minute: row.get(1)?,
            })
        },
    )
    .optional()
}

/// Replace the limits in the caller's transaction and return the row they replaced.
fn write_limits_on_conn(
    conn: &rusqlite::Connection,
    backend: &str,
    limits: WebSearchLimits,
) -> rusqlite::Result<Option<WebSearchLimits>> {
    let previous = limits_on_conn(conn, backend)?;
    conn.execute(
        "INSERT INTO web_search_limits
            (backend, per_caller_per_minute, per_backend_per_minute, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (backend) DO UPDATE SET
            per_caller_per_minute = excluded.per_caller_per_minute,
            per_backend_per_minute = excluded.per_backend_per_minute,
            updated_at_ms = excluded.updated_at_ms",
        rusqlite::params![
            backend,
            limits.per_caller_per_minute,
            limits.per_backend_per_minute,
            now_ms()
        ],
    )?;
    Ok(previous)
}

fn check_allowance(provider: &str, allowance: Option<u32>) -> Result<(), StoreError> {
    validate_provider(provider)?;
    if allowance.is_some_and(|count| !(1..=MAX_WEB_SEARCH_ALLOWANCE).contains(&count)) {
        return Err(StoreError::Backend(
            "web search allowance must be between 1 and 10000000".into(),
        ));
    }
    Ok(())
}

/// Write or remove one provider's limit in the caller's transaction, with an
/// audit row when a principal is named, and return the replaced value.
pub(super) fn write_allowance_on_conn(
    conn: &rusqlite::Connection,
    provider: &str,
    allowance: Option<u32>,
    audit_principal: Option<&str>,
) -> rusqlite::Result<Option<u32>> {
    let previous = allowance_on_conn(conn, provider)?;
    if let Some(allowance) = allowance {
        conn.execute(
            "INSERT INTO web_search_allowances (provider, allowance) VALUES (?1, ?2)
             ON CONFLICT (provider) DO UPDATE SET allowance = excluded.allowance",
            (provider, allowance),
        )?;
    } else {
        conn.execute(
            "DELETE FROM web_search_allowances WHERE provider = ?1",
            [provider],
        )?;
    }
    if let Some(principal) = audit_principal {
        let mut record = AuditRecord::ceremony(
            principal,
            None,
            None,
            "set_web_search_allowance",
            "write",
            None,
        );
        record.args_redaction_summary = Some(
            serde_json::json!({
                "provider": provider, "previous": previous, "new": allowance,
            })
            .to_string(),
        );
        super::append_audit_on_conn(conn, &record, None, None, None, None)?;
    }
    Ok(previous)
}

impl PlexusStore {
    pub fn web_search_allowance(&self, provider: &str) -> Result<Option<u32>, StoreError> {
        validate_provider(provider)?;
        self.inner
            .with_read(|conn| allowance_on_conn(conn, provider))
    }

    /// Set a monthly limit applied separately to each connection owner's usage,
    /// without resetting any usage when that owner reconnects.
    pub fn set_web_search_allowance(
        &self,
        provider: &str,
        allowance: u32,
    ) -> Result<Option<u32>, StoreError> {
        self.write_web_search_allowance(provider, Some(allowance), None)
    }

    /// Remove only the limit. Retained usage applies if the limit is set again.
    pub fn clear_web_search_allowance(&self, provider: &str) -> Result<Option<u32>, StoreError> {
        self.write_web_search_allowance(provider, None, None)
    }

    /// App allowance changes and their audit records commit together.
    pub fn set_web_search_allowance_audited(
        &self,
        provider: &str,
        allowance: Option<u32>,
        principal: &str,
    ) -> Result<Option<u32>, StoreError> {
        self.write_web_search_allowance(provider, allowance, Some(principal))
    }

    /// Set the monthly limit, or remove it with `None`, and return the value
    /// this replaced. Raising or removing a limit lifts the person's own cap
    /// on what a key may spend, so it needs the limit the person `confirmed`.
    pub fn change_web_search_allowance(
        &self,
        provider: &str,
        allowance: Option<u32>,
        confirmed: Option<u32>,
    ) -> Result<LooseningWrite<Option<u32>, u32>, StoreError> {
        check_allowance(provider, allowance)?;
        self.inner.with_search_limit_write(|conn| {
            let stored = allowance_on_conn(conn, provider)?;
            let loosens = stored.is_some_and(|stored| allowance.is_none_or(|new| new > stored));
            if let Some(refusal) = LooseningWrite::refusal(stored, confirmed.as_ref(), loosens) {
                return Ok(refusal);
            }
            self.write_and_journal_allowance(conn, provider, allowance, None)
                .map(LooseningWrite::Written)
        })
    }

    fn write_web_search_allowance(
        &self,
        provider: &str,
        allowance: Option<u32>,
        audit_principal: Option<&str>,
    ) -> Result<Option<u32>, StoreError> {
        check_allowance(provider, allowance)?;
        self.inner.with_search_limit_write(|conn| {
            self.write_and_journal_allowance(conn, provider, allowance, audit_principal)
        })
    }

    fn write_and_journal_allowance(
        &self,
        conn: &rusqlite::Connection,
        provider: &str,
        allowance: Option<u32>,
        audit_principal: Option<&str>,
    ) -> rusqlite::Result<Option<u32>> {
        let prior = write_allowance_on_conn(conn, provider, allowance, audit_principal)?;
        self.record_limit(super::limits_journal::Entry::SearchAllowance {
            provider: provider.into(),
            allowance,
        })?;
        Ok(prior)
    }

    /// Count for the calendar month UTC containing `at_ms` (Unix milliseconds).
    /// `owner_principal` is the resolved connection's owner, not a caller that
    /// invokes it through a grant. All of that owner's connections share usage.
    pub fn web_search_allowance_used(
        &self,
        provider: &str,
        owner_principal: &str,
        at_ms: i64,
    ) -> Result<u32, StoreError> {
        validate_provider(provider)?;
        self.inner.with_read(|conn| {
            let month = month_on_conn(conn, at_ms)?;
            allowance_used_on_conn(conn, provider, owner_principal, &month)
        })
    }

    /// Check the live allowance and reserve one attempt in the same fenced
    /// transaction. The caller supplies its admission clock in Unix milliseconds.
    /// Pass the resolved connection's owner as `owner_principal`, never the
    /// grantee making the call; reconnecting must not create a fresh allowance.
    /// With no allowance set, reserve and count the attempt without a cap.
    pub fn reserve_web_search_allowance(
        &self,
        provider: &str,
        owner_principal: &str,
        at_ms: i64,
    ) -> Result<WebSearchAllowanceAdmission, StoreError> {
        validate_provider(provider)?;
        let admission = self.inner.with_conn_fenced(|conn| {
            let allowance = allowance_on_conn(conn, provider)?;
            let month = month_on_conn(conn, at_ms)?;
            let changed = conn.execute(
                "INSERT INTO web_search_allowance_counts (principal, provider, month_utc, used)
                VALUES (?1, ?2, ?3, 1)
                ON CONFLICT (principal, provider, month_utc) DO UPDATE SET used = used + 1
                WHERE ?4 IS NULL OR used < ?4",
                rusqlite::params![owner_principal, provider, month, allowance],
            )?;
            if changed == 0 {
                return Ok(WebSearchAllowanceAdmission::Exhausted);
            }
            Ok(WebSearchAllowanceAdmission::Reserved(
                WebSearchAllowanceReservation {
                    owner_principal: owner_principal.to_owned(),
                    provider: provider.to_owned(),
                    month_utc: month,
                },
            ))
        })?;
        if matches!(admission, WebSearchAllowanceAdmission::Reserved(_)) {
            self.inner.wake_overview_counts();
        }
        Ok(admission)
    }

    /// Release a NotSent attempt against its original month, even if the month
    /// rolled over or the allowance was cleared while dispatch was in flight.
    /// Returns false if the count is already zero or absent; never underflows.
    pub fn release_web_search_allowance(
        &self,
        reservation: WebSearchAllowanceReservation,
    ) -> Result<bool, StoreError> {
        let changed = self.inner.with_conn_fenced(|conn| {
            Ok(conn.execute(
                "UPDATE web_search_allowance_counts SET used = used - 1
                WHERE principal = ?1 AND provider = ?2 AND month_utc = ?3 AND used > 0",
                (
                    reservation.owner_principal,
                    reservation.provider,
                    reservation.month_utc,
                ),
            )? == 1)
        })?;
        if changed {
            self.inner.wake_overview_counts();
        }
        Ok(changed)
    }

    /// The stored limits for `backend`, or `None` when the operator never set
    /// any and the compiled defaults apply.
    pub fn web_search_limits(&self, backend: &str) -> Result<Option<WebSearchLimits>, StoreError> {
        self.inner.with_read(|conn| limits_on_conn(conn, backend))
    }

    /// Replace the limits for `backend` and return the row it replaced. The
    /// read of the old row and the write share one transaction, so the row
    /// returned is the one this write replaced even when another write lands
    /// at the same moment.
    pub fn set_web_search_limits(
        &self,
        backend: &str,
        limits: WebSearchLimits,
    ) -> Result<Option<WebSearchLimits>, StoreError> {
        self.inner
            .with_conn_fenced(|conn| write_limits_on_conn(conn, backend, limits))
    }

    /// [`Self::set_web_search_limits`], except that a higher limit needs the
    /// limits in force that the person `confirmed`, unless something else caps
    /// what the provider may be used for: its monthly limit. GitHub code search
    /// uses no key and has none, so it never asks.
    pub fn change_web_search_limits(
        &self,
        backend: &str,
        limits: WebSearchLimits,
        confirmed: Option<&WebSearchLimits>,
    ) -> Result<LooseningWrite<Option<WebSearchLimits>, WebSearchLimits>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let stored =
                limits_on_conn(conn, backend)?.unwrap_or_else(crate::web_search::default_limits);
            let raised = limits.per_caller_per_minute > stored.per_caller_per_minute
                || limits.per_backend_per_minute > stored.per_backend_per_minute;
            let asks = raised
                && backend != crate::code_search::BACKEND
                && allowance_on_conn(conn, backend)?.is_none();
            if let Some(refusal) = LooseningWrite::refusal(Some(stored), confirmed, asks) {
                return Ok(refusal);
            }
            write_limits_on_conn(conn, backend, limits).map(LooseningWrite::Written)
        })
    }

    /// Append the audit row for one search call (web_search or code_search):
    /// its query text, the number of results returned, the daemon scope bound
    /// to the caller's route when there is one, and the originating call a
    /// relay reported when it reported one.
    pub fn append_web_search_audit(
        &self,
        record: &AuditRecord,
        query_text: Option<&str>,
        result_count: Option<i64>,
        scope: Option<&crate::scope::CallScope>,
        relay_origin: Option<&super::RelayOrigin>,
    ) -> Result<(), StoreError> {
        self.append_audit_row(record, query_text, result_count, scope, relay_origin)
    }

    /// Ids of the connections to `app_key` that `caller` could invoke: the ones
    /// it owns, and the ones another principal shares with it through an invoke
    /// grant. This only narrows the search. Each id is then resolved with
    /// [`PlexusStore::connection_for_invoke`], the resolution the governance
    /// engine itself uses, and checked for a grant that actually admits the
    /// action.
    ///
    /// Revoked, disabled and never-activated connections are left out. Degraded
    /// and auth-required rows remain candidates so governance can name their
    /// recoverable health condition. Expired grants do not widen the candidate set.
    ///
    /// Expiry is judged at `now_ms`, the caller's clock, so the candidate set
    /// agrees with the grant check the caller then applies at the same instant.
    pub fn web_search_candidate_connection_ids(
        &self,
        caller: &str,
        app_key: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, StoreError> {
        self.inner.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT DISTINCT connection.connection_id
                 FROM connections AS connection
                 WHERE connection.app_key = ?2
                   AND connection.status NOT IN ('pending', 'disabled', 'revoked')
                   AND (connection.principal = ?1 OR EXISTS (
                        SELECT 1 FROM call_grants AS grant
                       WHERE grant.principal = connection.principal
                         AND grant.connection_id = connection.connection_id
                         AND grant.authority_kind = 'invoke'
                          AND grant.grantee_principal = ?1 AND grant.grantee_principal <> '*'
                          AND (grant.expires_at IS NULL OR grant.expires_at > ?3)
                   ))
                 ORDER BY connection.connection_id",
            )?;
            let rows =
                statement.query_map((caller, app_key, now_ms), |row| row.get::<_, String>(0))?;
            rows.collect()
        })
    }

    /// Whether a refused search fails only because none of the providers in
    /// `searchable` is connected. Then the connected providers that search
    /// can't use are returned by their titles, which may be none; otherwise
    /// `None`. `caller` must hold search permission by label, so that a module
    /// without permission is still told exactly that. Pass `None` for a caller
    /// on another, paired computer: its permission is checked elsewhere.
    pub(crate) fn web_search_without_provider(
        &self,
        searchable: &[&ProviderName],
        caller: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<Vec<&'static str>>, StoreError> {
        self.inner.with_read(|conn| {
            if let Some(caller) = caller {
                if !default_search::permitted_by_label(conn, caller, "search", now_ms)? {
                    return Ok(None);
                }
            }
            let mut query = conn.prepare("SELECT app_key, status FROM connections")?;
            let rows = query.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut connected = std::collections::BTreeSet::new();
            for row in rows {
                let (app_key, status) = row?;
                if connection_status_can_search(&status) {
                    connected.insert(app_key);
                }
            }
            let mut unusable = Vec::new();
            for provider in PROVIDER_NAMES {
                if !connected.contains(provider.app_key) {
                    continue;
                }
                if searchable.contains(&provider) {
                    return Ok(None);
                }
                unusable.push(provider.title);
            }
            Ok(Some(unusable))
        })
    }
}

#[cfg(test)]
#[path = "web_search_tests.rs"]
mod tests;
