//! Which GitHub repository stands behind an owner/name. A name can pass to
//! another repository, whose events must not be taken for the old one's.

use super::*;
use crate::clock::wait_is_over;

const REPO_RETRY_MS: i64 = 3_600_000;
const REPO_REFRESH_MS: i64 = 24 * REPO_RETRY_MS;
/// Until the number is known, nothing that happens in the repository can be
/// announced, so it is asked for again sooner.
const REPO_UNKNOWN_RETRY_MS: i64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoIdCacheEntry {
    pub repo: String,
    pub repo_id: Option<i64>,
    pub last_attempt_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
    /// When GitHub answered that the key may not see the repository.
    pub refused_at_ms: Option<i64>,
}

impl RepoIdCacheEntry {
    pub fn resolution_due(&self, now: i64) -> bool {
        let retry = if self.repo_id.is_none() && self.refused_at_ms.is_none() {
            REPO_UNKNOWN_RETRY_MS
        } else {
            REPO_RETRY_MS
        };
        self.resolved_at_ms
            .is_none_or(|at| wait_is_over(at, REPO_REFRESH_MS, now))
            && wait_is_over(self.last_attempt_at_ms, retry, now)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoResolutionAdmission {
    Reserved {
        /// The same reservation id persisted in the shared quota ledger.
        reservation_id: String,
        cached_repo_id: Option<i64>,
    },
    NotDue,
    Deferred,
    /// The watch is missing or no longer active. Nothing was claimed or
    /// reserved; the poller ends the cycle as not eligible, which is neither a
    /// store nor a vendor failure.
    Inactive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoIdUpdate {
    Resolved,
    Failed,
    /// Describes the identity transition already logged and applied to watches.
    IdentityChanged {
        old_repo_id: i64,
        new_repo_id: i64,
        suspended: usize,
    },
}

impl PlexusStore {
    /// How often a watched owner/name turned out to be another repository.
    pub(crate) fn repository_identity_changes(&self) -> Result<i64, StoreError> {
        self.inner.with_read(|conn| {
            Ok(conn
                .query_row(OUTBOX_COUNTER_VALUE, ["repository_identity_changed"], |r| {
                    r.get(0)
                })
                .optional()?
                .unwrap_or(0))
        })
    }

    /// Commit the last-attempt time for this case-insensitive owner/name and
    /// its GitHub request quota reservation together. Watches sharing the name
    /// cannot both resolve it within an hour, or within a minute while no id is
    /// known; successful resolutions are refreshed after a day. Quota deferral leaves the attempt time unchanged for retry.
    pub fn reserve_repo_id_resolution(
        &self,
        principal: &str,
        subscription_id: &str,
        repo: &str,
        now: i64,
    ) -> Result<RepoResolutionAdmission, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            match require_active(conn, principal, subscription_id) {
                Ok(()) => {}
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    return Ok(RepoResolutionAdmission::Inactive)
                }
                Err(error) => return Err(error),
            }
            let entry = cache_entry(conn, repo)?;
            if entry
                .as_ref()
                .is_some_and(|entry| !entry.resolution_due(now))
            {
                return Ok(RepoResolutionAdmission::NotDue);
            }
            let cached_repo_id = entry.and_then(|entry| entry.repo_id);
            let QuotaAdmission::Reserved { reservation_id, .. } =
                quota_admit(conn, QuotaRequest::GetRepository, now)?
            else {
                return Ok(RepoResolutionAdmission::Deferred);
            };
            conn.execute(
                "INSERT INTO github_repo_id_cache(repo, last_attempt_at_ms) VALUES (lower(?1), ?2)
                ON CONFLICT(repo) DO UPDATE SET last_attempt_at_ms = excluded.last_attempt_at_ms",
                (repo, now),
            )?;
            Ok(RepoResolutionAdmission::Reserved {
                reservation_id,
                cached_repo_id,
            })
        })
    }

    pub fn repo_id_cache(&self, repo: &str) -> Result<Option<RepoIdCacheEntry>, StoreError> {
        self.inner.with_read(|conn| cache_entry(conn, repo))
    }

    /// Record a resolution or failed refresh. If the id changes, update the cache
    /// and suspend active watches for that owner/name in the same transaction.
    /// Retained events keep the id of the repository they were stored for;
    /// visibility uses their stored repository name and a live binding or consume
    /// grant, not the cache's replacement id.
    pub fn record_repo_id_resolution(
        &self,
        repo: &str,
        repo_id: Option<i64>,
        at_ms: i64,
    ) -> Result<RepoIdUpdate, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            // A webhook can name a repository that the key may not see, so only
            // an answer to the key itself ends its refusal.
            if repo_id.is_some() {
                github_key_auto::resume_readable(conn, repo)?;
            }
            record_repo_id_resolution_on_conn(conn, repo, repo_id, at_ms)
        })
    }

    /// GitHub answered that the key may not see this repository. The next answer
    /// that names it clears that again.
    pub(crate) fn record_repo_refused(&self, repo: &str, at_ms: i64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE github_repo_id_cache SET refused_at_ms=?2
                 WHERE repo=lower(?1)",
                (repo, at_ms),
            )?;
            Ok(())
        })
    }
}

pub(in crate::storage) fn record_repo_id_resolution_on_conn(
    conn: &Connection,
    repo: &str,
    repo_id: Option<i64>,
    at_ms: i64,
) -> rusqlite::Result<RepoIdUpdate> {
    let old: Option<i64> = conn
        .query_row(
            "SELECT repo_id FROM github_repo_id_cache WHERE repo = lower(?1)",
            [repo],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    conn.execute("INSERT INTO github_repo_id_cache(repo, repo_id, last_attempt_at_ms, resolved_at_ms)
                VALUES (lower(?1), ?2, ?3, CASE WHEN ?2 IS NULL THEN NULL ELSE ?3 END)
                ON CONFLICT(repo) DO UPDATE SET repo_id = COALESCE(excluded.repo_id, repo_id),
                    last_attempt_at_ms = excluded.last_attempt_at_ms,
                    resolved_at_ms = CASE WHEN excluded.repo_id IS NULL THEN resolved_at_ms ELSE excluded.resolved_at_ms END",
                (repo, repo_id, at_ms))?;
    if let (Some(old_repo_id), Some(new_repo_id)) = (old, repo_id) {
        if old_repo_id != new_repo_id {
            let suspended = conn.execute("UPDATE trigger_subscriptions SET status = 'suspended',
                        suspended_reason = 'repository_identity_changed', generation = generation + 1
                        WHERE lower(json_extract(fixed_args, '$.owner') || '/' || json_extract(fixed_args, '$.repo')) = lower(?1)
                            AND status = 'active'", [repo])?;
            increment(conn, "repository_identity_changed", 1)?;
            tracing::warn!(
                target: "storage",
                repository = %repo,
                old_repository_number = %old_repo_id,
                new_repository_number = %new_repo_id,
                suspended_count = suspended,
                "repository identity changed; its watches are suspended"
            );
            return Ok(RepoIdUpdate::IdentityChanged {
                old_repo_id,
                new_repo_id,
                suspended,
            });
        }
    }
    Ok(if repo_id.is_some() {
        RepoIdUpdate::Resolved
    } else {
        RepoIdUpdate::Failed
    })
}

fn cache_entry(conn: &Connection, repo: &str) -> rusqlite::Result<Option<RepoIdCacheEntry>> {
    conn.query_row(
        "SELECT repo, repo_id, last_attempt_at_ms, resolved_at_ms, refused_at_ms
        FROM github_repo_id_cache WHERE repo = lower(?1)",
        [repo],
        |r| {
            Ok(RepoIdCacheEntry {
                repo: r.get(0)?,
                repo_id: r.get(1)?,
                last_attempt_at_ms: r.get(2)?,
                resolved_at_ms: r.get(3)?,
                refused_at_ms: r.get(4)?,
            })
        },
    )
    .optional()
}
