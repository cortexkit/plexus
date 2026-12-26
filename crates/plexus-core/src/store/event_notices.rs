//! What a notice on the bus needs of a stored event: its labels and the digest
//! of its body. The bodies themselves can be large, and readers fetch them by
//! key, so nothing here loads one without need.

use super::event_outbox::{waiting_notices, EventHeaders, OutboxCursor, OutboxVersion};
use super::{watch_projects, PlexusStore, StoreError};
use rusqlite::OptionalExtension;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventNotice {
    pub event_key: String,
    pub event_name: String,
    pub headers: EventHeaders,
    pub agent: Option<String>,
    /// Of the body in the version that was asked for. It is empty when the
    /// bytes that were announced once aren't there any more.
    pub digest: String,
}

/// The digest of the first version, or NULL for a row from before digests were
/// stored. Then `undigested` is the body. `typeof` looks at a value without
/// reading it.
const DIGEST_V1: &str = "CASE WHEN o.digest_v1='' THEN ''
        WHEN (o.hub_omitted_bodies&1)!=0 THEN o.digest_v1
        WHEN typeof(o.body_v1)='null' AND typeof(e.payload)<>'text' THEN ''
        ELSE o.digest_v1 END AS digest,
    CASE WHEN o.digest_v1 IS NULL THEN COALESCE(o.body_v1,e.payload) END AS undigested";
const DIGEST_V2: &str = "o.digest_v2 AS digest, NULL AS undigested";

fn notice_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(EventNotice, OutboxCursor)> {
    let digest = match row.get::<_, Option<String>>("digest")? {
        Some(digest) => digest,
        None => row
            .get::<_, Option<String>>("undigested")?
            .filter(|body| !body.is_empty())
            .map(|body| crate::jcs::sha256_hex(body.as_bytes()))
            .unwrap_or_default(),
    };
    let event_key: String = row.get("event_key")?;
    let cursor = OutboxCursor {
        created_at_ms: row.get("created_at_ms")?,
        event_key: event_key.clone(),
    };
    let project: Option<String> = row.get("project")?;
    let notice = EventNotice {
        event_key,
        event_name: row.get("event_name")?,
        headers: EventHeaders {
            repo: row.get("repo")?,
            other_projects: watch_projects::from_column(
                project.as_deref(),
                row.get("other_projects")?,
            ),
            project,
            pr: row.get("pr")?,
            branch: row.get("branch")?,
            conclusion: row.get("conclusion")?,
        },
        agent: row.get("agent")?,
        digest,
    };
    Ok((notice, cursor))
}

impl PlexusStore {
    /// Whether a notice of any version still has to go out.
    pub fn notices_waiting(&self) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            for &version in crate::event_key::PUBLISHED_EVENT_VERSIONS {
                let waiting = conn
                    .query_row(
                        &format!("SELECT 1 {}", waiting_notices(version)),
                        (1, i64::MIN, ""),
                        |_| Ok(()),
                    )
                    .optional()?;
                if waiting.is_some() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    /// Read only notices beyond the last attempted publication, including ties
    /// in creation time. A failing row cannot force later pages to rescan a
    /// prefix.
    pub fn waiting_notices_after(
        &self,
        limit: usize,
        version: u8,
        after: Option<&OutboxCursor>,
    ) -> Result<Vec<(EventNotice, OutboxCursor)>, StoreError> {
        let digest = match OutboxVersion::try_from(version)? {
            OutboxVersion::V1 => DIGEST_V1,
            OutboxVersion::V2 => DIGEST_V2,
        };
        let (created, key) = after.map_or((i64::MIN, ""), |cursor| {
            (cursor.created_at_ms, cursor.event_key.as_str())
        });
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT o.event_key,o.event_name,o.repo,o.project,o.other_projects,o.pr,o.branch,o.conclusion,
                    o.agent,o.created_at_ms,{digest} {}",
                waiting_notices(version)
            ))?
            .query_map((limit as i64, created, key), notice_row)?
            .collect()
        })
    }

    /// Stamp the notices that the bus acknowledged, in one transaction. An
    /// event of which both versions went out is written once. A stamp that is
    /// there already stays.
    pub fn mark_notices_published(
        &self,
        v1: &[String],
        v2: &[String],
        at_ms: i64,
    ) -> Result<(), StoreError> {
        let first: BTreeSet<&String> = v1.iter().collect();
        let second: BTreeSet<&String> = v2.iter().collect();
        self.inner.with_conn_fenced(|conn| {
            let mut both = conn.prepare(
                "UPDATE event_outbox SET published_at_ms=COALESCE(published_at_ms,?2),
                    published_v2_at_ms=COALESCE(published_v2_at_ms,?2)
                 WHERE event_key=?1 AND (published_at_ms IS NULL OR published_v2_at_ms IS NULL)",
            )?;
            for key in first.intersection(&second) {
                both.execute((key, at_ms))?;
            }
            for (version, keys, others) in [
                (OutboxVersion::V1, &first, &second),
                (OutboxVersion::V2, &second, &first),
            ] {
                let column = version.published_column();
                let mut one = conn.prepare(&format!(
                    "UPDATE event_outbox SET {column}=?2 WHERE event_key=?1 AND {column} IS NULL"
                ))?;
                for key in keys.difference(others) {
                    one.execute((key, at_ms))?;
                }
            }
            Ok(())
        })
    }
}
