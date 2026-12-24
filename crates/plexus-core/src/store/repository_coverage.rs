//! Whether a repository's GitHub events are watched, and if not, why. Watches
//! are shared between the person's computers, so this also answers on a computer
//! that doesn't watch GitHub itself. Which Fonso may see the events is decided
//! by the caller, with [`shown_to`].

use super::*;
use github_key_auto::WATCHED_REPOSITORY;
use std::collections::BTreeMap;

/// Why nobody hears about a repository that belongs to a project. The first
/// that applies counts, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwatched {
    /// A repository that several projects claim belongs to none of them.
    SeveralProjects,
    /// No GitHub watching connection can be used. Watching starts by itself
    /// once the person's key is stored or works again.
    NoSignIn,
    /// GitHub refuses the repository to the sign-in, as health reports it.
    NotReadable,
    /// No active watch exists now, for example because the project's folder was
    /// added after the last hourly pass.
    NotYet,
}

impl Unwatched {
    pub fn code(self) -> &'static str {
        match self {
            Self::SeveralProjects => "several_projects",
            Self::NoSignIn => "no_github_sign_in",
            Self::NotReadable => "repository_not_readable",
            Self::NotYet => "not_watched_yet",
        }
    }
}

/// One look at everything that is watched, so that a caller with several
/// repositories reads the store once.
#[derive(Debug, Default)]
pub struct GithubWatching {
    /// One of this computer's GitHub watching connections can be used.
    signed_in: bool,
    /// Watches are shared with this computer that it can't have made, because
    /// it never had a GitHub watching connection. So another computer signs in.
    signed_in_elsewhere: bool,
    /// What GitHub refuses to this computer's sign-in.
    refused: BTreeSet<String>,
    /// The projects of each repository's active watches, one entry per watch.
    /// An event is stored under the project of the watch that found it.
    active: BTreeMap<String, Vec<Option<String>>>,
}

impl GithubWatching {
    /// The projects of the active watches of `repository`, a lowercase
    /// `owner/name`.
    pub fn projects(&self, repository: &str) -> &[Option<String>] {
        self.active.get(repository).map_or(&[], Vec::as_slice)
    }

    /// Whether `repository` is watched, or why not. `several_projects` says that
    /// more than one project claims it, `watched_elsewhere` that another
    /// computer is confirmed to watch GitHub now.
    pub fn check(
        &self,
        repository: &str,
        several_projects: bool,
        watched_elsewhere: bool,
    ) -> Result<(), Unwatched> {
        if several_projects {
            return Err(Unwatched::SeveralProjects);
        }
        // Only the computer that watches GitHub knows whether its sign-in works
        // and what GitHub refuses to it. When that is another one, what this
        // store has about either is missing or left over from before.
        if !watched_elsewhere && !self.signed_in_elsewhere {
            if !self.signed_in {
                return Err(Unwatched::NoSignIn);
            }
            if self.refused.contains(repository) {
                return Err(Unwatched::NotReadable);
            }
        }
        if self.projects(repository).is_empty() {
            return Err(Unwatched::NotYet);
        }
        Ok(())
    }
}

/// Whether `events_get` would show a Fonso the events of one of the watches
/// with these projects. A Fonso whose own bot is bound to the repository needs
/// no `projects`.
pub fn shown_to(
    watches: &[Option<String>],
    own_bot: bool,
    projects: Option<&BTreeSet<String>>,
) -> bool {
    watches
        .iter()
        .any(|watch| event_outbox::agent_sees(own_bot, watch.as_deref(), projects) == Some(true))
}

impl PlexusStore {
    /// Whether `repository` is bound to this Fonso's enabled GitHub bot.
    pub fn github_bot_covers(&self, repository: &str, agent_id: &str) -> Result<bool, StoreError> {
        self.inner
            .with_read(|conn| event_outbox::bot_covers(conn, repository, agent_id))
    }

    /// What a flow watches by itself isn't in it: only that flow hears of it.
    pub fn github_watching(&self) -> Result<GithubWatching, StoreError> {
        let refused = self.unreadable_repositories()?.into_iter().collect();
        self.inner.with_read(|conn| {
            // A computer without the watch's connection still has the watch.
            // Where the connection is known, only these apps give notices.
            let mut active = BTreeMap::<String, Vec<Option<String>>>::new();
            let mut watches = conn.prepare(&format!(
                "SELECT {WATCHED_REPOSITORY}, s.project_id FROM trigger_subscriptions s
                 WHERE s.status='active' AND s.outside_github_watch=0
                   AND s.action IN ('list_issues','list_pull_requests','get_latest_release',
                       'list_workflow_runs')
                   AND json_valid(s.fixed_args) AND {WATCHED_REPOSITORY} IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM connections c WHERE c.principal=s.principal
                       AND c.connection_id=s.connection_id
                       AND c.app_key NOT IN ('github','github_actions'))"
            ))?;
            for watch in watches.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))? {
                let (repository, project) = watch?;
                active.entry(repository).or_default().push(project);
            }
            let watching = conn
                .prepare(
                    "SELECT connection_id, status IN ('active','degraded') FROM connections
                     WHERE principal=?1",
                )?
                .query_map([crate::github_watch::OWNER], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter(|(id, _)| {
                    crate::repository_ownership::WATCHING_CONNECTIONS.contains(&id.as_str())
                })
                .map(|(_, usable)| usable)
                .collect::<Vec<_>>();
            // The record of a key's setup outlives connections that were deleted.
            let only_shared: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_watch_seen
                    WHERE body->>'kind'='subscription' AND body->>'status'='active'
                      AND body->>'outside'=0)
                 AND NOT EXISTS(SELECT 1 FROM github_key_connections)",
                [],
                |row| row.get(0),
            )?;
            Ok(GithubWatching {
                signed_in: watching.contains(&true),
                signed_in_elsewhere: watching.is_empty() && only_shared,
                refused,
                active,
            })
        })
    }
}
