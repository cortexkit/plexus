//! Whether a repository's GitHub events are watched, and if not, why. Watches
//! are shared between the person's computers, so this also answers on a computer
//! that doesn't watch GitHub itself. Which Fonso may see the events is decided
//! by the caller, with [`shown_to`].
//!
//! A caller can ask about one [`WatchKind`], because a repository's events don't
//! all come the same way: every polled watch reads one kind, and CortexKit's
//! GitHub app brings no releases. Without a kind every watch counts.

use super::*;
use crate::github_watch::WatchKind;
use github_key_auto::WATCHED_REPOSITORY;
use std::collections::BTreeMap;

/// Why nobody hears about a repository that belongs to a project. The first
/// that applies counts, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwatched {
    /// A repository that several projects claim belongs to none of them.
    SeveralProjects,
    /// Neither a GitHub watching connection nor CortexKit's GitHub app can be
    /// used. Watching starts by itself once the app is connected, or the
    /// person's key is stored or works again.
    NoSignIn,
    /// Only CortexKit's GitHub app can be used, and the person didn't choose
    /// this repository for it.
    NotChosen,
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
            Self::NotChosen => "repository_not_chosen",
            Self::NotReadable => "repository_not_readable",
            Self::NotYet => "not_watched_yet",
        }
    }
}

/// An active polled watch of a whole repository.
#[derive(Debug)]
struct PolledWatch {
    /// The action it polls with, which decides what it finds.
    action: String,
    project: Option<String>,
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
    /// Each repository's active polled watches, also those of the person's other
    /// computers. An event is stored under the project of the watch that found
    /// it.
    polled: BTreeMap<String, Vec<PolledWatch>>,
    /// What comes through CortexKit's GitHub app, while it is connected. Every
    /// computer knows that by itself.
    app: Option<github_app::AppReach>,
}

impl GithubWatching {
    /// The projects of all active watches of `repository`, a lowercase
    /// `owner/name`, also of those that find nothing at the moment.
    pub fn projects(&self, repository: &str, kind: Option<WatchKind>) -> Vec<Option<String>> {
        let mut projects = self.polled_projects(repository, kind);
        projects.extend(self.app_project(repository, kind));
        projects
    }

    /// The former names that the app's list knows. None while the app isn't
    /// connected.
    pub fn former_names(&self) -> github_app::FormerNames {
        let app = self.app.as_ref();
        app.map(|app| app.former.clone()).unwrap_or_default()
    }

    /// The name that `repository` has on GitHub now, if it is a former one. It
    /// is lowercase, as in the events that the app brings.
    pub fn current_name(&self, repository: &str) -> Option<&str> {
        self.app.as_ref()?.former.current(repository)
    }

    fn polled_projects(&self, repository: &str, kind: Option<WatchKind>) -> Vec<Option<String>> {
        let watches = self.polled.get(repository).into_iter().flatten();
        watches
            .filter(|watch| kind.is_none_or(|kind| kind.poll().1 == watch.action))
            .map(|watch| watch.project.clone())
            .collect()
    }

    fn app_project(&self, repository: &str, kind: Option<WatchKind>) -> Option<Option<String>> {
        if kind == Some(WatchKind::Release) {
            return None;
        }
        let project = self.app.as_ref()?.project(repository)?;
        Some(Some(project.to_owned()))
    }

    /// The projects of the watches of `repository` that work, at least one, or
    /// why there are none. `several_projects` says that more than one project
    /// claims it, `watched_elsewhere` that another computer is confirmed to
    /// watch GitHub now.
    pub fn check(
        &self,
        repository: &str,
        kind: Option<WatchKind>,
        several_projects: bool,
        watched_elsewhere: bool,
    ) -> Result<Vec<Option<String>>, Unwatched> {
        if several_projects {
            return Err(Unwatched::SeveralProjects);
        }
        let app = self.app_project(repository, kind);
        match self.working_polls(repository, kind, watched_elsewhere) {
            Ok(polled) => Ok(polled.into_iter().chain(app).collect()),
            Err(reason) => app.map(|project| vec![project]).ok_or(reason),
        }
    }

    /// The projects of the polled watches that work. The reason counts for a
    /// repository without a watch of the app.
    fn working_polls(
        &self,
        repository: &str,
        kind: Option<WatchKind>,
        watched_elsewhere: bool,
    ) -> Result<Vec<Option<String>>, Unwatched> {
        // Only the computer that watches GitHub knows whether its sign-in works
        // and what GitHub refuses to it. When that is another one, what this
        // store has about either is missing or left over from before. Where
        // nobody polls anything, the app can be all that the other one has.
        let another_signs_in = (watched_elsewhere || self.signed_in_elsewhere)
            && (self.app.is_none() || !self.polled.is_empty());
        let chosen = self.app.as_ref().map(|app| app.chosen(repository));
        if !another_signs_in {
            if !self.signed_in {
                return Err(match chosen {
                    None => Unwatched::NoSignIn,
                    Some(false) => Unwatched::NotChosen,
                    Some(true) => Unwatched::NotYet,
                });
            }
            if self.refused.contains(repository) {
                return Err(match chosen {
                    // The app's watch of it follows.
                    Some(true) => Unwatched::NotYet,
                    _ => Unwatched::NotReadable,
                });
            }
        }
        let projects = self.polled_projects(repository, kind);
        if projects.is_empty() {
            return Err(Unwatched::NotYet);
        }
        Ok(projects)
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
        let app_sign_in = self.github_app_sign_in();
        self.inner.with_read(|conn| {
            // A computer without the watch's connection still has the watch.
            // Where the connection is known, only these apps give notices.
            let mut polled = BTreeMap::<String, Vec<PolledWatch>>::new();
            let mut watches = conn.prepare(&format!(
                "SELECT {WATCHED_REPOSITORY}, s.action, s.project_id FROM trigger_subscriptions s
                 WHERE s.status='active' AND s.outside_github_watch=0
                   AND s.action IN ('list_issues','list_pull_requests','get_latest_release',
                       'list_workflow_runs')
                   AND json_valid(s.fixed_args) AND {WATCHED_REPOSITORY} IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM connections c WHERE c.principal=s.principal
                       AND c.connection_id=s.connection_id
                       AND c.app_key NOT IN ('github','github_actions'))"
            ))?;
            let mut rows = watches.query([])?;
            while let Some(row) = rows.next()? {
                polled.entry(row.get(0)?).or_default().push(PolledWatch {
                    action: row.get(1)?,
                    project: row.get(2)?,
                });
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
                polled,
                app: github_app::reach(conn, app_sign_in)?,
            })
        })
    }
}
