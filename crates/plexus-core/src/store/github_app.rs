//! The repositories CortexKit's public GitHub app may see, and the watches that
//! rest on it alone.
//!
//! GitHub sends the app's events through CortexKit's relay, so a repository
//! that belongs to one of the person's projects can be heard without a key.
//! Such a watch isn't a connection: nobody polls it, calls it or gives it a
//! permission. Events that arrive on it carry [`CONNECTION`] where others carry
//! a connection. Every computer keeps its own list and its own watches. Only
//! the computer that receives the events uses them, but any of them can become
//! that one, and all of them show them to the person.

use super::repository_ownership_store::{ownership_audit, with_other_projects};
use super::*;
use crate::github_watch::OWNER;
use std::collections::BTreeMap;

/// Stands where an event names its connection.
pub const CONNECTION: &str = "github-app";

/// Why a gap in the app's events is recorded. The relay keeps events for some
/// days and up to a certain size, and nobody can read the lost ones again.
const GAP_REASON: &str = "relay_events_lost";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppRepository {
    pub id: i64,
    pub full_name: String,
    pub installation_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppDisconnection {
    AdminLeft,
    AppRemoved,
    Moved,
    Disconnected,
}

impl AppDisconnection {
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "admin_left" => Self::AdminLeft,
            "app_removed" => Self::AppRemoved,
            "moved" => Self::Moved,
            "disconnected" => Self::Disconnected,
            _ => return None,
        })
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::AdminLeft => "admin_left",
            Self::AppRemoved => "app_removed",
            Self::Moved => "moved",
            Self::Disconnected => "disconnected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedInstallation {
    pub installation_id: i64,
    pub account_login: String,
    pub reason: Option<AppDisconnection>,
    pub ended_at_ms: i64,
}

/// An organization that the person wanted to connect, but another CortexKit
/// account already had it. The relay says how it was at the person's last try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldInstallation {
    pub installation_id: i64,
    pub account_login: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EndedAccount {
    /// Written as on GitHub, because apps show it.
    account: String,
    former_names: Vec<String>,
    reason: Option<AppDisconnection>,
    ended_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWatch {
    pub repository_id: i64,
    /// `owner/name` in the spelling of the app's list.
    pub repository: String,
    pub project_id: String,
    /// The projects that have the repository beside that one, sorted.
    pub other_projects: Vec<String>,
    pub subscription_id: String,
    pub since_ms: i64,
    /// Changes since then may be missing, and no event has said so yet.
    pub gap_since_ms: Option<i64>,
}

impl AppWatch {
    /// The project on its label and the others.
    pub(crate) fn projects(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.project_id).chain(&self.other_projects)
    }
}

/// Whether the relay's sign-in in the vault works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppSignIn {
    Connected,
    /// The relay refused it, or the vault knows that it no longer works.
    NeedsSignIn,
}

impl AppSignIn {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::NeedsSignIn => "needs_sign_in",
        }
    }
}

/// What the last readings of the app's list came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppListState {
    pub repositories: i64,
    pub watched: i64,
    /// `None` until the list was read completely for the first time.
    pub read_at_ms: Option<i64>,
    /// The last reading failed for this reason, and the list is the older one.
    pub error: Option<(String, i64)>,
}

/// What depends on the person's GitHub key beside the app.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyShare {
    /// Every connection that uses the key, as `owner/connection`.
    pub connections: BTreeSet<String>,
    /// One of them waits until the person signs in again.
    pub waits: bool,
    /// Repositories that the key watches and the app doesn't.
    pub only_by_key: Vec<String>,
}

/// What `connections.overview` says about the app.
#[derive(Debug, serde::Serialize)]
pub(super) struct AppOverview {
    status: &'static str,
    #[serde(flatten)]
    counts: Option<AppCounts>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ended: Vec<EndedAccountOverview>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    held: Vec<HeldAccountOverview>,
}

#[derive(Debug, serde::Serialize)]
struct HeldAccountOverview {
    account: String,
}

#[derive(Debug, serde::Serialize)]
struct EndedAccountOverview {
    account: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    ended_at_ms: i64,
}

#[derive(Debug, serde::Serialize)]
struct AppCounts {
    repositories: i64,
    watched: i64,
}

/// A watch `s` that nobody can poll until the person renews the key, while the
/// app goes on. The scheduler waits for it on purpose, so it isn't stuck.
pub(super) const WAITS_BESIDE_THE_APP: &str = "(EXISTS (SELECT 1 FROM github_app_state
        WHERE read_at_ms IS NOT NULL)
    AND EXISTS (SELECT 1 FROM connections c WHERE c.principal=s.principal
        AND c.connection_id=s.connection_id AND c.status='auth_required'
        AND c.app_key IN ('github','github_actions')))";

/// The polls that make up for a loss whose kind nobody knows. A repository
/// whose issues and pull requests are both read again catches up with what
/// people talk about there.
pub(super) const POLLS_AFTER_AN_UNKNOWN_LOSS: &[&str] = &["list_issues", "list_pull_requests"];

/// SQL for an app watch `w` of a repository that misses one of the polls in the
/// JSON list `?2`, or for which no poll could help because the list is empty.
/// Only a working watch of the whole repository counts: a watch of single items
/// leaves changes that only the app brings.
const NOT_POLLED: &str = "(?2='[]' OR EXISTS (
    SELECT 1 FROM json_each(?2) needed
    WHERE NOT EXISTS (SELECT 1 FROM trigger_subscriptions s JOIN connections c
        ON c.principal=s.principal AND c.connection_id=s.connection_id
        WHERE s.action=needed.value AND s.status='active' AND s.outside_github_watch=0
          AND c.status='active' AND c.app_key IN ('github','github_actions')
          AND lower(s.fixed_args->>'owner' || '/' || (s.fixed_args->>'repo'))=lower(w.repository))))";

fn read_repositories(conn: &Connection) -> rusqlite::Result<Vec<AppRepository>> {
    conn.prepare(
        "SELECT repo_id,full_name,installation_id FROM github_app_repositories ORDER BY 1",
    )?
    .query_map([], |row| {
        Ok(AppRepository {
            id: row.get(0)?,
            full_name: row.get(1)?,
            installation_id: row.get(2)?,
        })
    })?
    .collect()
}

fn read_ended(conn: &Connection) -> rusqlite::Result<BTreeMap<i64, EndedAccount>> {
    conn.prepare(
        "SELECT installation_id,account,former_names,reason,ended_at_ms FROM github_app_ended",
    )?
    .query_map([], |row| {
        let names: String = row.get(2)?;
        let reason: Option<String> = row.get(3)?;
        Ok((
            row.get(0)?,
            EndedAccount {
                account: row.get(1)?,
                former_names: serde_json::from_str(&names).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                reason: reason.as_deref().and_then(AppDisconnection::from_code),
                ended_at_ms: row.get(4)?,
            },
        ))
    })?
    .collect()
}

/// The accounts that another CortexKit account holds, by installation.
fn read_held(conn: &Connection) -> rusqlite::Result<BTreeMap<i64, String>> {
    conn.prepare("SELECT installation_id,account FROM github_app_held")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

fn read_watches(
    conn: &Connection,
    condition: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<Vec<AppWatch>> {
    conn.prepare(&format!(
        "SELECT repo_id,repository,project_id,subscription_id,since_ms,gap_since_ms,other_projects
         FROM github_app_watches w WHERE {condition} ORDER BY lower(repository),repo_id"
    ))?
    .query_map(params, |row| {
        let project_id: String = row.get(2)?;
        Ok(AppWatch {
            repository_id: row.get(0)?,
            repository: row.get(1)?,
            other_projects: watch_projects::from_column(Some(&project_id), row.get(6)?),
            project_id,
            subscription_id: row.get(3)?,
            since_ms: row.get(4)?,
            gap_since_ms: row.get(5)?,
        })
    })?
    .collect()
}

fn list_state(conn: &Connection) -> rusqlite::Result<AppListState> {
    let (read_at_ms, code, at): (Option<i64>, Option<String>, Option<i64>) = conn
        .query_row(
            "SELECT read_at_ms,error_code,error_at_ms FROM github_app_state",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .unwrap_or_default();
    let count = |table: &str| {
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
    };
    Ok(AppListState {
        repositories: count("github_app_repositories")?,
        watched: count("github_app_watches")?,
        read_at_ms,
        error: code.zip(at),
    })
}

/// The sign-in for the relay, as far as it is known. After a start the vault
/// needs some seconds to answer. A list that is still here says that there was
/// a sign-in, because it goes together with it.
fn known_sign_in(sign_in: Option<AppSignIn>, state: &AppListState) -> Option<AppSignIn> {
    sign_in.or(state.read_at_ms.map(|_| AppSignIn::Connected))
}

/// The overview's member, or `None` without a sign-in for the relay.
pub(super) fn overview(
    conn: &Connection,
    sign_in: Option<AppSignIn>,
) -> rusqlite::Result<Option<AppOverview>> {
    let state = list_state(conn)?;
    let Some(sign_in) = known_sign_in(sign_in, &state) else {
        return Ok(None);
    };
    let mut ended: Vec<_> = read_ended(conn)?
        .into_values()
        .map(|row| EndedAccountOverview {
            account: row.account,
            reason: row.reason.map(AppDisconnection::code),
            ended_at_ms: row.ended_at_ms,
        })
        .collect();
    ended.sort_by_key(|row| std::cmp::Reverse(row.ended_at_ms));
    Ok(Some(AppOverview {
        status: sign_in.as_str(),
        counts: state.read_at_ms.map(|_| AppCounts {
            repositories: state.repositories,
            watched: state.watched,
        }),
        ended,
        held: read_held(conn)?
            .into_values()
            .map(|account| HeldAccountOverview { account })
            .collect(),
    }))
}

/// Which former names lead to a repository of the app's list. Git goes on working
/// in a folder after a rename or a transfer, because GitHub redirects the old
/// address, so the folder's `origin` can name the repository as it was called
/// before.
///
/// All names are lowercase `owner/name`. A name that is in the list now is never
/// a former one here: whatever has it now is meant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormerNames(BTreeMap<String, String>);

impl FormerNames {
    /// What the repository with this former name is called now. `None` if it
    /// isn't known as a former name.
    pub(super) fn current(&self, former: &str) -> Option<&str> {
        self.0.get(former).map(String::as_str)
    }

    /// The name that the repository has now, which is `name` itself if nothing
    /// else is known.
    pub(crate) fn present<'a>(&'a self, name: &'a str) -> &'a str {
        self.current(name).unwrap_or(name)
    }

    /// Every name that leads to the repository `name`: that one first, then the
    /// present one and the other former ones.
    pub(crate) fn names_of(&self, name: &str) -> Vec<String> {
        let present = self.present(name);
        let former = self.0.iter().filter(|(_, now)| *now == present);
        let others = std::iter::once(present).chain(former.map(|(former, _)| former.as_str()));
        std::iter::once(name)
            .chain(others.filter(|other| *other != name))
            .map(str::to_owned)
            .collect()
    }
}

fn former_names(conn: &Connection) -> rusqlite::Result<FormerNames> {
    conn.prepare(
        "SELECT f.former_name,lower(r.full_name)
         FROM github_former_names f JOIN github_app_repositories r USING(repo_id)
         WHERE f.former_name NOT IN (SELECT lower(full_name) FROM github_app_repositories)",
    )?
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
    .collect::<rusqlite::Result<_>>()
    .map(FormerNames)
}

/// The accounts, in lower case, of which the app may see something.
fn connected_accounts(listed: &BTreeMap<i64, &AppRepository>) -> BTreeSet<String> {
    listed
        .values()
        .filter_map(|row| repository_owner(&row.full_name))
        .map(str::to_ascii_lowercase)
        .collect()
}

fn replace_held(
    conn: &Connection,
    connected: &BTreeSet<String>,
    held: &[HeldInstallation],
) -> rusqlite::Result<bool> {
    let new: BTreeMap<_, _> = held
        .iter()
        .filter(|row| !connected.contains(&row.account_login.to_ascii_lowercase()))
        .map(|row| (row.installation_id, row.account_login.clone()))
        .collect();
    if new == read_held(conn)? {
        return Ok(false);
    }
    conn.execute("DELETE FROM github_app_held", [])?;
    let mut insert = conn.prepare("INSERT INTO github_app_held VALUES (?1,?2)")?;
    for row in new {
        insert.execute(row)?;
    }
    Ok(true)
}

fn replace_ended(
    conn: &Connection,
    before: &[AppRepository],
    connected: &BTreeSet<String>,
    ended: &[EndedInstallation],
) -> rusqlite::Result<bool> {
    let old = read_ended(conn)?;
    if old.is_empty() && ended.is_empty() {
        return Ok(false);
    }
    let aliases = former_names(conn)?;
    let mut new = BTreeMap::new();
    for row in ended {
        let (account, former_names) = if let Some(known) = old.get(&row.installation_id) {
            (known.account.clone(), known.former_names.clone())
        } else {
            // Capture the last known owner and exact aliases before the live list
            // changes. The relay can keep using the name from installation time.
            let known = before
                .iter()
                .filter(|known| known.installation_id == row.installation_id);
            let account = known
                .clone()
                .find_map(|known| repository_owner(&known.full_name))
                .unwrap_or(&row.account_login)
                .to_owned();
            let repositories: BTreeSet<_> = known
                .map(|known| known.full_name.to_ascii_lowercase())
                .collect();
            let names = aliases
                .0
                .iter()
                .filter(|(_, current)| repositories.contains(*current))
                .map(|(former, _)| former.clone())
                .collect();
            (account, names)
        };
        if !connected.contains(&account.to_ascii_lowercase()) {
            new.entry(row.installation_id).or_insert(EndedAccount {
                account,
                former_names,
                reason: row.reason,
                ended_at_ms: row.ended_at_ms,
            });
        }
    }
    if new == old {
        return Ok(false);
    }
    conn.execute("DELETE FROM github_app_ended", [])?;
    let mut insert = conn.prepare("INSERT INTO github_app_ended VALUES (?1,?2,?3,?4,?5)")?;
    for (id, row) in new {
        let names = serde_json::to_string(&row.former_names)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        insert.execute((
            id,
            row.account,
            names,
            row.reason.map(AppDisconnection::code),
            row.ended_at_ms,
        ))?;
    }
    Ok(true)
}

fn repository_owner(repository: &str) -> Option<&str> {
    repository.split_once('/').map(|(owner, _)| owner)
}

/// Remember a name that is leaving the list, under the number of the repository
/// that had it. The number comes back with another name after a rename. After a
/// transfer that can take a while, because the new owner first has to choose the
/// repository for the app.
///
/// The last repository with a name counts. If an earlier one kept it, a folder
/// of the later one would be taken for a folder of the earlier one as soon as
/// the later one isn't in the list.
fn remember_name(conn: &Connection, gone: &AppRepository, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO github_former_names(former_name,repo_id,since_ms) VALUES (lower(?1),?2,?3)
         ON CONFLICT(former_name) DO UPDATE SET repo_id=excluded.repo_id,since_ms=excluded.since_ms",
        (&gone.full_name, gone.id, now),
    )?;
    Ok(())
}

/// Which repositories the app brings notices from on this computer. All its
/// questions can be asked with a former name.
#[derive(Debug, Default)]
pub(super) struct AppReach {
    /// The list was read, so a repository that isn't in it wasn't chosen.
    list_read: bool,
    /// Every repository of the list as a lowercase `owner/name`, with the
    /// projects of the watch that rests on it. None without a watch.
    listed: BTreeMap<String, Vec<String>>,
    pub(super) former: FormerNames,
    ended: Vec<EndedAccount>,
    held: Vec<String>,
}

impl AppReach {
    /// Whether the person chose the repository for the app. Until the list was
    /// read for the first time it counts as chosen: it is a matter of seconds.
    pub(super) fn chosen(&self, repository: &str) -> bool {
        !self.list_read || self.listed.contains_key(self.former.present(repository))
    }

    pub(super) fn disconnected(
        &self,
        repository: &str,
    ) -> Option<(&str, Option<AppDisconnection>)> {
        let owner = repository_owner(repository)?;
        let account = self
            .ended
            .iter()
            .find(|row| row.account.eq_ignore_ascii_case(owner))
            .or_else(|| {
                self.ended
                    .iter()
                    .find(|row| row.former_names.iter().any(|name| name == repository))
            })?;
        Some((&account.account, account.reason))
    }

    /// The repository's account, if another CortexKit account holds it.
    pub(super) fn held(&self, repository: &str) -> Option<&str> {
        let owner = repository_owner(repository)?;
        let mut held = self.held.iter();
        held.find(|account| account.eq_ignore_ascii_case(owner))
            .map(String::as_str)
    }

    /// The projects of the repository's watch. None without a watch.
    pub(super) fn projects(&self, repository: &str) -> &[String] {
        self.listed
            .get(self.former.present(repository))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

/// What the app reaches, or `None` while it brings nothing: the person never
/// connected it, or has to connect it again.
pub(super) fn reach(
    conn: &Connection,
    sign_in: Option<AppSignIn>,
) -> rusqlite::Result<Option<AppReach>> {
    let state = list_state(conn)?;
    if known_sign_in(sign_in, &state) != Some(AppSignIn::Connected) {
        return Ok(None);
    }
    let listed = conn
        .prepare(
            "SELECT lower(r.full_name),w.project_id,w.other_projects FROM github_app_repositories r
             LEFT JOIN github_app_watches w USING(repo_id)",
        )?
        .query_map([], |row| {
            let label: Option<String> = row.get(1)?;
            let others = watch_projects::from_column(label.as_deref(), row.get(2)?);
            Ok((row.get(0)?, label.into_iter().chain(others).collect()))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(AppReach {
        list_read: state.read_at_ms.is_some(),
        listed,
        former: former_names(conn)?,
        ended: read_ended(conn)?.into_values().collect(),
        held: read_held(conn)?.into_values().collect(),
    }))
}

/// The app's watch of a repository. GitHub's number identifies it, because the
/// name in the list can be older than a rename.
pub(super) fn watch_of(
    conn: &Connection,
    repository_id: i64,
) -> rusqlite::Result<Option<AppWatch>> {
    Ok(read_watches(conn, "repo_id=?1", [repository_id])?.pop())
}

/// Whether `reader` may read the app's events of this kind. They have no
/// connection that a permission could name, so its permission for everything
/// labelled GitHub decides, by the action a poll would have used for the kind.
pub(super) fn label_admits(
    conn: &Connection,
    owner: &str,
    reader: &str,
    event_name: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    use crate::event_key::*;
    let action = match event_name {
        GITHUB_ISSUE_CHANGED => "list_issues",
        GITHUB_PR_CHANGED
        | GITHUB_PR_DEQUEUED
        | GITHUB_PR_REVIEW_SUBMITTED
        | GITHUB_PR_REVIEW_COMMENT_CREATED => "list_pull_requests",
        GITHUB_CI_RUN_COMPLETED | GITHUB_CI_JOB_COMPLETED | GITHUB_CI_JOB_FAILED => {
            "list_workflow_runs"
        }
        GITHUB_RELEASE_PUBLISHED => "get_latest_release",
        // No permission names it.
        _ => "",
    };
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM label_grants g, json_each(g.action_selectors) a
             WHERE g.principal=?1 AND g.grantee_principal=?2 AND g.label='github'
               AND g.authority_kind='events_consume' AND a.value=?3
               AND (g.expires_at IS NULL OR g.expires_at>?4))",
        (owner, reader, action, now),
        |row| row.get(0),
    )
}

fn end(conn: &Connection, watch: &AppWatch, reason: &str) -> rusqlite::Result<bool> {
    let ended = conn.execute(
        "DELETE FROM github_app_watches WHERE repo_id=?1 AND project_id=?2",
        (watch.repository_id, &watch.project_id),
    )?;
    if ended != 0 {
        for project in watch.projects() {
            forget_unused_place(conn, &watch.repository, project)?;
        }
        let mut detail = serde_json::json!({"reason":reason,"oldProject":watch.project_id});
        if !watch.other_projects.is_empty() {
            detail["oldOtherProjects"] = serde_json::json!(watch.other_projects);
        }
        ownership_audit(
            conn,
            OWNER,
            &watch.subscription_id,
            "retire",
            &detail.to_string(),
        )?;
    }
    Ok(ended != 0)
}

/// Forget where a project had a repository once no watch names it for that any
/// more, neither a polled one nor one of the app. A suspended watch keeps its
/// projects. If the place were forgotten before, that one would look like a
/// project never seen here, and would count for some more days.
pub(super) fn forget_unused_place(
    conn: &Connection,
    repository: &str,
    project: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM watched_repository_places
         WHERE repository=lower(?1) AND project_id=?2
           AND NOT EXISTS (SELECT 1 FROM trigger_subscriptions s
               WHERE (s.project_source='entorhinal' OR s.made_for_key=1) AND s.status<>'retired'
                 AND (s.project_id=?2 OR ?2 IN (SELECT value FROM json_each(s.other_projects)))
                 AND lower(s.fixed_args->>'owner' || '/' || (s.fixed_args->>'repo'))=lower(?1))
           AND NOT EXISTS (SELECT 1 FROM github_app_watches w
               WHERE (w.project_id=?2 OR ?2 IN (SELECT value FROM json_each(w.other_projects)))
                 AND lower(w.repository)=lower(?1))",
        (repository, project),
    )?;
    Ok(())
}

/// Give a watch the name that its repository has now. Where its projects have the
/// repository is known under the name, so that goes along.
fn rename(conn: &Connection, watch: &AppWatch, name: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE github_app_watches SET repository=?2 WHERE repo_id=?1",
        (watch.repository_id, name),
    )?;
    for project in watch.projects() {
        conn.execute(
            "INSERT INTO watched_repository_places(repository,project_id,elsewhere,missing_since_ms)
             SELECT lower(?2),project_id,elsewhere,missing_since_ms FROM watched_repository_places
             WHERE repository=lower(?1) AND project_id=?3
             ON CONFLICT(repository,project_id) DO NOTHING",
            (&watch.repository, name, project),
        )?;
        forget_unused_place(conn, &watch.repository, project)?;
    }
    Ok(())
}

/// The relay lost events, or left out what one of them said. A repository that
/// all of `polls` read catches up by itself. For the others, remember it until
/// an event can say it, and record the time that isn't covered. `repository`
/// limits it to one of them.
pub(super) fn mark_gap(
    conn: &Connection,
    repository: Option<i64>,
    polls: &[&str],
    now: i64,
) -> rusqlite::Result<()> {
    let watches = read_watches(
        conn,
        &format!("(?1 IS NULL OR w.repo_id=?1) AND {NOT_POLLED}"),
        (repository, serde_json::json!(polls).to_string()),
    )?;
    for watch in watches {
        if watch.gap_since_ms.is_some() {
            // One row per gap that nobody was told about. It only gets longer.
            conn.execute(
                "UPDATE trigger_events SET gap_to_ms=max(gap_to_ms,?3)
                 WHERE principal=?1 AND subscription_id=?2 AND kind='gap' AND gap_reason=?4
                   AND rowid=(SELECT max(rowid) FROM trigger_events WHERE principal=?1
                       AND subscription_id=?2 AND kind='gap' AND gap_reason=?4)",
                (OWNER, &watch.subscription_id, now, GAP_REASON),
            )?;
            continue;
        }
        // Without a cursor, the last event that arrived is the last moment
        // known to be covered.
        let covered: Option<i64> = conn.query_row(
            "SELECT max(created_at_ms) FROM trigger_events
             WHERE principal=?1 AND subscription_id=?2 AND kind='event'",
            (OWNER, &watch.subscription_id),
            |row| row.get(0),
        )?;
        let since = covered.unwrap_or(watch.since_ms).max(watch.since_ms);
        conn.execute(
            "UPDATE github_app_watches SET gap_since_ms=?2 WHERE repo_id=?1",
            (watch.repository_id, since),
        )?;
        insert_gap_row(
            conn,
            OWNER,
            CONNECTION,
            &watch.subscription_id,
            since,
            now,
            GAP_REASON,
            now,
        )?;
    }
    Ok(())
}

/// Say with the event just stored that earlier changes may be missing, and stop
/// remembering it. Returns whether the event could say it: a notice without a
/// second body version can't, and neither can another copy of an event that was
/// stored before. Then the next event has to.
pub(super) fn tell_gap(
    conn: &Connection,
    repository_id: i64,
    event_id: &str,
) -> rusqlite::Result<bool> {
    let envelope: Option<String> = conn
        .query_row(
            "SELECT envelope_v2 FROM event_outbox WHERE event_id=?1",
            [event_id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    let Some(envelope) = envelope else {
        return Ok(false);
    };
    let Some(envelope) = crate::event_envelope::with_missing_changes(&envelope)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?
    else {
        return Ok(false);
    };
    conn.execute(
        "UPDATE event_outbox SET envelope_v2=?2,digest_v2=?3 WHERE event_id=?1",
        (
            event_id,
            &envelope,
            crate::jcs::sha256_hex(envelope.as_bytes()),
        ),
    )?;
    conn.execute(
        "UPDATE github_app_watches SET gap_since_ms=NULL WHERE repo_id=?1",
        [repository_id],
    )?;
    Ok(true)
}

impl PlexusStore {
    /// Take over a complete reading of the app's list. A repository that isn't
    /// in it any more ends at once, because CortexKit sends no event when an
    /// installation is disconnected there. One with another name keeps its
    /// watch, and its former name is remembered. Returns whether the list
    /// changed.
    pub fn replace_github_app_list(
        &self,
        listed: &[AppRepository],
        ended: &[EndedInstallation],
        held: &[HeldInstallation],
        now: i64,
    ) -> Result<bool, StoreError> {
        let listed: std::collections::BTreeMap<i64, &AppRepository> = listed
            .iter()
            .map(|repository| (repository.id, repository))
            .collect();
        self.inner.with_overview_write_if(|conn| {
            let first = list_state(conn)?.read_at_ms.is_none();
            let before = read_repositories(conn)?;
            let connected = connected_accounts(&listed);
            let accounts_changed = replace_ended(conn, &before, &connected, ended)?
                | replace_held(conn, &connected, held)?;
            let changed = !before.iter().eq(listed.values().copied());
            if changed {
                for known in &before {
                    let same_name = listed
                        .get(&known.id)
                        .is_some_and(|now| now.full_name.eq_ignore_ascii_case(&known.full_name));
                    if !same_name {
                        remember_name(conn, known, now)?;
                    }
                }
                conn.execute("DELETE FROM github_app_repositories", [])?;
                let mut insert =
                    conn.prepare("INSERT INTO github_app_repositories VALUES (?1,?2,?3)")?;
                for repository in listed.values() {
                    insert.execute((
                        repository.id,
                        &repository.full_name,
                        repository.installation_id,
                    ))?;
                }
                for watch in read_watches(conn, "1", [])? {
                    match listed.get(&watch.repository_id) {
                        None => {
                            end(conn, &watch, "repository_not_listed")?;
                        }
                        Some(now) if now.full_name != watch.repository => {
                            rename(conn, &watch, &now.full_name)?;
                        }
                        Some(_) => {}
                    }
                }
            }
            conn.execute(
                "INSERT INTO github_app_state(id,read_at_ms) VALUES (1,?1)
                 ON CONFLICT(id) DO UPDATE SET read_at_ms=excluded.read_at_ms,
                    error_code=NULL,error_at_ms=NULL",
                [now],
            )?;
            Ok((changed, changed || first || accounts_changed))
        })
    }

    /// The same for a list without a held account.
    #[cfg(any(test, feature = "test-support"))]
    pub fn replace_github_app_repositories(
        &self,
        listed: &[AppRepository],
        ended: &[EndedInstallation],
        now: i64,
    ) -> Result<bool, StoreError> {
        self.replace_github_app_list(listed, ended, &[], now)
    }

    /// A reading failed. The list stays as it was.
    pub fn note_github_app_list_error(&self, code: &str, now: i64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO github_app_state(id,error_code,error_at_ms) VALUES (1,?1,?2)
                 ON CONFLICT(id) DO UPDATE SET error_code=excluded.error_code,
                    error_at_ms=excluded.error_at_ms",
                (code, now),
            )?;
            Ok(())
        })
    }

    /// The relay's sign-in is gone: empty the list and end the app's watches.
    /// The names stay with the numbers, because whoever connects the app again
    /// has the same folders, and a repository can get another name meanwhile.
    pub fn clear_github_app(&self) -> Result<(), StoreError> {
        let empty = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM github_app_state)
                    AND NOT EXISTS(SELECT 1 FROM github_app_repositories)
                    AND NOT EXISTS(SELECT 1 FROM github_app_ended)
                    AND NOT EXISTS(SELECT 1 FROM github_app_held)
                    AND NOT EXISTS(SELECT 1 FROM github_app_watches)",
                [],
                |row| row.get::<_, bool>(0),
            )
        })?;
        if empty {
            return Ok(());
        }
        self.inner.with_overview_write(|conn| {
            for watch in read_watches(conn, "1", [])? {
                end(conn, &watch, "github_app_disconnected")?;
            }
            for known in read_repositories(conn)? {
                remember_name(conn, &known, now_ms())?;
            }
            conn.execute("DELETE FROM github_app_repositories", [])?;
            conn.execute("DELETE FROM github_app_ended", [])?;
            conn.execute("DELETE FROM github_app_held", [])?;
            conn.execute("DELETE FROM github_app_state", [])?;
            Ok(())
        })
    }

    /// What is known about the sign-in now. It is kept in memory, because the
    /// vault says it again after every start.
    pub fn set_github_app_sign_in(&self, sign_in: Option<AppSignIn>) {
        let before = std::mem::replace(
            &mut *self
                .inner
                .github_app_sign_in
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            sign_in,
        );
        if before != sign_in {
            self.inner.mark_overview_structure();
        }
    }

    pub fn github_app_sign_in(&self) -> Option<AppSignIn> {
        *self
            .inner
            .github_app_sign_in
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn github_app_repositories(&self) -> Result<Vec<AppRepository>, StoreError> {
        self.inner.with_read(read_repositories)
    }

    pub(crate) fn github_app_former_names(&self) -> Result<FormerNames, StoreError> {
        self.inner.with_read(former_names)
    }

    pub fn github_app_watches(&self) -> Result<Vec<AppWatch>, StoreError> {
        self.inner.with_read(|conn| read_watches(conn, "1", []))
    }

    pub fn github_app_list_state(&self) -> Result<AppListState, StoreError> {
        self.inner.with_read(list_state)
    }

    /// What the person loses while GitHub refuses their key and the app goes on.
    pub fn github_key_share(&self) -> Result<KeyShare, StoreError> {
        let binding = encode_reference_binding(github_key_auto::CREDENTIAL_ID)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        self.inner.with_read(|conn| {
            let mut share = KeyShare::default();
            let mut connections = conn.prepare(
                "SELECT principal || '/' || connection_id, status='auth_required' FROM connections
                 WHERE credential_binding=?1 AND app_key IN ('github','github_actions')
                   AND status NOT IN ('revoked','disabled')",
            )?;
            let rows = connections.query_map([&binding], |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                let (connection, waits): (String, bool) = row?;
                share.connections.insert(connection);
                share.waits |= waits;
            }
            share.only_by_key = conn
                .prepare(
                    "SELECT DISTINCT lower(s.fixed_args->>'owner' || '/' || (s.fixed_args->>'repo')) AS name
                     FROM trigger_subscriptions s JOIN connections c
                       ON c.principal=s.principal AND c.connection_id=s.connection_id
                     WHERE s.status='active' AND json_valid(s.fixed_args) AND c.credential_binding=?1
                       AND c.app_key IN ('github','github_actions') AND name IS NOT NULL
                     ORDER BY 1",
                )?
                .query_map([&binding], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            // The key's watch keeps the name in the folder's address, also after
            // a rename.
            let former = former_names(conn)?;
            let by_the_app: BTreeSet<String> = read_watches(conn, "1", [])?
                .iter()
                .map(|watch| watch.repository.to_ascii_lowercase())
                .collect();
            share
                .only_by_key
                .retain(|name| !by_the_app.contains(former.present(name)));
            Ok(share)
        })
    }

    /// Whether anything at GitHub is polled with a key that works.
    pub fn polls_github(&self) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM trigger_subscriptions s JOIN connections c
                    ON c.principal=s.principal AND c.connection_id=s.connection_id
                    WHERE s.status='active' AND c.status IN ('active','degraded')
                      AND c.app_key IN ('github','github_actions'))",
                [],
                |row| row.get(0),
            )
        })
    }

    /// Whether one of the person's computers polls something at GitHub, which
    /// takes a key. This computer may then not take the watching away from it.
    /// Both the shared watches and the ones that only this computer knows count.
    pub fn github_watches_need_key(&self, now: i64) -> Result<bool, StoreError> {
        self.inner.with_read(|conn| {
            // The key this computer knew has left the vault. The watches made
            // for it end as soon as somebody holds the role again, so they
            // can't be the reason why nobody may take it.
            let key_left: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM github_key_setups WHERE outcome='connected')
                    AND NOT EXISTS(SELECT 1 FROM github_key_setups
                        WHERE outcome='connected' AND key_gone_at_ms IS NULL)",
                [],
                |row| row.get(0),
            )?;
            let counts = |body: &str| -> rusqlite::Result<bool> {
                let body: Value = parse_json_column(body)?;
                Ok(!(key_left && (body["made_for_key"] == true || body["made_for_key"] == 1)))
            };
            for watch in fleet_watches::mirrored_watch_requirements(conn, now)? {
                let body: String = conn.query_row(
                    "SELECT body FROM fleet_watch_seen WHERE key=?1",
                    [&watch.key],
                    |row| row.get(0),
                )?;
                if counts(&body)? {
                    return Ok(true);
                }
            }
            let local = conn
                .prepare(
                    "SELECT body FROM fleet_watch_subscription_records
                     WHERE body->>'status'='active'",
                )?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for body in &local {
                if counts(body)? {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    /// Watch a listed repository that `projects` have. The number of watches
    /// made: zero when it isn't listed any more or is watched already.
    pub(crate) fn create_github_app_watch(
        &self,
        repository: &str,
        projects: impl Into<WatchProjects>,
        now: i64,
    ) -> Result<usize, StoreError> {
        let projects = projects.into();
        self.inner.with_overview_write_if(|conn| {
            let listed: Option<(i64, String)> = conn
                .query_row(
                    "SELECT repo_id,full_name FROM github_app_repositories r
                     WHERE lower(full_name)=lower(?1)
                       AND NOT EXISTS (SELECT 1 FROM github_app_watches w
                           WHERE w.repo_id=r.repo_id OR lower(w.repository)=lower(?1))
                     ORDER BY repo_id DESC LIMIT 1",
                    [repository],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((id, name)) = listed else {
                return Ok((0, false));
            };
            let subscription = format!("{CONNECTION}:{id}");
            conn.execute(
                "INSERT INTO github_app_watches
                    (repo_id,repository,project_id,subscription_id,since_ms,other_projects)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                (
                    id,
                    &name,
                    projects.label(),
                    &subscription,
                    now,
                    watch_projects::to_column(projects.others()),
                ),
            )?;
            ownership_audit(
                conn,
                OWNER,
                &subscription,
                "subscribe",
                &with_other_projects(
                    serde_json::json!({"repository":name,"project":projects.label(),"connection":CONNECTION}),
                    projects.others(),
                )
                .to_string(),
            )?;
            Ok((1, true))
        })
    }

    /// Give the watch these projects. Returns whether they are others than
    /// before.
    pub(crate) fn set_github_app_watch_projects(
        &self,
        watch: &AppWatch,
        projects: &WatchProjects,
    ) -> Result<bool, StoreError> {
        if projects.label() == watch.project_id && projects.others() == watch.other_projects {
            return Ok(false);
        }
        self.inner.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE github_app_watches SET project_id=?3,other_projects=?4
                 WHERE repo_id=?1 AND project_id=?2",
                (
                    watch.repository_id,
                    &watch.project_id,
                    projects.label(),
                    watch_projects::to_column(projects.others()),
                ),
            )?;
            if changed != 0 {
                let now = projects.all();
                for gone in watch.projects().filter(|project| !now.contains(*project)) {
                    forget_unused_place(conn, &watch.repository, gone)?;
                }
                let mut detail =
                    serde_json::json!({"oldProject":watch.project_id,"project":projects.label()});
                if !watch.other_projects.is_empty() || !projects.others().is_empty() {
                    detail["oldOtherProjects"] = serde_json::json!(watch.other_projects);
                    detail["otherProjects"] = serde_json::json!(projects.others());
                }
                ownership_audit(
                    conn,
                    OWNER,
                    &watch.subscription_id,
                    "set_project",
                    &detail.to_string(),
                )?;
            }
            Ok(changed != 0)
        })
    }

    pub(crate) fn end_github_app_watch(&self, watch: &AppWatch) -> Result<bool, StoreError> {
        self.inner
            .with_overview_write(|conn| end(conn, watch, "repository_unowned"))
    }
}

#[cfg(test)]
#[path = "github_app_tests.rs"]
mod tests;
