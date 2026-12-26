//! Give the repositories of CortexKit's GitHub app to the projects they belong
//! to.
//!
//! It decides by the same functions as the pass for polled watches, so the two
//! can't disagree about an owner. It runs by itself because it runs on every
//! computer: these watches aren't shared, and each computer makes its own.
//!
//! Only this pass knows what a repository was called before. A project claims a
//! repository by the address of its folder, and that can still be the former one.
//! Everything here goes by the present name: what projects claim, the answers of
//! the registry, the place where a pass stopped, and the note about where a
//! project has the repository.

use super::*;
use crate::storage::github_app::AppWatch;

#[derive(Default, Debug)]
pub(super) struct AppOwnershipReport {
    pub changed: usize,
    pub created: usize,
    /// Set when the pass didn't get through.
    pub stopped: Option<Stopped>,
    /// Only known after a pass that got through.
    pub contested: Vec<String>,
}

fn key(repository: &str) -> Option<(String, String)> {
    let (owner, repo) = repository.split_once('/')?;
    Some((owner.to_ascii_lowercase(), repo.to_ascii_lowercase()))
}

pub(super) fn reconcile_app(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
    progress: &mut Progress,
    elapsed: impl Fn() -> std::time::Duration,
) -> Result<AppOwnershipReport, StoreError> {
    let mut report = AppOwnershipReport::default();
    let listed: BTreeSet<(String, String)> = store
        .github_app_repositories()?
        .iter()
        .filter_map(|repository| key(&repository.full_name))
        .collect();
    if listed.is_empty() && store.github_app_watches()?.is_empty() {
        return Ok(report);
    }
    let former = store.github_app_former_names()?;
    progress.go_by(&former);
    let mut projects = Projects {
        former,
        ..Projects::new(registry, progress.take_answers(now_ms))
    };
    report.stopped = progress.run(|phase, after| match phase {
        Phase::Watched => {
            update_watches(store, &mut projects, now_ms, after, &elapsed, &mut report)
        }
        Phase::Claimed => {
            let Some(claimed) = without_watch(store, &mut projects, &listed)? else {
                return Ok(Some(Stopped::unanswered(None)));
            };
            let mut claimed: Vec<_> = claimed.into_iter().collect();
            resume_order(&mut claimed, after);
            for ((owner, repo), claimants) in claimed {
                let repository = format!("{owner}/{repo}");
                match sole_owner(&mut projects, &owner, &repo, &claimants) {
                    Ownership::Sole { project, elsewhere } => {
                        store.note_repository_place(&repository, &project, elsewhere)?;
                        report.created +=
                            store.create_github_app_watch(&repository, &project, now_ms)?;
                    }
                    Ownership::Unanswered => {
                        return Ok(Some(Stopped::unanswered(Some((owner, repo)))));
                    }
                    Ownership::Contested | Ownership::Unconfirmed => {}
                }
                let stopped = Stopped::when_out_of_time(&mut projects, elapsed(), (owner, repo));
                if stopped.is_some() {
                    return Ok(stopped);
                }
            }
            Ok(None)
        }
    })?;
    if report.stopped.is_none() {
        // Asked at the end, because a second claim can have ended a watch only
        // after the claims were gone through.
        report.contested = without_watch(store, &mut projects, &listed)?
            .into_iter()
            .flatten()
            .filter(|(_, claimants)| claimants.len() > 1)
            .map(|((owner, repo), _)| format!("{owner}/{repo}"))
            .collect();
    }
    progress.keep_answers(projects.into_answers(), report.stopped.as_ref(), now_ms);
    Ok(report)
}

/// Move each watch to the project that owns its repository now, or end it when
/// nothing is left that it rests on.
fn update_watches(
    store: &PlexusStore,
    projects: &mut Projects,
    now_ms: i64,
    after: Option<&(String, String)>,
    elapsed: &impl Fn() -> std::time::Duration,
    report: &mut AppOwnershipReport,
) -> Result<Option<Stopped>, StoreError> {
    let mut watches: Vec<((String, String), AppWatch)> = store
        .github_app_watches()?
        .into_iter()
        .filter_map(|watch| Some((key(&watch.repository)?, watch)))
        .collect();
    watches.sort_by(|one, other| one.0.cmp(&other.0));
    resume_order(&mut watches, after);
    for ((owner, repo), watch) in watches {
        let repository = format!("{owner}/{repo}");
        let (resolution, elsewhere) = projects.resolve(&owner, &repo);
        if resolution == RemoteResolution::Unavailable {
            return Ok(Some(Stopped::unanswered(Some((owner, repo)))));
        }
        if let RemoteResolution::Found(project) = &resolution {
            store.note_repository_place(&repository, project, elsewhere)?;
        }
        let standing = standing(
            store,
            projects,
            &repository,
            Some(&watch.project_id),
            &resolution,
            now_ms,
        )?;
        match (standing, &resolution) {
            // A folder of its project couldn't be read. Nothing changes.
            (None, _) => {}
            (Some(Standing { gone: true, .. }), _) => {
                report.changed += store.end_github_app_watch(&watch)? as usize;
            }
            (Some(_), RemoteResolution::Found(project)) if *project != watch.project_id => {
                report.changed += store.move_github_app_watch(&watch, project)? as usize;
            }
            (Some(_), _) => {}
        }
        let stopped = Stopped::when_out_of_time(projects, elapsed(), (owner, repo));
        if stopped.is_some() {
            return Ok(stopped);
        }
    }
    Ok(None)
}

/// The repositories in `listed` that projects claim and that have no watch of
/// the app, with the claiming projects. `None` when the registry didn't answer.
fn without_watch(
    store: &PlexusStore,
    projects: &mut Projects,
    listed: &BTreeSet<(String, String)>,
) -> Result<Option<Claims>, StoreError> {
    let watched: BTreeSet<(String, String)> = store
        .github_app_watches()?
        .iter()
        .filter_map(|watch| key(&watch.repository))
        .collect();
    Ok(projects.claims().map(|mut claimed| {
        claimed.retain(|name, _| listed.contains(name) && !watched.contains(name));
        claimed
    }))
}

/// Make, move and end the watches of CortexKit's GitHub app. `resume` is this
/// pass's own; see [`OwnershipResume`]. Returns why the pass didn't get through,
/// if it didn't. A failure of the store counts as an answer that didn't come.
pub fn run_app_and_report(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
    resume: &OwnershipResume,
) -> Option<StopReason> {
    let mut progress = resume.begin();
    let started = std::time::Instant::now();
    match reconcile_app(store, registry, now_ms, &mut progress, || started.elapsed()) {
        Ok(report) => {
            let stopped = report.stopped.map(|stopped| stopped.reason);
            if stopped.is_none() {
                store.note_contested_app_repositories(report.contested);
            }
            if report.changed + report.created > 0 {
                tracing::info!(
                    target: "scheduler",
                    changed_count = report.changed,
                    created_count = report.created,
                    "the GitHub app's repositories were matched with the projects"
                );
            }
            stopped
        }
        Err(error) => {
            tracing::warn!(
                target: "scheduler",
                %error,
                "the GitHub app's repositories could not be matched with the projects"
            );
            Some(StopReason::NoAnswer)
        }
    }
}
