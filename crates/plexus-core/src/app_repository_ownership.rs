//! Give the repositories of CortexKit's GitHub app to the projects they belong
//! to.
//!
//! It decides by the same functions as the pass for polled watches, so the two
//! can't disagree about an owner. It runs by itself because it runs on every
//! computer: these watches aren't shared, and each computer makes its own.

use super::*;
use crate::storage::github_app::AppWatch;

#[derive(Default, Debug)]
pub(super) struct AppOwnershipReport {
    pub changed: usize,
    pub created: usize,
    pub stopped_at: Option<(String, String)>,
    pub unanswered: bool,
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
    resume_after: Option<&(String, String)>,
    elapsed: impl Fn() -> std::time::Duration,
) -> Result<AppOwnershipReport, StoreError> {
    let mut report = AppOwnershipReport::default();
    let listed: BTreeSet<(String, String)> = store
        .github_app_repositories()?
        .iter()
        .filter_map(|repository| key(&repository.full_name))
        .collect();
    let mut watches: Vec<((String, String), AppWatch)> = store
        .github_app_watches()?
        .into_iter()
        .filter_map(|watch| Some((key(&watch.repository)?, watch)))
        .collect();
    if listed.is_empty() && watches.is_empty() {
        return Ok(report);
    }
    watches.sort_by(|one, other| one.0.cmp(&other.0));
    resume_order(&mut watches, resume_after);
    let mut resolved = BTreeMap::new();
    let mut projects = Projects::new(registry);
    for ((owner, repo), watch) in watches {
        let repository = format!("{owner}/{repo}");
        let (resolution, elsewhere) = projects.resolve(&owner, &repo);
        resolved.insert(
            (owner.clone(), repo.clone()),
            (resolution.clone(), elsewhere),
        );
        if resolution == RemoteResolution::Unavailable {
            report.unanswered = true;
            report.stopped_at = Some((owner, repo));
            return Ok(report);
        }
        if let RemoteResolution::Found(project) = &resolution {
            store.note_repository_place(&repository, project, elsewhere)?;
        }
        let standing = standing(
            store,
            &mut projects,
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
        if elapsed() >= std::time::Duration::from_secs(2) {
            report.unanswered = true;
            report.stopped_at = Some((owner, repo));
            return Ok(report);
        }
    }
    let watched: BTreeSet<(String, String)> = store
        .github_app_watches()?
        .iter()
        .filter_map(|watch| key(&watch.repository))
        .collect();
    let Some(claimed) = projects.listed().map(claimed_repositories) else {
        report.unanswered = true;
        return Ok(report);
    };
    let mut claimed: Vec<_> = claimed
        .into_iter()
        .filter(|(name, _)| listed.contains(name) && !watched.contains(name))
        .collect();
    resume_order(&mut claimed, resume_after);
    for ((owner, repo), claimants) in claimed {
        let repository = format!("{owner}/{repo}");
        let known = resolved.get(&(owner.clone(), repo.clone())).cloned();
        match sole_owner(&mut projects, &owner, &repo, &claimants, known) {
            Ownership::Contested => report.contested.push(repository),
            Ownership::Sole { project, elsewhere } => {
                store.note_repository_place(&repository, &project, elsewhere)?;
                report.created += store.create_github_app_watch(&repository, &project, now_ms)?;
            }
            Ownership::Unanswered => {
                report.unanswered = true;
                report.stopped_at = Some((owner, repo));
                break;
            }
            Ownership::Unconfirmed => {}
        }
        if elapsed() >= std::time::Duration::from_secs(2) {
            report.unanswered = true;
            report.stopped_at = Some((owner, repo));
            break;
        }
    }
    Ok(report)
}

/// Make, move and end the watches of CortexKit's GitHub app. `resume` is this
/// pass's own; see [`OwnershipResume`]. Returns whether the pass got through.
pub fn run_app_and_report(
    store: &PlexusStore,
    registry: &dyn RepositoryRegistry,
    now_ms: i64,
    resume: &OwnershipResume,
) -> bool {
    let mut resume_after = resume
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let started = std::time::Instant::now();
    match reconcile_app(store, registry, now_ms, resume_after.as_ref(), || {
        started.elapsed()
    }) {
        Ok(report) => {
            *resume_after = report.stopped_at;
            if !report.unanswered {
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
            !report.unanswered
        }
        Err(error) => {
            tracing::warn!(
                target: "scheduler",
                %error,
                "the GitHub app's repositories could not be matched with the projects"
            );
            false
        }
    }
}
