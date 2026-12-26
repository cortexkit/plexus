//! Which projects a repository's watches belong to: everyone who has it now, and
//! everyone who hasn't lost it for good. The pass for polled watches and the one
//! for CortexKit's GitHub app both decide here.

use super::*;

/// The projects that have a repository now, each with whether only another
/// computer has a checkout of it.
pub(super) type Owners = BTreeMap<String, bool>;

/// The projects of a repository that has watches.
pub(super) struct Members {
    /// Every project that has the repository or still counts as having it.
    pub now: BTreeSet<String>,
    /// Projects that lost it and have no folder on this computer.
    pub lost_elsewhere: BTreeSet<String>,
}

impl Members {
    /// `named` are the projects that the watches of `repository` have so far. A
    /// new owner joins at once. Whether one of the others leaves is asked for
    /// each by itself:
    ///
    /// - At once when its folder on this computer lost the repository.
    /// - After some days when only another computer had it, because that one can
    ///   be off (see `repository_is_gone`). The same holds for a project that
    ///   this computer never saw.
    /// - Not while one of its folders can't be read, and not without the project
    ///   list. A folder on a disk that is off looks like one with another
    ///   `origin`.
    pub(super) fn of(
        store: &PlexusStore,
        projects: &mut Projects,
        repository: &str,
        named: &BTreeSet<String>,
        owners: &Owners,
        now_ms: i64,
    ) -> Result<Self, StoreError> {
        let mut members = Self {
            now: owners.keys().cloned().collect(),
            lost_elsewhere: BTreeSet::new(),
        };
        for project in named {
            if owners.contains_key(project) {
                continue;
            }
            let folder = projects
                .listed()
                .map(|reply| project_folder(reply, project));
            let here = folder == Some(ProjectFolder::Here);
            let gone = match folder {
                None
                | Some(ProjectFolder::Unread)
                | Some(ProjectFolder::Elsewhere {
                    shares_listed: false,
                }) => false,
                Some(_) => store.repository_is_gone(repository, project, here, now_ms)?,
            };
            if !gone {
                members.now.insert(project.clone());
            } else if !here {
                members.lost_elsewhere.insert(project.clone());
            }
        }
        Ok(members)
    }
}

/// The label for all `watches` of a repository: the one that its issue watch has,
/// or else another watch, as long as that project is among `members`. The relay
/// brings an issue or a pull request only to a pair of watches with one label.
pub(super) fn common_label<'a>(
    watches: &[&'a RepositoryWatch],
    members: &BTreeSet<String>,
) -> Option<&'a str> {
    watches
        .iter()
        .filter(|watch| watch.by_registry())
        .filter_map(|watch| Some((watch.action != "list_issues", watch.project_id.as_deref()?)))
        .filter(|(_, label)| members.contains(*label))
        .min()
        .map(|(_, label)| label)
}

/// The projects for a repository without a watch. The project list named the
/// `claimants`, and nothing is made from that alone: the answer about the
/// repository itself has to name one of them, too.
pub(super) fn confirmed(owners: &Owners, claimants: &BTreeSet<String>) -> Option<WatchProjects> {
    let owners: BTreeSet<String> = owners.keys().cloned().collect();
    if owners.is_disjoint(claimants) {
        return None;
    }
    WatchProjects::with_label(None, &owners)
}
