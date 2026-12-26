use super::super::app::reconcile_app;
use super::*;
use crate::storage::github_app::AppRepository;

const DAY: i64 = 86_400_000;

fn listed(id: i64, name: &str) -> AppRepository {
    AppRepository {
        id,
        full_name: name.into(),
        installation_id: 42,
    }
}

/// A project whose folder on this computer has these remotes.
fn project(id: &str, repositories: &[&str]) -> Value {
    let mut entry = project_without_remotes(id);
    let remotes: Vec<_> = repositories
        .iter()
        .map(|name| {
            let (owner, repo) = name.split_once('/').unwrap();
            owned_enumeration(owner, repo)["projects"][0]["rootRecords"][0]["remotes"][0].clone()
        })
        .collect();
    entry["rootRecords"] = owned_enumeration("x", "y")["projects"][0]["rootRecords"].clone();
    entry["rootRecords"][0]["remotes"] = json!(remotes);
    entry
}

fn set(registry: &Registry, projects: Vec<Value>) {
    registry.projects.lock().unwrap()["projects"] = json!(projects);
}

fn pass(
    store: &PlexusStore,
    registry: &Registry,
    now: i64,
) -> super::super::app::AppOwnershipReport {
    pass_from(store, registry, now, &mut Progress::default(), 0)
}

/// A pass that goes on from `progress` and has used `seconds` of its budget
/// whenever it looks.
fn pass_from(
    store: &PlexusStore,
    registry: &Registry,
    now: i64,
    progress: &mut Progress,
    seconds: u64,
) -> super::super::app::AppOwnershipReport {
    reconcile_app(store, registry, now, progress, || {
        std::time::Duration::from_secs(seconds)
    })
    .unwrap()
}

fn watched(store: &PlexusStore) -> Vec<(String, String)> {
    store
        .github_app_watches()
        .unwrap()
        .into_iter()
        .map(|watch| (watch.repository, watch.project_id))
        .collect()
}

fn found(project: &str) -> RemoteResolution {
    RemoteResolution::Found(project.into())
}

fn pair(name: &str, project: &str) -> (String, String) {
    (name.into(), project.into())
}

/// Only what the person chose for the app and what exactly one project has is
/// heard.
#[test]
fn a_chosen_repository_of_exactly_one_project_gets_a_watch() {
    let (store, _, _) = fixture();
    store
        .replace_github_app_repositories(
            &[
                listed(1, "Org/Mine"),
                listed(2, "org/shared"),
                listed(3, "org/nobodys"),
            ],
            1,
        )
        .unwrap();
    let registry = Registry::empty();
    set(
        &registry,
        vec![
            project("one", &["org/mine", "org/shared", "org/not-chosen"]),
            project("two", &["org/shared"]),
        ],
    );
    registry.answer("org", "mine", found("one"));
    registry.answer("org", "shared", RemoteResolution::Ambiguous);
    registry.answer("org", "not-chosen", found("one"));

    let report = pass(&store, &registry, 5);
    assert_eq!(report.created, 1);
    assert_eq!(report.contested, ["org/shared"]);
    let watches = store.github_app_watches().unwrap();
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0].repository, "Org/Mine");
    assert_eq!(watches[0].project_id, "one");
    assert_eq!(watches[0].subscription_id, "github-app:1");
    assert_eq!(watches[0].since_ms, 5);

    // The next pass finds everything in order.
    let report = pass(&store, &registry, 6);
    assert_eq!((report.created, report.changed), (0, 0));

    let resume = OwnershipResume::default();
    assert_eq!(run_app_and_report(&store, &registry, 7, &resume), None);
    assert_eq!(store.contested_repositories(), ["org/shared"]);
}

#[test]
fn another_project_takes_the_watch_over_and_a_second_claim_ends_it() {
    let (store, _, _) = fixture();
    store
        .replace_github_app_repositories(&[listed(1, "org/repo")], 1)
        .unwrap();
    let registry = Registry::empty();
    set(&registry, vec![project("one", &["org/repo"])]);
    registry.answer("org", "repo", found("one"));
    pass(&store, &registry, 1);
    assert_eq!(watched(&store), [pair("org/repo", "one")]);

    set(
        &registry,
        vec![project("one", &[]), project("two", &["org/repo"])],
    );
    registry.answer("org", "repo", found("two"));
    assert_eq!(pass(&store, &registry, 2).changed, 1);
    assert_eq!(watched(&store), [pair("org/repo", "two")]);

    set(
        &registry,
        vec![project("one", &["org/repo"]), project("two", &["org/repo"])],
    );
    registry.answer("org", "repo", RemoteResolution::Ambiguous);
    let report = pass(&store, &registry, 3);
    assert_eq!(report.contested, ["org/repo"]);
    assert_eq!(watched(&store), []);
}

/// A project without a folder on this computer, whose folders on another one
/// have these repositories.
fn project_elsewhere(id: &str, repositories: &[&str]) -> Value {
    let mut entry = project_without_remotes(id);
    entry["roots"] = json!([]);
    entry["rootRecords"] = json!([]);
    entry["sharedRepositories"] = json!(repositories);
    entry
}

/// `resolve_remote` knows only the folder on this computer, so it goes on
/// naming that project.
#[test]
fn a_second_claim_from_another_computer_ends_the_watch() {
    for owner_is_here in [true, false] {
        let (store, _, _) = fixture();
        store
            .replace_github_app_repositories(&[listed(1, "org/repo")], 1)
            .unwrap();
        let registry = Registry::empty();
        let here = project("here", &["org/repo"]);
        let there = project_elsewhere("there", &["org/repo"]);
        let (first, answer) = if owner_is_here {
            (&here, found("here"))
        } else {
            (&there, RemoteResolution::None)
        };
        set(&registry, vec![first.clone()]);
        registry.answer("org", "repo", answer);
        pass(&store, &registry, 1);
        assert_eq!(store.github_app_watches().unwrap().len(), 1);

        // The folder of the first project is on a disk that is off.
        registry.answer("org", "repo", found("here"));
        if owner_is_here {
            let mut off = project("here", &["org/repo"]);
            off["rootRecords"][0]["identity"] = json!("unverifiable");
            set(&registry, vec![off, there.clone()]);
            assert_eq!(pass(&store, &registry, 2).changed, 0);
        }

        set(&registry, vec![here, there]);
        let report = pass(&store, &registry, 3);
        assert_eq!(report.changed, 1, "owner is here: {owner_is_here}");
        assert_eq!(report.contested, ["org/repo"]);
        assert_eq!(watched(&store), []);
    }
}

#[test]
fn a_disk_that_is_off_and_a_silent_registry_change_nothing() {
    let (store, _, _) = fixture();
    store
        .replace_github_app_repositories(&[listed(1, "org/repo")], 1)
        .unwrap();
    let registry = Registry::empty();
    set(&registry, vec![project("one", &["org/repo"])]);
    registry.answer("org", "repo", found("one"));
    pass(&store, &registry, 1);

    let mut off = project("one", &[]);
    off["rootRecords"][0]["identity"] = json!("unverifiable");
    set(&registry, vec![off]);
    registry.answer("org", "repo", RemoteResolution::None);
    assert_eq!(pass(&store, &registry, 2).changed, 0);
    assert_eq!(watched(&store), [pair("org/repo", "one")]);

    registry.answer("org", "repo", RemoteResolution::Unavailable);
    let report = pass(&store, &registry, 3);
    assert_eq!(
        report.stopped,
        Some(Stopped::unanswered(Some(("org".into(), "repo".into()))))
    );
    assert_eq!(watched(&store), [pair("org/repo", "one")]);

    // The disk is back, and its folder has another origin now.
    set(&registry, vec![project("one", &[])]);
    registry.answer("org", "repo", RemoteResolution::None);
    assert_eq!(pass(&store, &registry, 4).changed, 1);
    assert_eq!(watched(&store), []);
}

/// Another computer can be off for a while. Only after three days without a
/// word from it is its repository gone.
#[test]
fn a_repository_of_another_computer_is_gone_after_three_days() {
    let (store, _, _) = fixture();
    store
        .replace_github_app_repositories(&[listed(1, "org/repo")], 1)
        .unwrap();
    let elsewhere = |repositories: Value| {
        let mut entry = project_without_remotes("one");
        entry["roots"] = json!([]);
        entry["rootRecords"] = json!([]);
        entry["sharedRepositories"] = repositories;
        vec![entry]
    };
    let registry = Registry::empty();
    registry.answer("org", "repo", RemoteResolution::None);
    set(&registry, elsewhere(json!(["org/repo"])));
    pass(&store, &registry, 1);
    assert_eq!(watched(&store), [pair("org/repo", "one")]);

    set(&registry, elsewhere(json!([])));
    for now in [DAY, 2 * DAY, 4 * DAY - 1] {
        assert_eq!(pass(&store, &registry, now).changed, 0, "{now}");
    }
    assert_eq!(pass(&store, &registry, 4 * DAY).changed, 1);
    assert_eq!(watched(&store), []);
}

/// A repository that nobody may see any more is no question of folders.
#[test]
fn a_pass_without_a_list_asks_nobody() {
    let (store, _, _) = fixture();
    let registry = Registry::empty();
    set(&registry, vec![project("one", &["org/repo"])]);
    pass(&store, &registry, 1);
    assert!(registry.calls.lock().unwrap().is_empty());
    assert_eq!(watched(&store), []);
}

/// A watched repository that the registry never answers for, or one whose
/// answer takes the whole budget, comes before the new one in every pass.
#[test]
fn a_watched_repository_does_not_keep_a_new_one_waiting() {
    for (answer, seconds, reason) in [
        (RemoteResolution::Unavailable, 0, StopReason::NoAnswer),
        (found("one"), 2, StopReason::OutOfTime),
    ] {
        let (store, _, _) = fixture();
        store
            .replace_github_app_repositories(&[listed(1, "org/a")], 1)
            .unwrap();
        let registry = Registry::empty();
        set(&registry, vec![project("one", &["org/a", "org/new"])]);
        registry.answer("org", "a", found("one"));
        registry.answer("org", "new", found("one"));
        pass(&store, &registry, 1);
        assert_eq!(watched(&store), [pair("org/a", "one")]);

        store
            .replace_github_app_repositories(&[listed(1, "org/a"), listed(2, "org/new")], 2)
            .unwrap();
        registry.answer("org", "a", answer);
        let mut progress = Progress::default();
        for now in 2..=3 {
            let report = pass_from(&store, &registry, now, &mut progress, seconds);
            assert_eq!(report.stopped.map(|stopped| stopped.reason), Some(reason));
        }
        assert_eq!(
            watched(&store),
            [pair("org/a", "one"), pair("org/new", "one")],
            "{reason:?}"
        );
    }
}

/// Each answer takes the whole budget. The pass that has nothing left to ask
/// gets through, and a repository that the app may see meanwhile was asked about
/// before.
#[test]
fn slow_answers_are_asked_for_once_and_the_match_ends() {
    let (store, _, _) = fixture();
    let names = ["org/b", "org/c", "org/a"];
    let registry = Registry::empty();
    set(&registry, vec![project("one", &names)]);
    for name in ["a", "b", "c"] {
        registry.answer("org", name, found("one"));
    }
    let may_see = |count: usize| {
        let repositories: Vec<_> = names[..count]
            .iter()
            .zip(1..)
            .map(|(name, id)| listed(id, name))
            .collect();
        store
            .replace_github_app_repositories(&repositories, 1)
            .unwrap();
    };
    may_see(2);
    let mut progress = Progress::default();
    let mut stops = Vec::new();
    for now in 1..=4 {
        let report = pass_from(&store, &registry, now, &mut progress, 2);
        stops.push(report.stopped.map(|stopped| stopped.reason));
        may_see(3);
    }
    let out_of_time = Some(StopReason::OutOfTime);
    assert_eq!(stops, [out_of_time, out_of_time, out_of_time, None]);
    let mut calls = registry.calls.lock().unwrap().clone();
    calls.sort();
    assert_eq!(
        calls,
        ["a", "b", "c"].map(|name| ("org".to_owned(), name.to_owned()))
    );
    assert_eq!(watched(&store).len(), 3);
}

/// After a stop the claims are gone through before the watches, so the watch of
/// a repository with two claims ends only after them.
#[test]
fn a_second_claim_is_named_also_when_the_claims_come_first() {
    let (store, _, _) = fixture();
    store
        .replace_github_app_repositories(&[listed(1, "org/repo")], 1)
        .unwrap();
    let registry = Registry::empty();
    set(&registry, vec![project("one", &["org/repo"])]);
    registry.answer("org", "repo", found("one"));
    pass(&store, &registry, 1);

    let mut progress = Progress::default();
    registry.answer("org", "repo", RemoteResolution::Unavailable);
    assert!(pass_from(&store, &registry, 2, &mut progress, 0)
        .stopped
        .is_some());
    set(
        &registry,
        vec![project("one", &["org/repo"]), project("two", &["org/repo"])],
    );
    registry.answer("org", "repo", RemoteResolution::Ambiguous);
    let report = pass_from(&store, &registry, 3, &mut progress, 0);
    assert_eq!(report.stopped, None);
    assert_eq!(report.contested, ["org/repo"]);
    assert_eq!(watched(&store), []);
}
