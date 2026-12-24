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
    reconcile_app(store, registry, now, None, || std::time::Duration::ZERO).unwrap()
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
    assert!(run_app_and_report(&store, &registry, 7, &resume));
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
    assert!(report.unanswered);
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
