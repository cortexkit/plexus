//! A repository that several projects of the person have.

use super::super::app::reconcile_app;
use super::*;
use crate::storage::github_app::AppRepository;

const DAY: i64 = 86_400_000;

/// A project with a folder on this computer whose `origin` is `owner/name`.
fn folder(id: &str, repositories: &[&str]) -> Value {
    let mut entry = project_without_remotes(id);
    let remotes: Vec<_> = repositories
        .iter()
        .map(|name| {
            let (owner, repo) = name.split_once('/').unwrap();
            json!({"name":"origin","owner":owner,"repo":repo,"owned":true})
        })
        .collect();
    entry["rootRecords"] = json!([{"root":"/test","identity":"unbound",
        "approval":{"state":"unapproved"},"remotes":remotes}]);
    entry
}

/// A project that has folders only on another computer.
fn elsewhere(id: &str, repositories: &[&str]) -> Value {
    let mut entry = project_without_remotes(id);
    entry["roots"] = json!([]);
    entry["rootRecords"] = json!([]);
    entry["sharedRepositories"] = json!(repositories);
    entry
}

/// The folder of the project is on a disk that is off.
fn unreadable(id: &str) -> Value {
    let mut entry = folder(id, &[]);
    entry["rootRecords"][0]["identity"] = json!("unverifiable");
    entry
}

/// What the registry says from now on. `here` are the projects that
/// `resolve_remote` finds for `example/app`.
fn say(registry: &Registry, projects: &[Value], here: &[&str]) {
    registry.projects.lock().unwrap()["projects"] = json!(projects);
    let answer = match here {
        [] => RemoteResolution::None,
        [one] => RemoteResolution::Found(one.to_string()),
        more => several(more),
    };
    registry.answer("example", "app", answer);
}

/// A store with a bot for `example/app`, which the project Cedar has here.
fn watched_by_cedar(now: i64) -> (Arc<PlexusStore>, Registry) {
    let (store, _, _) = fixture();
    bind(&store, "example/app");
    let registry = Registry::empty();
    say(&registry, &[folder("cedar", &["example/app"])], &["cedar"]);
    assert_eq!(reconcile(&store, &registry, now).unwrap().created, 2);
    (store, registry)
}

/// The projects that every watch of the repository has, the label first. All
/// its watches have to agree.
fn projects(store: &PlexusStore) -> Vec<String> {
    let mut all: Vec<Vec<String>> = store
        .repository_watches()
        .unwrap()
        .iter()
        .map(|watch| watch.projects().cloned().collect())
        .collect();
    all.dedup();
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

/// What a change of the projects must leave as it is.
fn positions(store: &PlexusStore) -> Vec<(String, Value, i64, String)> {
    store
        .list_subscriptions("direct", None, None)
        .unwrap()
        .into_iter()
        .map(|row| {
            (
                row.subscription_id,
                row.cursor_state,
                row.generation,
                row.status,
            )
        })
        .collect()
}

#[test]
fn a_second_project_joins_and_the_watches_go_on_where_they_were() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    let before = positions(&store);
    assert_eq!(projects(&store), ["cedar"]);

    // `birch` comes first in the alphabet, but the label doesn't jump.
    say(
        &registry,
        &[
            folder("birch", &["example/app"]),
            folder("cedar", &["example/app"]),
        ],
        &["birch", "cedar"],
    );
    let report = reconcile(&store, &registry, now).unwrap();
    assert_eq!((report.created, report.changed), (0, 2));
    assert_eq!(projects(&store), ["cedar", "birch"]);
    assert_eq!(positions(&store), before);

    let written = audit_count(&store);
    assert_eq!(reconcile(&store, &registry, now).unwrap().changed, 0);
    assert_eq!(audit_count(&store), written);
}

#[test]
fn when_the_labels_project_leaves_the_other_one_takes_the_label() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    let before = positions(&store);
    let birch = folder("birch", &["example/app"]);
    say(
        &registry,
        &[birch.clone(), folder("cedar", &["example/app"])],
        &["birch", "cedar"],
    );
    reconcile(&store, &registry, now).unwrap();

    // Cedar's folder has another origin now.
    say(
        &registry,
        &[birch, folder("cedar", &["example/other"])],
        &["birch"],
    );
    assert_eq!(reconcile(&store, &registry, now).unwrap().changed, 2);
    assert_eq!(projects(&store), ["birch"]);
    assert_eq!(positions(&store), before);

    // The last one leaves. The bot goes on watching for nobody, as before.
    say(&registry, &[folder("birch", &[])], &[]);
    reconcile(&store, &registry, now).unwrap();
    assert!(stamps(&store)
        .iter()
        .all(|(_, project, source)| project.is_none() && source.is_none()));
}

#[test]
fn a_folder_that_cant_be_read_takes_nobody_out() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    let cedar = folder("cedar", &["example/app"]);
    let birch = folder("birch", &["example/app"]);
    say(
        &registry,
        &[birch.clone(), cedar.clone()],
        &["birch", "cedar"],
    );
    reconcile(&store, &registry, now).unwrap();

    for (listed, here) in [
        ([unreadable("birch"), cedar], vec!["cedar"]),
        ([birch, unreadable("cedar")], vec!["birch"]),
        ([unreadable("birch"), unreadable("cedar")], vec![]),
    ] {
        say(&registry, &listed, &here);
        assert_eq!(
            reconcile(&store, &registry, now + 9 * DAY).unwrap().changed,
            0,
            "{here:?}"
        );
        assert_eq!(projects(&store), ["cedar", "birch"], "{here:?}");
    }
}

/// The other computer can be off. Only after three days without a word its
/// project counts as gone, and the project here has nothing to do with that.
#[test]
fn a_project_on_a_computer_that_is_off_stays_for_three_days() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    let cedar = folder("cedar", &["example/app"]);
    say(
        &registry,
        &[cedar.clone(), elsewhere("birch", &["example/app"])],
        &["cedar"],
    );
    reconcile(&store, &registry, now).unwrap();
    assert_eq!(projects(&store), ["cedar", "birch"]);

    say(&registry, &[cedar, elsewhere("birch", &[])], &["cedar"]);
    for (days, expected) in [
        (0, vec!["cedar", "birch"]),
        (2, vec!["cedar", "birch"]),
        (3, vec!["cedar"]),
        (4, vec!["cedar"]),
    ] {
        reconcile(&store, &registry, now + days * DAY).unwrap();
        assert_eq!(projects(&store), expected, "day {days}");
    }
}

#[test]
fn a_label_set_by_hand_stays_alone_beside_several_projects() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    say(
        &registry,
        &[
            folder("birch", &["example/app"]),
            folder("cedar", &["example/app"]),
        ],
        &["birch", "cedar"],
    );
    reconcile(&store, &registry, now).unwrap();
    let issue = || {
        let watches = store.repository_watches().unwrap();
        watches
            .into_iter()
            .find(|watch| watch.action == "list_issues")
            .unwrap()
    };
    let id = issue().id;
    store
        .set_subscription_project("direct", &id, Some("alder"))
        .unwrap();
    // Setting it takes the others away, and the pass brings none back.
    for _ in 0..2 {
        assert_eq!(issue().projects().cloned().collect::<Vec<_>>(), ["alder"]);
        assert_eq!(issue().source.as_deref(), Some("hand"));
        let report = reconcile(&store, &registry, now).unwrap();
        assert_eq!(report.unconfirmed_hand, std::slice::from_ref(&id));
        assert_eq!(report.changed, 0);
    }
}

/// The relay brings an issue or a pull request only to a pair of watches with
/// the same label, so a new watch can't start with the first name in the
/// alphabet when another one is there.
#[test]
fn a_watch_that_is_made_later_gets_the_label_of_the_others() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE trigger_subscriptions SET status='retired' WHERE action='list_pull_requests'",
            [],
        )
    });
    say(
        &registry,
        &[
            folder("birch", &["example/app"]),
            folder("cedar", &["example/app"]),
        ],
        &["birch", "cedar"],
    );
    let report = reconcile(&store, &registry, now).unwrap();
    assert_eq!((report.created, report.changed), (1, 1));
    assert_eq!(store.repository_watches().unwrap().len(), 2);
    assert_eq!(projects(&store), ["cedar", "birch"]);
}

/// The registry goes silent after the first of two repositories. That one has
/// both projects on all its watches, and the next pass does the other.
#[test]
fn a_pass_that_stops_leaves_each_repository_whole() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    store.bind_github_repo("example/zoo", "handle").unwrap();
    let both = ["example/app", "example/zoo"];
    say(&registry, &[folder("cedar", &both)], &["cedar"]);
    registry.answer("example", "zoo", RemoteResolution::Found("cedar".into()));
    assert_eq!(reconcile(&store, &registry, now).unwrap().created, 2);

    say(
        &registry,
        &[folder("birch", &both), folder("cedar", &both)],
        &["birch", "cedar"],
    );
    registry.answer("example", "zoo", RemoteResolution::Unavailable);
    let of = |repo: &str| -> BTreeSet<Vec<String>> {
        store
            .repository_watches()
            .unwrap()
            .iter()
            .filter(|watch| watch.repo == repo)
            .map(|watch| watch.projects().cloned().collect())
            .collect()
    };
    let one = || BTreeSet::from([vec!["cedar".to_owned()]]);
    let two = || BTreeSet::from([vec!["cedar".to_owned(), "birch".to_owned()]]);
    assert!(reconcile(&store, &registry, now).unwrap().stopped.is_some());
    assert_eq!((of("app"), of("zoo")), (two(), one()));

    registry.answer("example", "zoo", several(&["birch", "cedar"]));
    assert_eq!(reconcile(&store, &registry, now).unwrap().changed, 2);
    assert_eq!((of("app"), of("zoo")), (two(), two()));
}

/// Both passes look at the same folders, so a repository that the key and the
/// app watch has the same projects in both.
#[test]
fn the_apps_watch_and_the_polled_ones_decide_the_same() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    store
        .replace_github_app_repositories(
            &[AppRepository {
                id: 1,
                full_name: "Example/App".into(),
                installation_id: 42,
            }],
            &[],
            now,
        )
        .unwrap();
    let cedar = folder("cedar", &["example/app"]);
    let mut progress = Progress::default();
    for (day, listed, here) in [
        (0, vec![cedar.clone()], vec!["cedar"]),
        (
            0,
            vec![folder("birch", &["example/app"]), cedar.clone()],
            vec!["birch", "cedar"],
        ),
        (0, vec![unreadable("birch"), cedar.clone()], vec!["cedar"]),
        (0, vec![folder("birch", &[]), cedar.clone()], vec!["cedar"]),
        (
            0,
            vec![elsewhere("elm", &["example/app"]), cedar.clone()],
            vec!["cedar"],
        ),
        (1, vec![elsewhere("elm", &[]), folder("cedar", &[])], vec![]),
        (
            3,
            vec![elsewhere("elm", &[]), folder("birch", &["example/app"])],
            vec!["birch"],
        ),
        (
            4,
            vec![elsewhere("elm", &[]), folder("birch", &["example/app"])],
            vec!["birch"],
        ),
    ] {
        say(&registry, &listed, &here);
        let now = now + day * DAY;
        reconcile(&store, &registry, now).unwrap();
        reconcile_app(&store, &registry, now, &mut progress, Default::default).unwrap();
        let watch = store.github_app_watches().unwrap().remove(0);
        assert_eq!(
            watch.projects().cloned().collect::<Vec<_>>(),
            projects(&store),
            "day {day}, {here:?}"
        );
    }
    assert_eq!(projects(&store), ["birch"]);
}

/// Birch's folder has the address from before a rename. With the person's key
/// both names are polled, and a change is stored only once, by whichever watch
/// finds it first. So both watches have both projects.
#[test]
fn watches_under_the_old_and_the_new_name_have_the_projects_of_both() {
    let now = crate::now_ms();
    let (store, registry) = watched_by_cedar(now);
    store.bind_github_repo("example/shop", "handle").unwrap();
    for (at, name) in [(1, "example/shop"), (2, "example/app")] {
        store
            .replace_github_app_repositories(
                &[AppRepository {
                    id: 1,
                    full_name: name.into(),
                    installation_id: 42,
                }],
                &[],
                at,
            )
            .unwrap();
    }
    let cedar = folder("cedar", &["example/app"]);
    say(
        &registry,
        &[cedar.clone(), folder("birch", &["example/shop"])],
        &["cedar"],
    );
    registry.answer("example", "shop", RemoteResolution::Found("birch".into()));
    let report = reconcile(&store, &registry, now).unwrap();
    assert_eq!((report.created, report.changed), (2, 2));
    let of = |repo: &str| -> BTreeSet<Vec<String>> {
        store
            .repository_watches()
            .unwrap()
            .iter()
            .filter(|watch| watch.repo == repo)
            .map(|watch| watch.projects().cloned().collect::<BTreeSet<_>>())
            .map(|projects| projects.into_iter().collect())
            .collect()
    };
    let both = BTreeSet::from([vec!["birch".to_owned(), "cedar".to_owned()]]);
    assert_eq!((of("app"), of("shop")), (both.clone(), both));

    // Birch takes the new address. Nobody has the old one any more, so its
    // watches lose their projects, as after any change of an address.
    say(
        &registry,
        &[cedar, folder("birch", &["example/app"])],
        &["birch", "cedar"],
    );
    registry.answer("example", "shop", RemoteResolution::None);
    reconcile(&store, &registry, now).unwrap();
    assert_eq!(of("app").len(), 1);
    assert_eq!(of("shop"), BTreeSet::from([vec![]]));
}

/// Bots are for writing. A repository that two projects have is offered to
/// neither of their bots by itself, although both hear about it.
#[test]
fn a_bot_is_still_offered_only_what_one_project_has() {
    let registry = Registry::empty();
    say(
        &registry,
        &[
            folder("birch", &["example/app", "example/own"]),
            folder("cedar", &["example/app"]),
        ],
        &["birch", "cedar"],
    );
    let among = ["example/app", "example/own"]
        .map(str::to_owned)
        .into_iter()
        .collect();
    let offered = repositories_of(
        &registry.enumerate().unwrap(),
        &["birch".to_owned()].into(),
        &among,
    );
    assert_eq!(offered, Some(["example/own".to_owned()].into()));
}
