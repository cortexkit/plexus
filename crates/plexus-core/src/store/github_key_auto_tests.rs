use super::*;
use crate::repository_ownership::{
    reconcile, OwnershipReport, RemoteResolution, RepositoryRegistry,
};
use crate::test_scratch::Scratch;
use cortexkit_project_identity::EnumerateReply;
use serde_json::json;

const ISSUES: &str = "conn-github";
const PRS: &str = "conn-github-prs";
const RELEASES: &str = "conn-github-releases";
const COMMENTS: &str = "conn-github-comments";
const CI: &str = crate::poller::GITHUB_ACTIONS_CONNECTION;

fn open(db: &Scratch) -> PlexusStore {
    let store = PlexusStore::open(&plexus_store_descriptor(db.path().to_string_lossy())).unwrap();
    for source in [
        include_str!("../../../../catalog/github.jsonc"),
        include_str!("../../../../catalog/github_actions.jsonc"),
    ] {
        let source = subc_jsonc::jsonc_to_json(source).unwrap();
        let manifest =
            crate::manifest::ingest_value(serde_json::from_str(&source).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    }
    store
}

fn key(incarnation: &str, record_version: u64) -> GithubKey {
    GithubKey {
        incarnation: incarnation.into(),
        record_version,
    }
}

fn apply(store: &PlexusStore, key: &GithubKey) -> KeyApplied {
    store
        .apply_github_key(key)
        .unwrap()
        .map_err(|refusal| refusal.message)
        .unwrap()
}

/// What discovery does: replace the open schema of every MCP action.
fn pin(store: &PlexusStore) {
    let schema = json!({"type":"object","properties":{
        "owner":{"type":"string"},"repo":{"type":"string"},"since":{"type":"string"},
        "orderBy":{"type":"string"},"direction":{"type":"string"},"perPage":{"type":"integer"},
        "page":{"type":"integer"},"after":{"type":"string"},"sort":{"type":"string"},
        "state":{"type":"string"}},"required":["owner","repo"]});
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE catalog_actions SET schema_json=?1, schema_hash='pinned'
             WHERE connection_id IN (SELECT connection_id FROM connections WHERE app_key='github')",
            [schema.to_string()],
        )
    });
}

fn set_up(db: &Scratch) -> PlexusStore {
    let store = open(db);
    apply(&store, &key("inc", 1));
    pin(&store);
    store
}

fn status(store: &PlexusStore, id: &str) -> Option<String> {
    store.connection(OWNER, id).unwrap().map(|row| row.status)
}

/// One project whose folder has the `origin` in `remote`, or none.
#[derive(Default)]
struct Registry {
    remote: Option<(&'static str, &'static str)>,
    listed: bool,
    /// The project has no folder on this computer.
    folder_elsewhere: bool,
    /// Its repositories that only another computer has a checkout of. An older
    /// registry doesn't say.
    shared: Option<&'static [&'static str]>,
}

impl RepositoryRegistry for Registry {
    fn resolve_remote(&self, owner: &str, repo: &str) -> RemoteResolution {
        if self.remote == Some((owner, repo)) {
            RemoteResolution::Found("project".into())
        } else {
            RemoteResolution::None
        }
    }
    fn enumerate(&self) -> Option<EnumerateReply> {
        let remotes = self
            .remote
            .map(|(owner, repo)| json!({"name":"origin","owner":owner,"repo":repo,"owned":true}));
        let mut projects = json!([]);
        if self.listed {
            projects = json!([{"projectId":"project","name":"test","roots":["/test"],
                "implicit":false,"refKind":"local","rootRecords":[{"root":"/test",
                "identity":"unbound","approval":{"state":"unapproved"},
                "remotes":remotes.into_iter().collect::<Vec<_>>()}]}]);
            if self.folder_elsewhere {
                projects[0]["roots"] = json!([]);
                projects[0]["rootRecords"] = json!([]);
            }
            if let Some(shared) = self.shared {
                projects[0]["sharedRepositories"] = json!(shared);
            }
        }
        Some(
            serde_json::from_value(
                json!({"projects":projects,"workspaces":[],"generation":0,"incarnation":"t"}),
            )
            .unwrap(),
        )
    }
}

fn owned(owner: &'static str, repo: &'static str) -> Registry {
    Registry {
        remote: Some((owner, repo)),
        listed: true,
        ..Default::default()
    }
}

fn pass(store: &PlexusStore, registry: &Registry) -> OwnershipReport {
    reconcile(store, registry, now_ms()).unwrap()
}

/// `(action, repository, project, reads who changed an item)` of every watch
/// still in use.
fn watches(store: &PlexusStore) -> Vec<(String, String, Option<String>, bool)> {
    let mut found: Vec<_> = store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .into_iter()
        .filter(|watch| watch.status != "retired")
        .map(|watch| {
            let repo = watch.fixed_args["repo"].as_str().unwrap().to_owned();
            (
                watch.action,
                repo,
                watch.project_id,
                watch.actor_source.is_some(),
            )
        })
        .collect();
    found.sort();
    found
}

fn watch(action: &str, repo: &str, reads_actor: bool) -> (String, String, Option<String>, bool) {
    (
        action.into(),
        repo.into(),
        Some("project".into()),
        reads_actor,
    )
}

#[test]
fn the_plan_is_the_reviewed_one() {
    let reviewed: GithubWatchPlan = serde_json::from_str(include_str!(
        "../../tests/fixtures/github-key-watch/plan.json"
    ))
    .unwrap();
    assert_eq!(plan(), reviewed);
}

#[test]
fn an_owned_repository_is_watched_on_the_key_alone_once_schemas_are_pinned() {
    let db = Scratch::database("github-key-owned");
    let store = open(&db);
    let registry = owned("owner", "repo");

    // Without a key or a bot nothing is watched.
    let report = pass(&store, &registry);
    assert_eq!(report.unbound_owned_remotes, ["owner/repo"]);
    apply(&store, &key("inc", 1));
    pass(&store, &registry);
    assert_eq!(
        watches(&store),
        [watch("list_workflow_runs", "repo", false)],
        "an unpinned MCP action waits; the reviewed REST schemas don't need discovery"
    );

    pin(&store);
    assert_eq!(pass(&store, &registry).created, 3);
    let all = [
        watch("get_latest_release", "repo", false),
        watch("list_issues", "repo", true),
        watch("list_pull_requests", "repo", true),
        watch("list_workflow_runs", "repo", false),
    ];
    assert_eq!(watches(&store), all);
    let report = pass(&store, &registry);
    assert_eq!((report.created, report.changed), (0, 0));
    assert_eq!(watches(&store), all);
}

#[test]
fn only_what_the_remaining_connections_cover_is_watched() {
    let registry = owned("owner", "repo");
    let release = watch("get_latest_release", "repo", false);
    let issues = watch("list_issues", "repo", true);
    let ci = watch("list_workflow_runs", "repo", false);
    let prs = watch("list_pull_requests", "repo", true);
    for (removed, expected) in [
        (ISSUES, vec![release.clone(), prs.clone(), ci.clone()]),
        (CI, vec![release.clone(), issues.clone(), prs.clone()]),
        (RELEASES, vec![issues, prs.clone(), ci.clone()]),
        // Only the reads that say who changed an issue are gone.
        (
            COMMENTS,
            vec![
                release.clone(),
                watch("list_issues", "repo", false),
                prs,
                ci.clone(),
            ],
        ),
    ] {
        let db = Scratch::database("github-key-partial");
        let store = set_up(&db);
        assert!(store.revoke_connection(OWNER, removed).unwrap());
        pass(&store, &registry);
        assert_eq!(watches(&store), expected, "without {removed}");

        // The computer still qualifies for the watching role.
        let authority = store.github_watch_authority(now_ms()).unwrap();
        assert!(!authority.missing_connection, "without {removed}");
        assert!(authority.missing_grants.is_empty(), "without {removed}");
    }

    let db = Scratch::database("github-key-ci-only");
    let store = set_up(&db);
    for id in [ISSUES, PRS, RELEASES] {
        store.revoke_connection(OWNER, id).unwrap();
    }
    pass(&store, &registry);
    assert_eq!(watches(&store), [ci]);
    // It also ends without an issue watch beside it.
    pass(&store, &owned("owner", "renamed"));
    assert_eq!(
        watches(&store),
        [watch("list_workflow_runs", "renamed", false)]
    );
}

/// The consent is asked again in the transaction that inserts the watch.
#[test]
fn a_key_that_leaves_while_a_watch_is_prepared_makes_none() {
    let db = Scratch::database("github-key-race");
    let store = set_up(&db);
    let consent = store
        .automatic_watch_consent("owner", "repo", &[ISSUES, PRS])
        .unwrap()
        .unwrap();
    assert_eq!(consent, WatchConsent::Key);
    store.revoke_connection(OWNER, ISSUES).unwrap();
    store
        .create_repository_watches("owner", "repo", &"project".into(), consent, now_ms())
        .unwrap();
    assert_eq!(watches(&store), [watch("list_pull_requests", "repo", true)]);
    store.remove_github_key().unwrap();
    assert_eq!(
        store
            .create_key_ci_watch("owner", "repo", &"project".into(), now_ms())
            .unwrap(),
        0
    );
}

#[test]
fn a_watch_ends_when_the_folders_origin_changes_or_the_project_is_removed() {
    for (after, expected) in [
        (owned("owner", "renamed"), "renamed"),
        (
            Registry {
                remote: None,
                listed: true,
                ..Default::default()
            },
            "",
        ),
        (Registry::default(), ""),
    ] {
        let db = Scratch::database("github-key-origin");
        let store = set_up(&db);
        pass(&store, &owned("owner", "repo"));
        assert_eq!(watches(&store).len(), 4);
        pass(&store, &after);
        let left = watches(&store);
        assert!(
            left.iter()
                .all(|(_, repo, project, _)| repo == expected
                    && project.as_deref() == Some("project")),
            "{left:?}"
        );
        assert_eq!(left.len(), if expected.is_empty() { 0 } else { 4 });
        // The folder's repository can come back.
        pass(&store, &owned("owner", "repo"));
        assert_eq!(watches(&store).len(), 4);
    }
}

/// With several computers, one watches GitHub for all of them, also for a
/// project whose folder it doesn't have.
#[test]
fn a_repository_that_only_another_computer_has_is_watched_until_the_project_loses_it() {
    let db = Scratch::database("github-key-elsewhere");
    let store = set_up(&db);
    let elsewhere = |shared| Registry {
        listed: true,
        folder_elsewhere: true,
        shared,
        ..Default::default()
    };
    let all = [
        watch("get_latest_release", "repo", false),
        watch("list_issues", "repo", true),
        watch("list_pull_requests", "repo", true),
        watch("list_workflow_runs", "repo", false),
    ];
    assert_eq!(pass(&store, &elsewhere(None)).created, 0);
    assert_eq!(pass(&store, &elsewhere(Some(&["owner/repo"]))).created, 4);
    assert_eq!(watches(&store), all);
    // The project also gets a folder on this computer, with another repository.
    // The watches of the first one stay.
    pass(
        &store,
        &Registry {
            shared: Some(&["owner/repo"]),
            ..owned("owner", "here")
        },
    );
    assert_eq!(watches(&store).len(), 8);
    pass(&store, &elsewhere(Some(&["owner/repo"])));
    assert_eq!(watches(&store), all);

    // A registry that doesn't say which repositories others have ends nothing.
    pass(&store, &elsewhere(None));
    assert_eq!(watches(&store), all);

    // The other computer is off, and this one waits for a new list of what it
    // has, for example after the hub moved. For a while nobody reports it.
    const DAY: i64 = 86_400_000;
    let subscriptions = || store.list_subscriptions(OWNER, None, None).unwrap();
    let before = subscriptions();
    let start = now_ms();
    let look = |days: i64, registry: &Registry| {
        reconcile(&store, registry, start + days * DAY).unwrap();
    };
    let gone = elsewhere(Some(&[]));
    look(0, &gone);
    look(2, &gone);
    assert_eq!(subscriptions(), before, "the same watches, where they were");
    // The project itself can be missing from such a list as well.
    look(2, &Registry::default());
    assert_eq!(subscriptions(), before);
    look(2, &elsewhere(Some(&["owner/repo"])));
    // It was reported again, so the days count anew.
    look(4, &gone);
    look(6, &gone);
    assert_eq!(subscriptions(), before);
    look(7, &gone);
    assert!(watches(&store).is_empty());
    let places: i64 = store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM watched_repository_places WHERE repository='owner/repo'",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(places, 0);
}

/// Whichever computer watches GitHub ends what no project needs any more, also
/// when another one made it that may be gone for good.
#[test]
fn a_watch_that_another_computer_made_ends_here_too() {
    let maker_db = Scratch::database("github-key-maker");
    let maker = set_up(&maker_db);
    pass(&maker, &owned("owner", "repo"));
    let records: Vec<(String, String)> = maker.sql_for_test(|conn| {
        conn.prepare("SELECT key, body FROM fleet_watch_subscription_records ORDER BY key")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    });
    assert_eq!(records.len(), 4);

    let db = Scratch::database("github-key-made-elsewhere");
    let store = set_up(&db);
    let mut revision = 0;
    let mut observe = |key: &str, body: &str| {
        revision += 1;
        store.observe_fleet_watch(key, revision, body).unwrap();
    };
    for (key, body) in &records {
        observe(key, body);
    }
    // A program from before this member was shared writes a record without it,
    // and a later one may add what this one doesn't know.
    let (key, body) = &records[0];
    let mut other: Value = serde_json::from_str(body).unwrap();
    let mark = other.as_object_mut().unwrap().remove("made_for_key");
    assert_eq!(mark, Some(json!(true)));
    other["added_later"] = json!({"unknown": true});
    observe(key, &other.to_string());
    assert_eq!(watches(&store).len(), 4);

    pass(&store, &owned("owner", "repo"));
    assert_eq!(watches(&store).len(), 4, "nothing is made twice");
    pass(&store, &owned("owner", "renamed"));
    let left = watches(&store);
    assert_eq!(left.len(), 4);
    assert!(left.iter().all(|(_, repo, _, _)| repo == "renamed"));
}

/// A watch somebody asked for doesn't rest on the key, so it keeps the ordinary
/// treatment: its automatic label goes and it stays.
#[test]
fn a_watch_not_made_for_the_key_survives_a_lost_owner() {
    let db = Scratch::database("github-key-hand-watch");
    let store = set_up(&db);
    store
        .subscribe_with_cursor_state(
            OWNER,
            ISSUES,
            "list_issues",
            300,
            &json!({}),
            &json!({"owner":"owner","repo":"repo"}),
        )
        .unwrap()
        .unwrap();
    pass(&store, &owned("owner", "repo"));
    pass(
        &store,
        &Registry {
            remote: None,
            listed: true,
            ..Default::default()
        },
    );
    let left = watches(&store);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0], ("list_issues".into(), "repo".into(), None, false));
}

/// Watches are shared between the person's computers. One that doesn't hold the
/// role must not end them for the one that does.
#[test]
fn a_standby_computer_leaves_shared_watches_to_the_one_that_polls() {
    let db = Scratch::database("github-key-standby");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO fleet_watch_seen(key,revision,body)
             SELECT key,'1',body FROM fleet_watch_subscription_records
             WHERE body->>'action'='list_issues'",
            [],
        )
    });
    store.remove_github_key().unwrap();
    store.end_github_key_watches(false).unwrap();
    assert_eq!(watches(&store), [watch("list_issues", "repo", true)]);
    store.end_github_key_watches(true).unwrap();
    assert_eq!(watches(&store), []);
}

/// Somebody can make a connection with the same id after the person deleted
/// ours. It is theirs: neither the key nor its removal touches it.
#[test]
fn a_connection_made_again_by_hand_is_no_longer_the_keys() {
    let db = Scratch::database("github-key-remade");
    let store = set_up(&db);
    for grant in store.list_all_grants(OWNER).unwrap() {
        if grant.connection_id == PRS {
            store.revoke_grant(OWNER, &grant.grant_id).unwrap();
        }
    }
    store.delete_connection(OWNER, PRS, true).unwrap();
    assert_eq!(status(&store, PRS), None);
    let by_hand = GithubWatchPlan {
        connections: plan()
            .connections
            .into_iter()
            .filter(|spec| spec.connection_id == PRS)
            .collect(),
        ..plan()
    };
    let checked = store.preview_github_watch_plan(&by_hand).unwrap().unwrap();
    store
        .apply_github_watch_plan(&by_hand, &checked)
        .unwrap()
        .unwrap();
    pin(&store);
    store
        .subscribe_with_cursor_state(
            OWNER,
            PRS,
            "list_pull_requests",
            300,
            &json!({}),
            &json!({"owner":"owner","repo":"repo"}),
        )
        .unwrap()
        .unwrap();

    let revoked = store.remove_github_key().unwrap();
    assert_eq!(revoked.len(), 5);
    store.end_github_key_watches(true).unwrap();
    assert_eq!(status(&store, PRS).as_deref(), Some("active"));
    assert_eq!(watches(&store).len(), 1);
    apply(&store, &key("second", 1));
    assert_eq!(status(&store, PRS).as_deref(), Some("active"));
    assert_eq!(status(&store, ISSUES).as_deref(), Some("active"));
    // The operator's command still installs no labels.
    assert!(store.connection_labels(OWNER, PRS).unwrap().is_empty());
}

/// Polls that an older key was refused are due at once with a new one, and a
/// repository it couldn't read is tried again.
#[test]
fn a_replaced_key_is_tried_on_every_watch_at_once() {
    let db = Scratch::database("github-key-replaced");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    let now = now_ms();
    for watch in store.list_subscriptions(OWNER, None, None).unwrap() {
        store
            .record_poll_attempt(OWNER, &watch.subscription_id, now)
            .unwrap();
        store
            .record_vendor_failure(OWNER, &watch.subscription_id)
            .unwrap();
        if watch.action == "list_issues" {
            store
                .suspend(
                    OWNER,
                    &watch.subscription_id,
                    CIRCUIT_BREAKER_SUSPENSION_REASON,
                )
                .unwrap();
        }
    }
    store
        .record_repo_id_resolution("owner/repo", None, now)
        .unwrap();
    // A lookup that failed without an answer from GitHub says nothing about the
    // key, so the failing watches still count as work.
    assert!(store.unreadable_repositories().unwrap().is_empty());
    assert_eq!(
        store.active_subscription_schedule().unwrap(),
        Some((3, 300))
    );
    store.record_repo_refused("Owner/Repo", now).unwrap();
    assert_eq!(store.unreadable_repositories().unwrap(), ["owner/repo"]);
    assert_eq!(store.active_subscription_schedule().unwrap(), None);
    store.github_key_needs_attention().unwrap();
    assert_eq!(status(&store, ISSUES).as_deref(), Some("auth_required"));

    // The same key again changes nothing about them.
    assert_eq!(apply(&store, &key("inc", 1)).usable.len(), 6);
    assert_eq!(store.due_subscriptions(OWNER, now).unwrap().len(), 0);

    let applied = apply(&store, &key("inc", 2));
    assert!(applied.renewed);
    assert_eq!(store.due_subscriptions(OWNER, now).unwrap().len(), 4);
    assert!(store.unreadable_repositories().unwrap().is_empty());
    assert_eq!(
        store.active_subscription_schedule().unwrap(),
        Some((4, 300)),
        "a release watch is slow, but it doesn't slow the stall alarm down"
    );
}

/// The person's removal is remembered by the operation itself, before anything
/// else looks at the connections.
#[test]
fn a_removal_is_journaled_with_the_removal() {
    let db = Scratch::database("github-key-journal");
    let store = set_up(&db);
    store.revoke_connection(OWNER, PRS).unwrap();
    let journal =
        std::fs::read_to_string(db.path().with_file_name(crate::label_journal::NAME)).unwrap();
    assert!(journal.contains("lg_github-key:inc:conn-github-prs"));
    assert!(!journal.contains("conn-github-comments"));
}

/// Catches a connection that a new key brings back and that the hourly cleanup
/// (`end_github_key_watches`) revokes again, because it takes the old key, stored
/// while the clock was a day ahead, for the newest one.
#[test]
fn the_newest_key_counts_after_an_older_one_from_the_future() {
    let db = Scratch::database("github-key-clock");
    let store = set_up(&db);
    store.revoke_connection(OWNER, PRS).unwrap();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE github_key_setups SET handled_at_ms=handled_at_ms+86400000",
            [],
        )
    });
    apply(&store, &key("second", 1));
    assert_eq!(status(&store, PRS).as_deref(), Some("active"));
    store.end_github_key_watches(true).unwrap();
    assert_eq!(status(&store, PRS).as_deref(), Some("active"));
}

/// An outage, or a key without the permission for pull requests, stops a watch
/// although the repository itself can be read. That gets another look too.
#[test]
fn a_watch_that_failed_too_often_is_named_and_looked_at_every_hour() {
    const HOUR: i64 = 3_600_000;
    let db = Scratch::database("github-key-failed-reads");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    let now = now_ms();
    store
        .record_repo_id_resolution("owner/repo", Some(7), now)
        .unwrap();
    let prs = store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .into_iter()
        .find(|watch| watch.action == "list_pull_requests")
        .unwrap()
        .subscription_id;
    let fail = |at: i64| {
        store.record_poll_attempt(OWNER, &prs, at).unwrap();
        store.record_vendor_failure(OWNER, &prs).unwrap();
    };
    let named = || store.failing_watches().unwrap();
    for _ in 0..3 {
        fail(now);
        assert!(named().is_empty());
    }
    let expected = [("list_pull_requests".to_owned(), "owner/repo".to_owned())];
    fail(now);
    assert_eq!(named(), expected);
    fail(now);
    store
        .suspend(OWNER, &prs, CIRCUIT_BREAKER_SUSPENSION_REASON)
        .unwrap();
    assert_eq!(named(), expected);
    // The others go on, and only they say whether the scheduler works.
    assert_eq!(
        store.active_subscription_schedule().unwrap(),
        Some((3, 300))
    );

    let watch = || store.subscription(OWNER, &prs).unwrap().unwrap();
    store.retry_stopped_watches(now + HOUR - 1).unwrap();
    assert_eq!(watch().status, "suspended");
    store.retry_stopped_watches(now + HOUR).unwrap();
    let again = watch();
    assert_eq!(again.status, "active");
    assert_eq!(again.last_polled_at_ms, None, "due at once");
    assert_eq!(again.consecutive_vendor_failures, 4, "for a single read");
    assert_eq!(named(), expected, "until it works");
    assert_eq!(
        store.active_subscription_schedule().unwrap(),
        Some((3, 300))
    );

    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE trigger_subscriptions SET consecutive_vendor_failures=0",
            [],
        )
    });
    assert!(named().is_empty());
}

/// Catches watches that stay stopped a day longer, because they failed while the
/// clock was a day ahead.
#[test]
fn a_watch_that_failed_in_the_future_gets_another_look_at_once() {
    let ahead = now_ms() + 86_400_000;
    for refused in [false, true] {
        let db = Scratch::database("github-key-failed-ahead");
        let store = set_up(&db);
        pass(&store, &owned("owner", "repo"));
        let issues = store
            .list_subscriptions(OWNER, Some(ISSUES), None)
            .unwrap()
            .pop()
            .unwrap()
            .subscription_id;
        store.record_poll_attempt(OWNER, &issues, ahead).unwrap();
        store
            .suspend(OWNER, &issues, CIRCUIT_BREAKER_SUSPENSION_REASON)
            .unwrap();
        if refused {
            store
                .record_repo_id_resolution("owner/repo", None, ahead)
                .unwrap();
            store.record_repo_refused("owner/repo", ahead).unwrap();
        }
        store.retry_stopped_watches(now_ms()).unwrap();
        let watch = store.subscription(OWNER, &issues).unwrap().unwrap();
        assert_eq!(watch.status, "active", "refused: {refused}");
    }
}

/// One more look is for the key's own watches that GitHub's refusals stopped,
/// an hour after the last one.
#[test]
fn only_the_keys_refused_watches_get_another_try_and_only_after_an_hour() {
    const HOUR: i64 = 3_600_000;
    let db = Scratch::database("github-key-refused-again");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    // Another reason, and a connection somebody made by hand.
    store
        .insert_connection(OWNER, "by-hand", "github", "active", &json!({}))
        .unwrap();
    let ids: Vec<_> = store
        .list_subscriptions(OWNER, None, None)
        .unwrap()
        .into_iter()
        .map(|watch| (watch.action, watch.subscription_id))
        .collect();
    let id = |action: &str| &ids.iter().find(|(name, _)| name == action).unwrap().1;
    for (action, reason) in [
        ("list_issues", CIRCUIT_BREAKER_SUSPENSION_REASON),
        ("list_pull_requests", "operator_paused"),
        ("list_workflow_runs", CIRCUIT_BREAKER_SUSPENSION_REASON),
        ("get_latest_release", CIRCUIT_BREAKER_SUSPENSION_REASON),
    ] {
        store.suspend(OWNER, id(action), reason).unwrap();
    }
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO trigger_subscriptions (subscription_id,principal,connection_id,action,
                cadence_s,cursor_kind,cursor_state,fixed_args,schema_hash,status,suspended_reason,
                created_at_ms,consecutive_vendor_failures)
             SELECT 'a-hand-made',principal,'by-hand',action,cadence_s,cursor_kind,cursor_state,
                fixed_args,schema_hash,status,suspended_reason,created_at_ms,5
             FROM trigger_subscriptions WHERE subscription_id=?1",
            [id("list_issues")],
        )
    });
    let now = now_ms();
    store
        .record_repo_id_resolution("owner/repo", None, now)
        .unwrap();
    store.record_repo_refused("owner/repo", now).unwrap();

    let active = || {
        let all = store.list_subscriptions(OWNER, None, None).unwrap();
        all.into_iter()
            .filter(|watch| watch.status == "active")
            .map(|watch| (watch.subscription_id, watch.consecutive_vendor_failures))
            .collect::<Vec<_>>()
    };
    store.retry_stopped_watches(now + HOUR - 1).unwrap();
    assert_eq!(active(), []);
    store.retry_stopped_watches(now + HOUR).unwrap();
    assert_eq!(active(), [(id("list_issues").clone(), 4)]);
    // Without an answer, the next look is still an hour away.
    store
        .suspend(OWNER, id("list_issues"), CIRCUIT_BREAKER_SUSPENSION_REASON)
        .unwrap();
    store.retry_stopped_watches(now + 2 * HOUR - 1).unwrap();
    assert_eq!(active(), []);

    // A webhook that names the repository says nothing about the key.
    store.sql_for_test(|conn| {
        event_outbox::record_repo_id_resolution_on_conn(conn, "owner/repo", Some(7), now)
    });
    assert_eq!(active(), []);
    // An answer to the key does, for all the watches that waited for it.
    store
        .record_repo_id_resolution("owner/repo", Some(7), now)
        .unwrap();
    let mut resumed = active();
    resumed.sort();
    let mut expected = vec![
        (id("list_issues").clone(), 0),
        (id("list_workflow_runs").clone(), 0),
        (id("get_latest_release").clone(), 0),
    ];
    expected.sort();
    assert_eq!(resumed, expected);
}

/// Releases are watched like issues, only more slowly, and also for a bot's
/// repository. A watch that is there already gets no second one.
#[test]
fn a_release_watch_is_slow_and_made_once() {
    let db = Scratch::database("github-key-release");
    let store = set_up(&db);
    let by_hand = store
        .subscribe_with_cursor_state(
            OWNER,
            RELEASES,
            "get_latest_release",
            300,
            &json!({}),
            &json!({"owner":"Owner","repo":"By-Hand"}),
        )
        .unwrap()
        .unwrap();
    pass(&store, &owned("owner", "by-hand"));
    let releases = || {
        let mut all = store.list_subscriptions(OWNER, None, None).unwrap();
        all.retain(|watch| watch.action == "get_latest_release" && watch.status == "active");
        all
    };
    assert_eq!(releases().len(), 1);
    assert_eq!(releases()[0].subscription_id, by_hand.subscription_id);

    pass(&store, &owned("owner", "repo"));
    let made = releases()
        .into_iter()
        .find(|watch| watch.fixed_args["repo"] == "repo")
        .unwrap();
    assert_eq!(made.cadence_s, 1800);
    assert_eq!(made.cursor_kind, "scalar_diff");
    assert_eq!(made.project_id.as_deref(), Some("project"));

    // The name passed to another repository: a new watch replaces the old one.
    store
        .suspend(OWNER, &made.subscription_id, "repository_identity_changed")
        .unwrap();
    pass(&store, &owned("owner", "repo"));
    let old = store
        .subscription(OWNER, &made.subscription_id)
        .unwrap()
        .unwrap();
    assert_eq!(old.status, "retired");
    assert_eq!(releases().len(), 2);
}

/// Only the "GitHub Actions" connection can read the number that every
/// announced event carries.
#[test]
fn a_new_repository_is_named_when_its_number_cant_be_read() {
    let db = Scratch::database("github-key-no-number");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    assert!(store.repositories_without_number().unwrap().is_empty());
    store.revoke_connection(OWNER, CI).unwrap();
    assert_eq!(store.repositories_without_number().unwrap(), ["owner/repo"]);
    store.end_github_key_watches(true).unwrap();
    assert_eq!(
        store.active_subscription_schedule().unwrap(),
        None,
        "nothing the scheduler could do"
    );
    // One whose number was read before goes on.
    store
        .record_repo_id_resolution("owner/repo", Some(7), now_ms())
        .unwrap();
    assert!(store.repositories_without_number().unwrap().is_empty());
    assert_eq!(
        store.active_subscription_schedule().unwrap(),
        Some((3, 300))
    );
}

/// The person took the permissions away before the connection. A key that is
/// stored anew brings both back, and leaves alone what they had narrowed on a
/// connection that stayed.
#[test]
fn a_key_stored_anew_sets_up_what_is_missing() {
    let db = Scratch::database("github-key-anew");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    let grants = || {
        let mut found: Vec<_> = store
            .list_all_grants(OWNER)
            .unwrap()
            .into_iter()
            .filter(|grant| grant.revoked_at_ms.is_none())
            .map(|grant| {
                (
                    grant.connection_id,
                    grant.authority_kind,
                    grant.action_selectors,
                )
            })
            .collect();
        found.sort();
        found
    };
    let before = grants();
    let revoke = |connection: &str, kind: &str| {
        for grant in store.list_all_grants(OWNER).unwrap() {
            if grant.connection_id == connection && grant.authority_kind == kind {
                store.revoke_grant(OWNER, &grant.grant_id).unwrap();
            }
        }
    };
    revoke(PRS, "poll");
    store.revoke_connection(OWNER, PRS).unwrap();
    revoke(ISSUES, "invoke");
    let removed = store
        .list_subscriptions(OWNER, Some(PRS), None)
        .unwrap()
        .pop()
        .unwrap();

    apply(&store, &key("inc", 2));
    assert_eq!(status(&store, PRS).as_deref(), Some("revoked"));

    // This computer was off while the key was removed and stored again.
    let applied = apply(&store, &key("second", 1));
    assert!(applied.usable.contains(&PRS.to_owned()));
    assert_eq!(status(&store, PRS).as_deref(), Some("active"));
    let expected: Vec<_> = before
        .into_iter()
        .filter(|(connection, kind, _)| (&**connection, &**kind) != (ISSUES, "invoke"))
        .collect();
    assert_eq!(grants(), expected);
    // What happened in between isn't news.
    let old = store
        .subscription(OWNER, &removed.subscription_id)
        .unwrap()
        .unwrap();
    assert_eq!(old.status, "retired");
    pass(&store, &owned("owner", "repo"));
    let anew = store.list_subscriptions(OWNER, Some(PRS), None).unwrap();
    let anew = anew.iter().find(|watch| watch.status == "active").unwrap();
    assert_ne!(anew.subscription_id, removed.subscription_id);
    assert!(anew.cursor_state["watermark_ms"].as_i64().unwrap() >= removed.created_at_ms);

    // The new key has a removal of its own.
    store.revoke_connection(OWNER, PRS).unwrap();
    apply(&store, &key("second", 2));
    assert_eq!(status(&store, PRS).as_deref(), Some("revoked"));
}

/// One project whose folder is listed, as `root` describes it.
struct Folder {
    root: Value,
}

impl RepositoryRegistry for Folder {
    fn resolve_remote(&self, _: &str, _: &str) -> RemoteResolution {
        RemoteResolution::None
    }
    fn enumerate(&self) -> Option<EnumerateReply> {
        let mut root = json!({"root":"/test","identity":"bound","remotes":[],
            "approval":{"state":"unapproved"}});
        for (name, value) in self.root.as_object().unwrap() {
            root[name] = value.clone();
        }
        let reply = json!({"projects":[{"projectId":"project","name":"test","roots":["/test"],
            "implicit":false,"refKind":"local","rootRecords":[root]}],
            "workspaces":[],"generation":0,"incarnation":"t"});
        Some(serde_json::from_value(reply).unwrap())
    }
}

/// The folder is on a disk that is off when the hourly pass runs. Agents and
/// Projects finds no repository in it, but still lists it.
#[test]
fn a_folder_that_cant_be_read_ends_and_relabels_nothing() {
    let db = Scratch::database("github-key-disk-off");
    let store = set_up(&db);
    pass(&store, &owned("owner", "repo"));
    let watches = || store.list_subscriptions(OWNER, None, None).unwrap();
    let before = watches();
    for root in [
        json!({"identity":"unverifiable"}),
        json!({"remotesError":"timeout"}),
    ] {
        reconcile(&store, &Folder { root: root.clone() }, now_ms()).unwrap();
        assert_eq!(watches(), before, "{root}");
    }
    // A folder that was read and has no such `origin` ends them.
    let read = Folder { root: json!({}) };
    reconcile(&store, &read, now_ms()).unwrap();
    assert!(watches().iter().all(|watch| watch.status == "retired"));
}

/// Two projects with a folder of the same repository have all its watches
/// together, also the one for builds.
#[test]
fn a_repository_of_two_projects_is_watched_for_both() {
    struct Both;
    impl RepositoryRegistry for Both {
        fn resolve_remote(&self, _: &str, _: &str) -> RemoteResolution {
            RemoteResolution::Several(["cedar".to_owned(), "birch".to_owned()].into())
        }
        fn enumerate(&self) -> Option<EnumerateReply> {
            let project = |id: &str| {
                json!({"projectId":id,"name":id,"roots":[format!("/{id}")],"implicit":false,
                    "refKind":"local","rootRecords":[{"root":format!("/{id}"),"identity":"bound",
                    "approval":{"state":"unapproved"},
                    "remotes":[{"name":"origin","owner":"Owner","repo":"repo","owned":true}]}]})
            };
            let reply = json!({"projects":[project("cedar"),project("birch")],"workspaces":[],
                "generation":0,"incarnation":"t"});
            Some(serde_json::from_value(reply).unwrap())
        }
    }
    let db = Scratch::database("github-key-two-projects");
    let store = set_up(&db);
    assert_eq!(
        reconcile(&store, &Both, now_ms()).unwrap().created,
        4,
        "issues, pull requests, releases and builds"
    );
    for watch in store.list_subscriptions(OWNER, None, None).unwrap() {
        assert_eq!(
            watch.project_id.as_deref(),
            Some("birch"),
            "{}",
            watch.action
        );
        assert_eq!(watch.other_projects, ["cedar"], "{}", watch.action);
    }
    let report = reconcile(&store, &Both, now_ms()).unwrap();
    assert_eq!((report.created, report.changed), (0, 0));
}

/// Nobody is asked before the connections are made again, so a lost database must
/// not lift what the person had forbidden for them.
#[test]
fn a_new_store_keeps_what_was_forbidden_and_leaves_out_what_was_removed() {
    use crate::storage::target_rules::{
        NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    };

    let forbidden = |store: &PlexusStore| -> Vec<String> {
        store.sql_for_test(|conn| {
            conn.prepare(
                "SELECT connection_id || ' ' || action_selector || ' ' || effect FROM policies
                 WHERE effect<>'allow'
                 UNION ALL SELECT connection_id || ' ' || action || ' deny' FROM target_rules
                 WHERE effect='deny' AND revoked_at_ms IS NULL ORDER BY 1",
            )?
            .query_map([], |row| row.get(0))?
            .collect()
        })
    };
    let db = Scratch::database("github-key-new-store");
    let store = set_up(&db);
    let policy = |id: &str, effect: &str| {
        store
            .set_policy(OWNER, id, "list_issues", effect, None)
            .unwrap();
    };
    policy(ISSUES, "block");
    // The person's last word on this one is that it's allowed.
    policy(COMMENTS, "block");
    policy(COMMENTS, "allow");
    let deny = NewTargetRule {
        holder: RuleHolder::AnyLocal,
        action: "search_issues".into(),
        target: RuleTarget::Action,
        effect: RuleEffect::Deny,
        made_by: RuleOrigin::App,
    };
    store.add_target_rule(OWNER, ISSUES, &deny).unwrap();
    store.revoke_connection(OWNER, RELEASES).unwrap();
    let expected = [
        format!("{ISSUES} list_issues block"),
        format!("{ISSUES} search_issues deny"),
    ];
    assert_eq!(forbidden(&store), expected);
    drop(store);

    // The second time, the restrictions come from the journal lines that the first
    // new store wrote.
    for _ in 0..2 {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", db.path().display()));
        }
        let store = set_up(&db);
        assert_eq!(status(&store, ISSUES).as_deref(), Some("active"));
        assert_eq!(status(&store, RELEASES), None);
        assert_eq!(forbidden(&store), expected);
        drop(store);
        let journal = db.with_file_name(crate::restriction_journal::NAME);
        let before = std::fs::read(&journal).unwrap();
        assert_eq!(forbidden(&open(&db)), expected, "after a restart");
        assert_eq!(std::fs::read(&journal).unwrap(), before);
    }
}
