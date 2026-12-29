use super::event_outbox::{EventLookupOutcome, EventReader};
use super::relay::{changes_app_repositories, CommitOutcome, DropReason, Event, Hello};
use super::*;
use crate::event_body_schema::tests::assert_valid;
use serde_json::json;

const RECEIVED: &str = "2030-10-08T09:00:00.000Z";
const REPO: i64 = 7;

fn store() -> PlexusStore {
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    hello(&store, 1, 1, 0);
    store
}

fn hello(store: &PlexusStore, oldest: u64, next: u64, acked: u64) {
    store
        .relay_hello(
            "github",
            &Hello {
                v: 1,
                source: "github".into(),
                stream_id: "stream".into(),
                next_seq: next,
                oldest_seq: oldest,
                last_acked_seq: acked,
            },
        )
        .unwrap();
}

fn listed(id: i64, name: &str) -> AppRepository {
    AppRepository {
        id,
        full_name: name.into(),
        installation_id: 42,
    }
}

fn ended(login: &str) -> EndedInstallation {
    EndedInstallation {
        installation_id: 42,
        account_login: login.into(),
        reason: Some(AppDisconnection::AdminLeft),
        ended_at_ms: 10,
    }
}

fn check_coverage(
    store: &PlexusStore,
    name: &str,
) -> Result<Vec<Option<String>>, repository_coverage::Unwatched> {
    store.github_watching().unwrap().check(name, None, false)
}

#[test]
fn the_next_list_without_ended_accounts_replaces_them() {
    use repository_coverage::Unwatched;
    let store = store();
    store
        .replace_github_app_repositories(&[], &[ended("Org")], 11)
        .unwrap();
    assert_eq!(
        check_coverage(&store, "org/repo"),
        Err(Unwatched::AccountDisconnected {
            account: "Org".into(),
            reason: Some(AppDisconnection::AdminLeft),
        })
    );
    store.replace_github_app_repositories(&[], &[], 12).unwrap();
    assert_eq!(
        check_coverage(&store, "org/repo"),
        Err(Unwatched::NotChosen)
    );
}

#[test]
fn a_held_account_is_named_until_the_relay_no_longer_does_or_it_is_connected_here() {
    use repository_coverage::Unwatched;
    let store = store();
    let held = [HeldInstallation {
        installation_id: 42,
        account_login: "Org".into(),
    }];
    let replace = |listed: &[AppRepository], held: &[HeldInstallation], now| {
        store
            .replace_github_app_list(listed, &[ended("Org")], held, now)
            .unwrap();
    };
    let changes = store.subscribe_connections_overview();
    // The person tried to connect it again after his own connection had ended.
    replace(&[], &held, 11);
    assert!(changes.has_changed().unwrap());
    for name in ["org/repo", "org/another"] {
        assert_eq!(
            check_coverage(&store, name),
            Err(Unwatched::HeldElsewhere {
                account: "Org".into(),
            })
        );
    }
    assert_eq!(
        check_coverage(&store, "other/repo"),
        Err(Unwatched::NotChosen)
    );
    replace(&[], &[], 12);
    assert!(matches!(
        check_coverage(&store, "org/repo"),
        Err(Unwatched::AccountDisconnected { .. })
    ));
    replace(&[listed(REPO, "org/repo")], &held, 13);
    assert_eq!(
        check_coverage(&store, "org/another"),
        Err(Unwatched::NotChosen)
    );
    replace(&[], &held, 14);
    store.clear_github_app().unwrap();
    replace(&[], &[], 15);
    assert!(!matches!(
        check_coverage(&store, "org/repo"),
        Err(Unwatched::HeldElsewhere { .. })
    ));
}

#[test]
fn a_reconnected_account_is_not_ended_even_if_the_relay_still_reports_it() {
    use repository_coverage::Unwatched;
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "New-Org/repo")], &[], 9)
        .unwrap();
    let ended = [ended("Old-Org")];
    store
        .replace_github_app_repositories(&[], &ended, 11)
        .unwrap();
    assert!(matches!(
        check_coverage(&store, "new-org/another"),
        Err(Unwatched::AccountDisconnected { .. })
    ));
    let mut reconnected = listed(REPO, "NEW-ORG/repo");
    reconnected.installation_id = 43;
    store
        .replace_github_app_repositories(&[reconnected], &ended, 12)
        .unwrap();
    assert_eq!(
        check_coverage(&store, "new-org/another"),
        Err(Unwatched::NotChosen)
    );
    assert_eq!(
        check_coverage(&store, "new-org/repo"),
        Err(Unwatched::NotYet)
    );
    assert_eq!(
        check_coverage(&store, "old-org/repo"),
        Err(Unwatched::NotChosen)
    );
}

#[test]
fn an_ended_installation_uses_the_owner_in_the_previous_repository_list() {
    use repository_coverage::Unwatched;
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "New-Org/repo")], &[], 9)
        .unwrap();
    store
        .replace_github_app_repositories(&[], &[ended("Old-Org")], 11)
        .unwrap();
    assert_eq!(
        check_coverage(&store, "new-org/repo"),
        Err(Unwatched::AccountDisconnected {
            account: "New-Org".into(),
            reason: Some(AppDisconnection::AdminLeft),
        })
    );
    assert_eq!(
        check_coverage(&store, "old-org/repo"),
        Err(Unwatched::NotChosen)
    );
}

#[test]
fn another_reading_of_an_ended_installation_keeps_the_newer_owner() {
    use repository_coverage::Unwatched;
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "New-Org/repo")], &[], 9)
        .unwrap();
    let mut ended = ended("Old-Org");
    store
        .replace_github_app_repositories(&[], std::slice::from_ref(&ended), 11)
        .unwrap();
    ended.reason = Some(AppDisconnection::Moved);
    ended.ended_at_ms = 12;
    store
        .replace_github_app_repositories(&[], &[ended], 13)
        .unwrap();
    assert_eq!(
        check_coverage(&store, "new-org/repo"),
        Err(Unwatched::AccountDisconnected {
            account: "New-Org".into(),
            reason: Some(AppDisconnection::Moved),
        })
    );
    let overview = serde_json::to_value(store.connections_overview(13, false).unwrap()).unwrap();
    assert_eq!(
        overview["github_app"]["ended"],
        json!([{"account":"New-Org","reason":"moved","ended_at_ms":12}])
    );
}

#[test]
fn an_ended_installation_matches_a_transferred_repository_but_not_its_former_owners_other_repos() {
    use repository_coverage::Unwatched;
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "Alice/repo")], &[], 8)
        .unwrap();
    store
        .replace_github_app_repositories(&[listed(REPO, "Acme/repo")], &[], 9)
        .unwrap();
    let ended = [ended("Acme")];
    store
        .replace_github_app_repositories(&[], &ended, 11)
        .unwrap();
    store
        .replace_github_app_repositories(&[], &ended, 12)
        .unwrap();
    assert_eq!(
        check_coverage(&store, "alice/repo"),
        Err(Unwatched::AccountDisconnected {
            account: "Acme".into(),
            reason: Some(AppDisconnection::AdminLeft),
        })
    );
    assert_eq!(
        check_coverage(&store, "alice/another"),
        Err(Unwatched::NotChosen)
    );
    assert_eq!(
        check_coverage(&store, "elsewhere/repo"),
        Err(Unwatched::NotChosen)
    );
    assert_eq!(
        store.github_watching().unwrap().current_name("alice/repo"),
        None
    );
}

#[test]
fn clearing_the_github_app_also_clears_ended_accounts() {
    use repository_coverage::Unwatched;
    let store = store();
    store
        .replace_github_app_repositories(&[], &[ended("Org")], 11)
        .unwrap();
    store.clear_github_app().unwrap();
    assert!(store.inner.with_read(read_ended).unwrap().is_empty());
    assert_eq!(check_coverage(&store, "org/repo"), Err(Unwatched::NoSignIn));
}

/// A store where the app may see `org/repo`, which belongs to a project.
fn watching() -> PlexusStore {
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo")], &[], 1)
        .unwrap();
    assert_eq!(
        store
            .create_github_app_watch("org/repo", "project", 2)
            .unwrap(),
        1
    );
    store
}

fn event(seq: u64, name: &str, action: &str, mut body: Value) -> Event {
    body["repository"] = json!({"id": REPO, "full_name": "org/repo"});
    body["sender"] = json!({"login": "octocat"});
    serde_json::from_value(json!({
        "seq": seq, "delivery_id": format!("delivery-{seq}"), "event": name, "action": action,
        "installation_id": 42, "received_at": RECEIVED, "stub": null, "body": body
    }))
    .unwrap()
}

fn issue_event(seq: u64, number: i64) -> Event {
    event(
        seq,
        "issues",
        "edited",
        json!({"issue": {"number": number, "title": "An issue", "state": "open",
            "user": {"login": "octocat"}, "html_url": "https://github.com/org/repo/issues/1",
            "created_at": "2030-10-07T09:00:00Z", "updated_at": "2030-10-08T08:59:00Z"}}),
    )
}

fn pull(number: i64) -> Value {
    json!({"number": number, "title": "A change", "state": "open", "draft": false,
        "user": {"login": "octocat"}, "html_url": "https://github.com/org/repo/pull/9",
        "head": {"ref": "topic", "sha": "abc"}, "base": {"ref": "main"},
        "created_at": "2030-10-07T09:00:00Z", "updated_at": "2030-10-08T08:59:00Z"})
}

fn comment_on_pull(seq: u64) -> Event {
    event(
        seq,
        "issue_comment",
        "created",
        json!({
            "issue": {"number": 12, "title": "A change", "state": "open", "draft": true,
                "user": {"login": "author"}, "labels": [{"name": "bug"}],
                "html_url": "https://github.com/org/repo/issues/12",
                "created_at": "2030-10-07T09:00:00Z", "updated_at": "2030-10-08T08:58:00Z",
                "closed_at": null,
                "pull_request": {"html_url": "https://github.com/org/repo/pull/12",
                    "merged_at": null}},
            "comment": {"html_url": "https://github.com/org/repo/pull/12#issuecomment-1",
                "user": {"login": "octocat"}, "body": "Looks good.\nMore text",
                "created_at": "2030-10-08T08:58:00Z", "updated_at": "2030-10-08T08:58:00Z"}
        }),
    )
}

fn commit(store: &PlexusStore, event: &Event) -> CommitOutcome {
    store
        .commit_relay_event_with_outcome("github", "stream", event)
        .unwrap()
}

fn sql(store: &PlexusStore, statement: &str) {
    store
        .inner
        .with_conn(|conn| conn.execute_batch(statement))
        .unwrap();
}

fn number(store: &PlexusStore, query: &str) -> i64 {
    store
        .inner
        .with_read(|conn| conn.query_row(query, [], |row| row.get(0)))
        .unwrap()
}

/// Polled watches of `org/repo` on connections that work.
fn poll(store: &PlexusStore) {
    for (connection, app, action) in [
        ("conn-github", "github", "list_issues"),
        ("conn-github-prs", "github", "list_pull_requests"),
        (
            "conn-github-actions",
            "github_actions",
            "list_workflow_runs",
        ),
        ("conn-github-releases", "github", "get_latest_release"),
    ] {
        store
            .insert_connection("direct", connection, app, "active", &json!({}))
            .unwrap();
        store
            .inner
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,
                        cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args,project_id,project_source)
                     VALUES (?1,'direct',?2,?1,300,'scalar_diff','hash','active',0,
                        '{\"owner\":\"org\",\"repo\":\"repo\"}','polled','hand')",
                    (action, connection),
                )
            })
            .unwrap();
    }
}

/// A flow's watch of one pull request of `org/repo`, which wasn't one of the
/// person's repositories when the flow made it.
fn outside_watch(store: &PlexusStore, number: i64) {
    store
        .insert_connection("direct", "conn-outside", "github", "active", &json!({}))
        .unwrap();
    sql(
        store,
        &format!(
            "INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,
                cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args,
                last_polled_at_ms,outside_github_watch)
             VALUES ('outside','direct','conn-outside','list_pull_requests',900,'sorted_head',
                'hash','active',0,'{{\"owner\":\"org\",\"repo\":\"repo\"}}',5,1);
             INSERT INTO github_outside_watches(flow_id,agent_id,repository,kind,number,
                expires_at_ms,subscription_id,created_at_ms,last_public_check_at_ms,
                last_public_attempt_at_ms,repo_id)
             VALUES ('flow','agent','org/repo','pull_request',{number},9999999999999,'outside',
                1,1,1,{REPO});"
        ),
    );
}

/// A delivery that the relay passed on without its content.
fn stub(seq: u64, stub: &str, name: &str, action: &str) -> Event {
    serde_json::from_value(json!({
        "seq": seq, "delivery_id": format!("delivery-{seq}"), "event": name, "action": action,
        "installation_id": 42, "received_at": RECEIVED, "stub": stub,
        "body": {"repository": {"id": REPO, "full_name": "org/repo"}, "item": null}
    }))
    .unwrap()
}

/// The connection and the project of every stored event, in order.
fn stored(store: &PlexusStore) -> Vec<(String, String, String)> {
    store
        .inner
        .with_read(|conn| {
            conn.prepare(
                "SELECT o.event_name,e.connection_id,o.project FROM event_outbox o
                 JOIN trigger_events e ON e.event_id=o.event_id ORDER BY e.rowid",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
        })
        .unwrap()
}

fn body(store: &PlexusStore, name: &str) -> Value {
    let text: String = store
        .inner
        .with_read(|conn| {
            conn.query_row(
                "SELECT envelope_v2 FROM event_outbox WHERE event_name=?1 ORDER BY rowid DESC LIMIT 1",
                [name],
                |row| row.get(0),
            )
        })
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn every_kind() -> Vec<(Event, &'static [&'static str])> {
    let run = json!({"id": 501, "run_attempt": 1, "status": "completed", "conclusion": "success",
        "name": "CI", "head_branch": "main", "updated_at": "2030-10-08T08:57:00Z"});
    let job = json!({"id": 601, "run_id": 501, "run_attempt": 1, "status": "completed",
        "conclusion": "failure", "name": "test", "completed_at": "2030-10-08T08:56:00Z"});
    let review = json!({"id": 701, "state": "approved", "user": {"login": "octocat"},
        "html_url": "https://github.com/org/repo/pull/9#pullrequestreview-701",
        "submitted_at": "2030-10-08T08:59:00Z", "body": "Fine"});
    vec![
        (issue_event(1, 1), &["github_issue_changed"]),
        (
            event(
                2,
                "pull_request",
                "opened",
                json!({"pull_request": pull(2)}),
            ),
            &["github_pr_changed"],
        ),
        (
            event(
                3,
                "pull_request",
                "dequeued",
                json!({"pull_request": pull(3), "reason": "CI_FAILURE"}),
            ),
            &["github_pr_dequeued"],
        ),
        (
            event(
                4,
                "pull_request_review",
                "submitted",
                json!({"pull_request": pull(4), "review": review}),
            ),
            &["github_pr_changed", "github_pr_review_submitted"],
        ),
        (
            event(5, "workflow_run", "completed", json!({"workflow_run": run})),
            &["github_ci_run_completed"],
        ),
        (
            event(6, "workflow_job", "completed", json!({"workflow_job": job})),
            &["github_ci_job_failed"],
        ),
        (
            event(
                7,
                "release",
                "published",
                json!({"release": {"id": 801, "tag_name": "v1", "name": "v1",
                    "html_url": "https://github.com/org/repo/releases/tag/v1",
                    "published_at": "2030-10-08T08:55:00Z"}}),
            ),
            &["github_release_published"],
        ),
        (comment_on_pull(8), &["github_pr_changed"]),
    ]
}

#[test]
fn every_kind_of_event_arrives_on_the_apps_watch() {
    let store = watching();
    let mut expected = Vec::new();
    for (event, names) in every_kind() {
        assert_eq!(commit(&store, &event), CommitOutcome::Stored, "{names:?}");
        expected.extend(names.iter().map(|name| {
            (
                (*name).to_owned(),
                CONNECTION.to_owned(),
                "project".to_owned(),
            )
        }));
    }
    assert_eq!(stored(&store), expected);
    assert_eq!(
        number(
            &store,
            "SELECT count(*) FROM trigger_events WHERE principal='direct' AND subscription_id='github-app:7'"
        ),
        expected.len() as i64
    );
    assert!(body(&store, "github_issue_changed")
        .get("earlier_changes_may_be_missing")
        .is_none());
}

#[test]
fn a_repository_without_a_watch_is_not_heard() {
    let store = store();
    let dropped = CommitOutcome::Dropped(DropReason::UnwatchedRepository);
    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo")], &[], 1)
        .unwrap();
    // The app may see it, but it belongs to no project.
    assert_eq!(commit(&store, &issue_event(1, 1)), dropped);
    assert_eq!(commit(&store, &comment_on_pull(2)), dropped);
    assert_eq!(stored(&store), []);
}

/// Right after a takeover, "no watch" can mean "not matched yet". Then nothing
/// may be decided about the event, because the relay forgets it afterwards.
#[test]
fn an_event_without_a_watch_is_left_open_until_the_watches_are_current() {
    let commit_when = |store: &PlexusStore, event: &Event, current: bool| {
        store
            .commit_relay_event_or_leave_open("github", "stream", event, current)
            .unwrap()
    };
    let position = |store: &PlexusStore| store.relay_cursor("github").unwrap().unwrap();
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo")], &[], 1)
        .unwrap();
    // The number says that this is another repository than the one known by
    // this name, which is the only thing the first event would write.
    sql(
        &store,
        "INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms) VALUES ('org/repo',3,1)",
    );
    poll(&store);
    let known = "SELECT repo_id FROM github_repo_id_cache WHERE repo='org/repo'";
    assert_eq!(commit_when(&store, &issue_event(1, 1), false), None);
    assert_eq!(position(&store).committed_seq, 0);
    assert_eq!(number(&store, known), 3);
    assert_eq!(
        number(
            &store,
            "SELECT coalesce(sum(value),0) FROM event_outbox_counters"
        ),
        0,
        "it isn't counted as dropped"
    );

    store
        .create_github_app_watch("org/repo", "project", 2)
        .unwrap();
    // An event that has a watch doesn't wait for the others.
    assert_eq!(
        commit_when(&store, &issue_event(1, 1), false),
        Some(CommitOutcome::Stored)
    );
    assert_eq!(position(&store).committed_seq, 1);
    assert_eq!(stored(&store).len(), 1);

    store.clear_github_app().unwrap();
    sql(&store, "UPDATE trigger_subscriptions SET status='retired'");
    assert_eq!(commit_when(&store, &issue_event(2, 2), false), None);
    assert_eq!(
        commit_when(&store, &issue_event(2, 2), true),
        Some(CommitOutcome::Dropped(DropReason::UnwatchedRepository))
    );
    assert_eq!(position(&store).committed_seq, 2);
}

/// An event without its content, or a comment on a pull request that a flow
/// follows, says something to the project as well. Neither may be decided while
/// the project isn't known.
#[test]
fn a_stub_or_a_followed_comment_without_a_watch_is_left_open_too() {
    let commit_when = |store: &PlexusStore, event: &Event, current: bool| {
        store
            .commit_relay_event_or_leave_open("github", "stream", event, current)
            .unwrap()
    };
    let unmatched = || {
        let store = store();
        store
            .replace_github_app_repositories(&[listed(REPO, "org/repo")], &[], 1)
            .unwrap();
        outside_watch(&store, 12);
        store
    };
    let matched = |store: &PlexusStore| {
        store
            .create_github_app_watch("org/repo", "project", 2)
            .unwrap();
    };
    let position = |store: &PlexusStore| {
        let cursor = store.relay_cursor("github").unwrap().unwrap();
        cursor.committed_seq
    };

    for kind in ["oversized", "rate_limited"] {
        let store = unmatched();
        let lost = stub(1, kind, "issues", "opened");
        assert_eq!(commit_when(&store, &lost, false), None, "{kind}");
        assert_eq!(position(&store), 0);
        matched(&store);
        assert_eq!(
            commit_when(&store, &lost, false),
            Some(CommitOutcome::CursorOnly)
        );
        assert!(
            store.github_app_watches().unwrap()[0]
                .gap_since_ms
                .is_some(),
            "{kind}"
        );
        // It says nothing that anybody would hear of.
        let store = unmatched();
        let quiet = stub(1, kind, "workflow_run", "requested");
        assert!(commit_when(&store, &quiet, false).is_some());
    }

    let store = unmatched();
    let comment = comment_on_pull(1);
    let polled_at = "SELECT last_polled_at_ms FROM trigger_subscriptions";
    assert_eq!(commit_when(&store, &comment, false), None);
    assert_eq!(position(&store), 0);
    assert_eq!(number(&store, polled_at), 5);
    matched(&store);
    assert_eq!(
        commit_when(&store, &comment, false),
        Some(CommitOutcome::Stored)
    );
    assert_eq!(stored(&store)[0].2, "project");

    // No project has it. Only the flow's watch reads the pull request.
    let store = unmatched();
    assert_eq!(
        commit_when(&store, &comment, true),
        Some(CommitOutcome::Dropped(DropReason::PrCommentReread))
    );
}

/// A Fonso's bot can be installed where the person never connected the app, so
/// its deliveries don't rest on the app's watch.
#[test]
fn a_bots_own_deliveries_do_not_use_the_apps_watch() {
    let store = watching();
    store
        .insert_connection("direct", "bot", "github_rest", "active", &json!({}))
        .unwrap();
    store
        .put_github_handle(&github_store::GithubHandle {
            app_handle_id: "handle".into(),
            agent_id: "agent".into(),
            app_id: 1,
            installation_id: None,
            credential_reference: "github_app:test".into(),
            credential_generation: 1,
            status: "enabled".into(),
            proven_at: None,
            connection_principal: "direct".into(),
            connection_id: "bot".into(),
        })
        .unwrap();
    store.bind_github_repo("org/repo", "handle").unwrap();
    let hello = Hello {
        v: 1,
        source: relay::GITHUB_APPS_SOURCE.into(),
        stream_id: "apps".into(),
        next_seq: 1,
        oldest_seq: 1,
        last_acked_seq: 0,
    };
    store
        .relay_hello(relay::GITHUB_APPS_SOURCE, &hello)
        .unwrap();
    let from_app = issue_event(1, 1);
    let event = Event {
        seq: 1,
        delivery_id: from_app.delivery_id,
        event: from_app.event,
        action: from_app.action,
        installation_id: Some(42),
        received_at: from_app.received_at,
        stub: None,
        body: from_app.body,
    };
    assert_eq!(
        store
            .commit_app_relay_event("apps", &event, Some(1), &Default::default())
            .unwrap(),
        CommitOutcome::Dropped(DropReason::UnwatchedRepository)
    );
}

#[test]
fn a_polled_watch_goes_first() {
    let store = watching();
    poll(&store);
    for (event, names) in every_kind() {
        let outcome = commit(&store, &event);
        if event.event == "issue_comment" {
            // The polled watch reads the pull request again, with its branches.
            assert_eq!(outcome, CommitOutcome::Dropped(DropReason::PrCommentReread));
        } else {
            assert_eq!(outcome, CommitOutcome::Stored, "{names:?}");
        }
    }
    let stored = stored(&store);
    assert_eq!(stored.len(), 8);
    assert!(
        stored
            .iter()
            .all(|(_, connection, project)| connection != CONNECTION && project == "polled"),
        "{stored:?}"
    );
}

#[test]
fn the_app_steps_in_while_the_polled_watch_cannot() {
    for pause in [
        "UPDATE trigger_subscriptions SET status='suspended',
            suspended_reason='circuit_breaker_vendor_failures' WHERE action='list_issues'",
        "UPDATE connections SET status='auth_required'",
    ] {
        let store = watching();
        poll(&store);
        sql(&store, pause);
        assert_eq!(commit(&store, &issue_event(1, 1)), CommitOutcome::Stored);
        assert_eq!(
            stored(&store),
            [(
                "github_issue_changed".into(),
                CONNECTION.into(),
                "project".into()
            )],
            "{pause}"
        );
    }
}

/// The same change can come twice, when a key arrives later or goes away. Its
/// key is the same, so it is announced once, whichever copy was first.
#[test]
fn one_change_is_announced_once_in_either_order() {
    for app_first in [true, false] {
        let store = watching();
        poll(&store);
        let on = |on: bool| {
            let status = if on { "active" } else { "auth_required" };
            sql(&store, &format!("UPDATE connections SET status='{status}'"));
        };
        on(!app_first);
        commit(&store, &issue_event(1, 1));
        on(app_first);
        commit(&store, &issue_event(2, 1));
        assert_eq!(
            number(
                &store,
                "SELECT count(DISTINCT connection_id) FROM trigger_events"
            ),
            2
        );
        let announced = stored(&store);
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].1 == CONNECTION, app_first);
    }
}

/// A key that arrives later polls runs that the app already brought. That is no
/// sign that the relay loses events, but a run it never brought is.
#[test]
fn polling_what_the_app_brought_is_no_missed_event() {
    let store = watching();
    let (run, _) = every_kind().swap_remove(4);
    commit(&store, &Event { seq: 1, ..run });
    poll(&store);
    let headers = EventHeaders {
        repo: "org/repo".into(),
        project: Some("polled".into()),
        ..Default::default()
    };
    let mut missed = Vec::new();
    for id in [501, 502] {
        let payload = json!({"id": id, "run_attempt": 1, "conclusion": "success"});
        let key = crate::event_key::derive_event_key(
            crate::event_key::GITHUB_CI_RUN_COMPLETED,
            &json!({"repo_id": REPO, "run_id": id, "run_attempt": 1, "conclusion": "success"}),
        )
        .unwrap();
        let vendor = format!("run:{id}:1");
        let polled = KeyedPollEventInput {
            event: PollEventInput {
                vendor_event_id: &vendor,
                payload: &payload,
                observed_at_ms: 9,
                item_kind: Some("ci_run"),
                activity_at_ms: Some(id),
                actor: &ActorAttribution::NotEnriched,
            },
            identity: Some(KeyedEventIdentity {
                event_key: &key,
                event_name: crate::event_key::GITHUB_CI_RUN_COMPLETED,
                repo_id: REPO,
                change: None,
                headers: &headers,
            }),
            delivery_id: None,
            envelope_context: Default::default(),
        };
        store
            .commit_keyed_poll_success_observing_relay(
                "direct",
                "conn-github-actions",
                "list_workflow_runs",
                &json!({}),
                &[polled],
                9,
                &[],
                Some(&mut missed),
            )
            .unwrap();
    }
    assert_eq!(missed, [502]);
    assert_eq!(stored(&store).len(), 2, "each run is announced once");
}

/// Removing the key's connection must not take back a notice that the app's
/// own copy of the event still backs.
#[test]
fn deleting_the_polled_connection_leaves_the_apps_copy_announced() {
    let store = watching();
    poll(&store);
    commit(&store, &issue_event(1, 1));
    sql(&store, "UPDATE connections SET status='auth_required'");
    commit(&store, &issue_event(2, 1));
    store
        .delete_connection("direct", "conn-github", true)
        .unwrap();
    assert_eq!(stored(&store).len(), 1);
    assert_eq!(stored(&store)[0].1, CONNECTION);
}

#[test]
fn a_comment_on_a_pull_request_describes_it_from_the_event() {
    let store = watching();
    assert_eq!(commit(&store, &comment_on_pull(1)), CommitOutcome::Stored);
    let v2 = body(&store, "github_pr_changed");
    assert_valid("github_pr_changed", 2, "a comment's event", &v2);
    for (field, value) in [
        ("action", json!("created")),
        ("number", json!(12)),
        ("title", json!("A change")),
        ("state", json!("open")),
        ("draft", json!(true)),
        ("author", json!("author")),
        ("url", json!("https://github.com/org/repo/pull/12")),
        ("actor_logins", json!(["octocat"])),
        ("comment_author", json!("octocat")),
        ("comment_excerpt", json!("Looks good.")),
        (
            "comment_url",
            json!("https://github.com/org/repo/pull/12#issuecomment-1"),
        ),
        ("head_ref", json!(null)),
        ("base_ref", json!(null)),
    ] {
        assert_eq!(v2[field], value, "{field}");
    }
    let event = store.drain_event_outbox(1).unwrap().remove(0);
    assert_eq!(event.headers.pr.as_deref(), Some("12"));
    let v1: Value = serde_json::from_str(&event.body).unwrap();
    assert_valid("github_pr_changed", 1, "a comment's event", &v1);
    assert_eq!(v1["labels"], json!([{"name": "bug"}]));
    assert_eq!(v1["merged_at"], json!(null));
}

/// A watch of single pull requests reads only those, and it tells a flow and
/// not the project. So the project gets the app's own notice of the comment.
#[test]
fn a_watch_of_single_pull_requests_does_not_take_a_comment_from_the_project() {
    let polled_soon = |store: &PlexusStore| {
        number(
            store,
            "SELECT last_polled_at_ms IS NULL FROM trigger_subscriptions
             WHERE subscription_id='outside'",
        ) == 1
    };
    for (followed, reread) in [(7, false), (12, true)] {
        let store = watching();
        outside_watch(&store, followed);
        assert_eq!(commit(&store, &comment_on_pull(1)), CommitOutcome::Stored);
        assert_eq!(
            stored(&store),
            [(
                "github_pr_changed".into(),
                CONNECTION.into(),
                "project".into()
            )]
        );
        assert_eq!(polled_soon(&store), reread, "follows {followed}");
    }

    // A poll of the whole repository still brings the comment by itself.
    let whole = watching();
    poll(&whole);
    outside_watch(&whole, 12);
    assert_eq!(
        commit(&whole, &comment_on_pull(1)),
        CommitOutcome::Dropped(DropReason::PrCommentReread)
    );

    // Without the app there is no project to tell.
    for (followed, reason) in [
        (7, DropReason::UnwatchedRepository),
        (12, DropReason::PrCommentReread),
    ] {
        let store = store();
        outside_watch(&store, followed);
        assert_eq!(
            commit(&store, &comment_on_pull(1)),
            CommitOutcome::Dropped(reason)
        );
    }
}

/// The flow's poll can read a change before the event of it arrives. There is
/// one notice for both, so it has to name the project already.
#[test]
fn a_change_that_a_flows_watch_reads_first_names_the_project_that_watches_everything() {
    for (polled, project) in [(false, "project"), (true, "polled")] {
        let store = watching();
        if polled {
            poll(&store);
            // Somebody watches the same without a project.
            sql(
                &store,
                "INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,
                    cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args)
                 SELECT 'a-first',principal,connection_id,action,cadence_s,cursor_kind,schema_hash,
                    status,created_at_ms,fixed_args
                 FROM trigger_subscriptions WHERE action='list_pull_requests'",
            );
        }
        outside_watch(&store, 12);
        sql(
            &store,
            &format!(
                "UPDATE github_outside_watches SET last_public_check_at_ms={}",
                now_ms()
            ),
        );
        store
            .insert_grant(&GrantInput {
                grant_id: "basal".into(),
                principal: "direct".into(),
                connection_id: "conn-outside".into(),
                grantee_principal: "reserved:basal".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["list_pull_requests".into()],
                authority_kind: "poll".into(),
                expires_at: None,
            })
            .unwrap();
        let updated = "2030-10-08T08:58:00Z";
        let mut pull = pull(12);
        pull["updated_at"] = json!(updated);
        let key = crate::event_key::derive_event_key(
            crate::event_key::GITHUB_PR_CHANGED,
            &json!({"repo_id": REPO, "number": 12, "updated_at": updated}),
        )
        .unwrap();
        // The flow's watch still has an old project label. It doesn't count.
        let headers = EventHeaders {
            repo: "org/repo".into(),
            project: Some("old".into()),
            ..Default::default()
        };
        let read = KeyedPollEventInput {
            event: PollEventInput {
                vendor_event_id: "12",
                payload: &pull,
                observed_at_ms: 9,
                item_kind: Some("pull_request"),
                activity_at_ms: crate::poller::iso8601::parse_to_millis(updated),
                actor: &ActorAttribution::NotEnriched,
            },
            identity: Some(KeyedEventIdentity {
                event_key: &key,
                event_name: crate::event_key::GITHUB_PR_CHANGED,
                repo_id: REPO,
                change: None,
                headers: &headers,
            }),
            delivery_id: None,
            envelope_context: Default::default(),
        };
        store
            .commit_keyed_poll_success(
                "direct",
                "conn-outside",
                "outside",
                &json!({}),
                &[read],
                9,
                &[],
            )
            .unwrap();
        let expected = [(
            "github_pr_changed".to_owned(),
            "conn-outside".to_owned(),
            project.to_owned(),
        )];
        assert_eq!(stored(&store), expected);
        commit(&store, &comment_on_pull(1));
        assert_eq!(stored(&store), expected, "there is one notice");
    }
}

#[test]
fn a_delivery_without_its_content_is_a_gap_where_nobody_polls() {
    for kind in ["oversized", "rate_limited"] {
        let store = watching();
        assert_eq!(
            commit(&store, &stub(1, kind, "issues", "edited")),
            CommitOutcome::CursorOnly
        );
        commit(&store, &stub(2, kind, "workflow_run", "completed"));
        assert_eq!(stored(&store), [], "what it said is unknown");
        assert_eq!(
            number(
                &store,
                "SELECT count(*) FROM trigger_events WHERE kind='gap' AND connection_id='github-app'"
            ),
            1
        );
        commit(&store, &issue_event(3, 1));
        assert_eq!(
            body(&store, "github_issue_changed")["earlier_changes_may_be_missing"],
            true,
            "{kind}"
        );
        commit(&store, &issue_event(4, 2));
        assert!(body(&store, "github_issue_changed")
            .get("earlier_changes_may_be_missing")
            .is_none());
    }

    // These would have been no notice with their content either.
    let store = watching();
    for (seq, name, action) in [
        (1, "workflow_job", "queued"),
        (2, "release", "created"),
        (3, "check_run", "completed"),
        (4, "installation_repositories", "added"),
    ] {
        commit(&store, &stub(seq, "rate_limited", name, action));
    }
    assert_eq!(store.github_app_watches().unwrap()[0].gap_since_ms, None);

    let polled = watching();
    poll(&polled);
    commit(&polled, &stub(1, "oversized", "issues", "edited"));
    assert_eq!(polled.github_app_watches().unwrap()[0].gap_since_ms, None);
}

/// The relay names the kind of an event whose content it left out. Only a poll
/// that reads this kind brings it back.
#[test]
fn a_lost_event_is_a_gap_unless_its_own_kind_is_polled() {
    for (name, action, poll_of_it) in [
        ("issues", "opened", "list_issues"),
        ("issue_comment", "created", "list_issues"),
        ("issue_comment", "created", "list_pull_requests"),
        ("pull_request", "opened", "list_pull_requests"),
        ("workflow_run", "completed", "list_workflow_runs"),
        ("workflow_job", "completed", "list_workflow_runs"),
        ("release", "published", "get_latest_release"),
    ] {
        let store = watching();
        poll(&store);
        sql(
            &store,
            &format!(
                "UPDATE trigger_subscriptions SET status='suspended',
                    suspended_reason='circuit_breaker_vendor_failures' WHERE action='{poll_of_it}'"
            ),
        );
        commit(&store, &stub(1, "rate_limited", name, action));
        assert_eq!(
            number(
                &store,
                "SELECT count(*) FROM trigger_events WHERE kind='gap' AND connection_id='github-app'"
            ),
            1,
            "{name} without {poll_of_it}"
        );
        for (seq, told) in [(2, true), (3, false)] {
            commit(&store, &issue_event(seq, seq as i64));
            let said = body(&store, "github_issue_changed")
                .get("earlier_changes_may_be_missing")
                .is_some();
            assert_eq!(said, told, "{name} without {poll_of_it}, event {seq}");
        }

        // The other polls don't matter, as long as its own one works.
        let store = watching();
        poll(&store);
        sql(
            &store,
            &format!(
                "UPDATE trigger_subscriptions SET status='suspended',
                    suspended_reason='circuit_breaker_vendor_failures'
                 WHERE action<>'{poll_of_it}' AND '{name}'<>'issue_comment'"
            ),
        );
        commit(&store, &stub(1, "rate_limited", name, action));
        assert_eq!(
            store.github_app_watches().unwrap()[0].gap_since_ms,
            None,
            "{name} with {poll_of_it}"
        );
    }

    // No poll says that a pull request left the merge queue or was reviewed.
    for (name, action) in [
        ("pull_request", "dequeued"),
        ("pull_request_review", "submitted"),
        ("pull_request_review_comment", "created"),
    ] {
        let store = watching();
        poll(&store);
        commit(&store, &stub(1, "oversized", name, action));
        assert!(
            store.github_app_watches().unwrap()[0]
                .gap_since_ms
                .is_some(),
            "{name}"
        );
    }
}

/// When the relay can't say what it lost, only a repository whose issues and
/// pull requests are both polled catches up by itself.
#[test]
fn a_repository_that_is_polled_in_part_keeps_its_gap() {
    let lost = |store: &PlexusStore| {
        commit(store, &issue_event(1, 1));
        hello(store, 5, 6, 4);
        store.github_app_watches().unwrap()[0]
            .gap_since_ms
            .is_some()
    };
    let store = watching();
    poll(&store);
    assert!(!lost(&store));

    for paused in ["list_issues", "list_pull_requests"] {
        let store = watching();
        poll(&store);
        sql(
            &store,
            &format!(
                "UPDATE trigger_subscriptions SET status='suspended',
                    suspended_reason='circuit_breaker_vendor_failures' WHERE action='{paused}'"
            ),
        );
        assert!(lost(&store), "{paused}");
        commit(&store, &issue_event(5, 2));
        assert_eq!(
            body(&store, "github_issue_changed")["earlier_changes_may_be_missing"],
            true,
            "{paused}"
        );
    }

    let single = watching();
    poll(&single);
    sql(
        &single,
        "DELETE FROM trigger_subscriptions WHERE action='list_pull_requests'",
    );
    outside_watch(&single, 7);
    assert!(lost(&single), "it reads one pull request only");
}

#[test]
fn a_gap_is_said_once_with_the_next_event_that_can_say_it() {
    let store = store();
    // Whatever the relay had before the first connection was never promised.
    hello(&store, 5, 6, 4);
    store
        .replace_github_app_repositories(
            &[listed(REPO, "org/repo"), listed(8, "org/polled")],
            &[],
            1,
        )
        .unwrap();
    store
        .create_github_app_watch("org/repo", "project", 2)
        .unwrap();
    commit(&store, &issue_event(5, 1));
    assert!(body(&store, "github_issue_changed")
        .get("earlier_changes_may_be_missing")
        .is_none());

    hello(&store, 10, 11, 9);
    hello(&store, 20, 21, 19);
    let watch = store.github_app_watches().unwrap().remove(0);
    let covered = number(
        &store,
        "SELECT created_at_ms FROM trigger_events WHERE kind='event'",
    );
    assert_eq!(watch.gap_since_ms, Some(covered));
    assert_eq!(
        number(
            &store,
            "SELECT count(*) FROM trigger_events WHERE kind='gap' AND connection_id='github-app'"
        ),
        1,
        "a longer gap is still one gap"
    );

    // A notice without a second body version can't say it.
    let dequeued = event(
        20,
        "pull_request",
        "dequeued",
        json!({"pull_request": pull(3), "reason": "CI_FAILURE"}),
    );
    assert_eq!(commit(&store, &dequeued), CommitOutcome::Stored);
    commit(&store, &issue_event(21, 2));
    let told = body(&store, "github_issue_changed");
    assert_eq!(told["number"], 2);
    assert_eq!(told["earlier_changes_may_be_missing"], true);
    assert_valid("github_issue_changed", 2, "after a gap", &told);
    let recorded: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/event-envelope-v2/webhook_issue_after_a_gap.json"
    ))
    .unwrap();
    assert_eq!(told, recorded, "the recorded sample is this body");
    assert_eq!(
        number(
            &store,
            "SELECT count(*) FROM event_outbox WHERE digest_v2 IS NOT NULL"
        ),
        2
    );
    let event = store.canonical_event_by_key(told["event_key"].as_str().unwrap());
    let event = event.unwrap().unwrap();
    assert_eq!(
        event.digest_v2.unwrap(),
        crate::jcs::sha256_hex(event.envelope_v2.unwrap().as_bytes())
    );

    commit(&store, &issue_event(22, 3));
    let next = body(&store, "github_issue_changed");
    assert_eq!(next["number"], 3);
    assert!(next.get("earlier_changes_may_be_missing").is_none());
    assert_eq!(store.github_app_watches().unwrap()[0].gap_since_ms, None);
}

#[test]
fn a_first_connection_with_older_events_gone_is_no_gap() {
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo")], &[], 1)
        .unwrap();
    store
        .create_github_app_watch("org/repo", "project", 2)
        .unwrap();
    hello(&store, 5, 6, 4);
    assert_eq!(store.github_app_watches().unwrap()[0].gap_since_ms, None);
}

#[test]
fn an_overflow_marks_the_repository_it_names_or_all_that_nobody_polls() {
    let gaps = |store: &PlexusStore| -> Vec<bool> {
        store
            .github_app_watches()
            .unwrap()
            .iter()
            .map(|watch| watch.gap_since_ms.is_some())
            .collect()
    };
    let overflow = |body: Value| -> Event {
        serde_json::from_value(json!({
            "seq": 1, "delivery_id": "overflow", "event": "overflow", "action": null,
            "installation_id": 42, "received_at": RECEIVED, "stub": "overflow", "body": body
        }))
        .unwrap()
    };
    for (body, polled, expected) in [
        (json!({}), false, [true, true]),
        (json!({}), true, [true, false]),
        (
            json!({"repository": {"id": REPO, "full_name": "org/repo"}}),
            false,
            [false, true],
        ),
    ] {
        let store = watching();
        store
            .replace_github_app_repositories(
                &[listed(REPO, "org/repo"), listed(8, "org/other")],
                &[],
                3,
            )
            .unwrap();
        store
            .create_github_app_watch("org/other", "project", 3)
            .unwrap();
        if polled {
            poll(&store);
        }
        assert_eq!(commit(&store, &overflow(body)), CommitOutcome::CursorOnly);
        assert_eq!(gaps(&store), expected);
    }
}

#[test]
fn what_leaves_the_list_ends_at_once() {
    let store = watching();
    store
        .replace_github_app_repositories(
            &[listed(REPO, "org/renamed"), listed(8, "org/new")],
            &[],
            3,
        )
        .unwrap();
    assert_eq!(
        store.github_app_watches().unwrap()[0].repository,
        "org/renamed"
    );
    assert!(store
        .replace_github_app_repositories(&[listed(8, "org/new")], &[], 4)
        .unwrap());
    assert_eq!(store.github_app_watches().unwrap(), []);
    assert!(!store
        .replace_github_app_repositories(&[listed(8, "org/new")], &[], 5)
        .unwrap());

    store.note_github_app_list_error("http_502", 6).unwrap();
    let state = store.github_app_list_state().unwrap();
    assert_eq!((state.repositories, state.read_at_ms), (1, Some(5)));
    assert_eq!(state.error, Some(("http_502".into(), 6)));
    store
        .replace_github_app_repositories(&[listed(8, "org/new")], &[], 7)
        .unwrap();
    assert_eq!(store.github_app_list_state().unwrap().error, None);
}

#[test]
fn without_a_sign_in_nothing_of_the_app_is_left() {
    let store = watching();
    store.clear_github_app().unwrap();
    assert_eq!(store.github_app_watches().unwrap(), []);
    assert_eq!(
        store.github_app_list_state().unwrap(),
        AppListState::default()
    );
}

#[test]
fn the_overview_names_the_app_and_a_change_wakes_its_readers() {
    let store = store();
    let member = |store: &PlexusStore| {
        serde_json::to_value(store.connections_overview(1, false).unwrap())
            .unwrap()
            .get("github_app")
            .cloned()
    };
    let structure = || store.subscribe_connections_overview().borrow().structure;
    assert_eq!(member(&store), None);

    let before = structure();
    store.set_github_app_sign_in(Some(AppSignIn::Connected));
    store.set_github_app_sign_in(Some(AppSignIn::Connected));
    assert_eq!(structure(), before + 1);
    // The numbers would be guesses until the list was read.
    assert_eq!(member(&store), Some(json!({"status": "connected"})));

    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo"), listed(8, "org/b")], &[], 1)
        .unwrap();
    store
        .create_github_app_watch("org/repo", "project", 2)
        .unwrap();
    assert_eq!(structure(), before + 3);
    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo"), listed(8, "org/b")], &[], 3)
        .unwrap();
    assert_eq!(structure(), before + 3, "the same list is no news");
    assert_eq!(
        member(&store),
        Some(json!({"status": "connected", "repositories": 2, "watched": 1}))
    );

    store.set_github_app_sign_in(Some(AppSignIn::NeedsSignIn));
    assert_eq!(member(&store).unwrap()["status"], "needs_sign_in");
}

/// The other computers get the event through the hub and have no watch of
/// their own for it. A Fonso of the project can read it there.
#[test]
fn another_computer_can_read_the_event_by_its_project() {
    let watcher = watching();
    commit(&watcher, &issue_event(1, 1));
    let events = watcher.pending_hub_events(10).unwrap();
    assert_eq!(events.len(), 1);

    let other = store();
    other.consume_hub_event(&events[0]).unwrap();
    let key = &events[0].event_key;
    let read = |projects: &[&str]| {
        let projects = projects.iter().map(|id| (*id).to_owned()).collect();
        other
            .event_by_key_version(
                key,
                EventReader::AgentFlow {
                    agent_id: "agent",
                    flow_id: "flow",
                    projects: Some(&projects),
                },
                now_ms(),
                2,
            )
            .unwrap()
    };
    assert!(matches!(
        read(&["project"]),
        EventLookupOutcome::Found(event) if event.connection_id == CONNECTION
    ));
    assert!(matches!(read(&["another"]), EventLookupOutcome::NotVisible));
}

/// Every kind of event that the app brings goes to all projects of the
/// repository's watch, and so does one that a flow's own poll finds first.
#[test]
fn the_apps_events_belong_to_all_projects_of_the_watch() {
    let store = store();
    store
        .replace_github_app_repositories(&[listed(REPO, "org/repo")], &[], 1)
        .unwrap();
    let projects = ["birch".to_owned(), "cedar".to_owned()].into();
    let projects = WatchProjects::with_label(Some("cedar"), &projects).unwrap();
    store
        .create_github_app_watch("org/repo", projects, 2)
        .unwrap();
    for (event, _) in every_kind() {
        commit(&store, &event);
    }
    let events = store.drain_event_outbox(100).unwrap();
    assert!(!events.is_empty());
    for event in events {
        let projects: Vec<_> = event.headers.projects().cloned().collect();
        assert_eq!(projects, ["cedar", "birch"], "{}", event.event_name);
    }
    let watching = store
        .inner
        .with_read(|conn| relay::watching_projects(conn, "org/repo", REPO, "list_issues"))
        .unwrap();
    assert_eq!(watching, (Some("cedar".into()), vec!["birch".into()]));
}

/// An automation without a Fonso reads through its permission for everything
/// labelled GitHub, because the app has no connection to give one for.
#[test]
fn an_automation_reads_the_apps_events_until_its_permission_ends() {
    let store = watching();
    store.ensure_default_grants().unwrap();
    for (event, _) in every_kind() {
        commit(&store, &event);
    }
    let read = |principal: &str| -> Vec<(String, bool)> {
        store
            .drain_event_outbox(100)
            .unwrap()
            .into_iter()
            .map(|event| {
                let reader = EventReader::Consumer { principal };
                let found = store.event_by_key(&event.event_key, reader, now_ms());
                let found = matches!(found.unwrap(), EventLookupOutcome::Found(_));
                (event.event_name, found)
            })
            .collect()
    };
    // What the permission names is decided where it is made.
    let releases = number(
        &store,
        "SELECT count(*) FROM label_grants g, json_each(g.action_selectors) a
         WHERE g.authority_kind='events_consume' AND g.label='github'
           AND a.value='get_latest_release'",
    ) > 0;
    let read_by_automations = read("reserved:basal");
    assert_eq!(read_by_automations.len(), 9);
    for (name, found) in read_by_automations {
        assert_eq!(
            found,
            releases || name != "github_release_published",
            "{name}"
        );
    }
    // It names the reader, and it is for this label.
    assert!(read("reserved:other").iter().all(|(_, found)| !found));

    sql(
        &store,
        "UPDATE label_grants SET action_selectors='[\"get_latest_release\"]'
         WHERE authority_kind='events_consume'",
    );
    for (name, found) in read("reserved:basal") {
        assert_eq!(found, name == "github_release_published", "{name}");
    }
    store
        .revoke_label_grant(
            "direct",
            "lg_default-github:basal:events_consume",
            &AuditRecord::ceremony("direct", None, None, "test", "read", None),
        )
        .unwrap();
    assert!(read("reserved:basal").iter().all(|(_, found)| !found));
}

/// The number that GitHub gave a repository tells a repository apart from a
/// new one with its name. Cleaning up must not forget it while the app is the
/// only one that hears of the repository.
#[test]
fn retention_keeps_the_number_of_a_repository_the_app_watches() {
    let store = watching();
    commit(&store, &issue_event(1, 1));
    let known = "SELECT count(*) FROM github_repo_id_cache WHERE repo='org/repo' AND repo_id=7";
    store.prune_all_events(i64::MAX, usize::MAX, 1).unwrap();
    assert_eq!(number(&store, known), 1);
    store.clear_github_app().unwrap();
    store.prune_all_events(i64::MAX, usize::MAX, 1).unwrap();
    assert_eq!(number(&store, known), 0);
}

/// A repository was deleted, and another one got its name. The app's list
/// says so by the number, so its first event isn't lost.
#[test]
fn the_apps_watch_follows_a_replaced_repository() {
    let store = watching();
    sql(
        &store,
        "INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms) VALUES ('org/repo',3,1)",
    );
    assert_eq!(commit(&store, &issue_event(1, 1)), CommitOutcome::Stored);
}

#[test]
fn only_a_watch_that_somebody_polls_needs_a_key() {
    let store = watching();
    assert!(!store.github_watches_need_key(1).unwrap());
    poll(&store);
    assert!(store.github_watches_need_key(1).unwrap());
    sql(&store, "UPDATE trigger_subscriptions SET status='retired'");
    assert!(!store.github_watches_need_key(1).unwrap());

    // Another computer's watch, known only from the shared list.
    let body = |made_for_key: bool| {
        json!({"kind": "subscription", "subscription_id": "elsewhere", "status": "active",
            "principal": "direct", "connection_id": "conn-github", "action": "list_issues",
            "outside": false, "made_for_key": made_for_key,
            "fixed_args": {"owner": "org", "repo": "repo"}})
        .to_string()
    };
    let share = |body: String| {
        store
            .inner
            .with_conn(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO fleet_watch_seen(key,revision,body)
                     VALUES ('s.elsewhere','1',?1)",
                    [body],
                )
            })
            .unwrap();
    };
    share(body(true));
    assert!(store.github_watches_need_key(1).unwrap());
    // This computer knew the key and saw it leave the vault. Nobody can poll
    // with it any more, and somebody has to hold the role to end the watch.
    sql(
        &store,
        "INSERT INTO github_key_setups VALUES ('apikey:github','inc',1,'connected',1,2)",
    );
    assert!(!store.github_watches_need_key(1).unwrap());
    share(body(false));
    assert!(store.github_watches_need_key(1).unwrap());
}

/// What a person misses while their key needs a new sign-in and the app goes on.
#[test]
fn a_refused_keys_share_is_what_the_app_does_not_bring() {
    let store = watching();
    poll(&store);
    assert!(store.polls_github().unwrap());
    assert_eq!(store.github_key_share().unwrap(), KeyShare::default());
    store
        .inner
        .with_conn(|conn| {
            conn.execute(
                "UPDATE connections SET credential_binding=?1",
                [encode_reference_binding("apikey:github").unwrap()],
            )?;
            conn.execute(
                "UPDATE trigger_subscriptions SET fixed_args='{\"owner\":\"org\",\"repo\":\"Only-Key\"}'
                 WHERE action='list_issues'",
                [],
            )
        })
        .unwrap();
    let share = store.github_key_share().unwrap();
    assert_eq!(share.connections.len(), 4);
    assert!(share.connections.contains("direct/conn-github"));
    assert_eq!(share.only_by_key, ["org/only-key"]);
    assert!(!share.waits);
    // The key goes on with the name in the folder's address.
    store
        .replace_github_app_repositories(&[listed(REPO, "org/renamed")], &[], 3)
        .unwrap();
    assert_eq!(
        store.github_key_share().unwrap().only_by_key,
        ["org/only-key"]
    );
    assert!(store.active_subscription_schedule().unwrap().is_some());

    sql(&store, "UPDATE connections SET status='auth_required'");
    assert!(store.github_key_share().unwrap().waits);
    assert!(!store.polls_github().unwrap());
    // Their polls can't complete, and that is no stuck scheduler.
    assert_eq!(store.active_subscription_schedule().unwrap(), None);
    store.clear_github_app().unwrap();
    assert!(store.active_subscription_schedule().unwrap().is_some());
}

/// The relay's recorded and documented events about the app's repositories.
#[test]
fn the_relays_events_about_the_list_ask_for_a_new_reading() {
    let samples = include_str!("../../tests/fixtures/github-app-relay-v1/events.jsonl");
    let digest = crate::jcs::sha256_hex(samples.as_bytes());
    assert!(
        include_str!("../../tests/fixtures/github-app-relay-v1/SHA256SUMS")
            .contains(&format!("{digest}  events.jsonl")),
        "the recorded events were changed here"
    );
    let store = store();
    let mut seen = 0;
    for (index, line) in samples.lines().enumerate() {
        let mut sample: Value = serde_json::from_str(line).unwrap();
        if sample["frame"]["received_at"] == "<received_at>" {
            sample["frame"]["received_at"] = json!(RECEIVED);
        }
        sample["frame"]["seq"] = json!(index + 1);
        let event: Event = serde_json::from_value(sample["frame"].clone()).unwrap();
        assert!(changes_app_repositories(&event), "{}", sample["name"]);
        let outcome = commit(&store, &event);
        assert!(
            matches!(
                outcome,
                CommitOutcome::CursorOnly | CommitOutcome::Dropped(DropReason::UnsupportedEvent)
            ),
            "{}: {outcome:?}",
            sample["name"]
        );
        seen += 1;
    }
    assert_eq!(seen, 9);
    for (action, expected) in [("renamed", true), ("deleted", true), ("edited", false)] {
        assert_eq!(
            changes_app_repositories(&event(1, "repository", action, json!({}))),
            expected,
            "{action}"
        );
    }
    assert!(!changes_app_repositories(&issue_event(1, 1)));
}

/// Every name leads to the repository that had it last, and only while no other
/// one in the list has it.
#[test]
fn a_former_name_belongs_to_the_repository_that_had_it_last() {
    let store = store();
    let list = |repositories: &[(i64, &str)], now: i64| {
        let repositories: Vec<_> = repositories
            .iter()
            .map(|(id, name)| listed(*id, name))
            .collect();
        store
            .replace_github_app_repositories(&repositories, &[], now)
            .unwrap();
    };
    let known = || -> Vec<(String, String)> {
        let names = store.github_app_former_names().unwrap();
        names.0.into_iter().collect()
    };
    let pair = |former: &str, present: &str| (former.to_owned(), present.to_owned());

    list(&[(REPO, "Org/One")], 1);
    list(&[(REPO, "org/one")], 2);
    assert_eq!(known(), [], "another spelling is the same name");
    list(&[(REPO, "Org/Two")], 3);
    list(&[(REPO, "firm/three")], 4);
    assert_eq!(
        known(),
        [pair("org/one", "firm/three"), pair("org/two", "firm/three")]
    );
    let names = store.github_app_former_names().unwrap();
    assert_eq!(
        names.names_of("firm/three"),
        ["firm/three", "org/one", "org/two"]
    );
    assert_eq!(names.present("org/other"), "org/other");

    // Back to the first name.
    list(&[(REPO, "org/one")], 5);
    assert_eq!(
        known(),
        [pair("firm/three", "org/one"), pair("org/two", "org/one")]
    );
    // Two repositories change their names with each other.
    list(&[(REPO, "org/one"), (8, "org/eight")], 6);
    list(&[(REPO, "org/eight"), (8, "org/one")], 7);
    assert_eq!(
        known(),
        [
            pair("firm/three", "org/eight"),
            pair("org/two", "org/eight")
        ]
    );
    // The later one had this name last, although it has left the list since.
    list(&[(REPO, "org/eight")], 8);
    assert_eq!(
        known(),
        [
            pair("firm/three", "org/eight"),
            pair("org/two", "org/eight")
        ]
    );

    // A transfer often takes the repository out of the list until the new owner
    // has chosen it, and the app can be disconnected meanwhile.
    list(&[], 9);
    assert_eq!(known(), []);
    list(&[(REPO, "firm/nine")], 10);
    assert!(known().contains(&pair("org/eight", "firm/nine")));
    store.clear_github_app().unwrap();
    assert_eq!(known(), []);
    list(&[(REPO, "firm/ten")], 11);
    assert!(known().contains(&pair("firm/nine", "firm/ten")));
    assert!(known().contains(&pair("org/two", "firm/ten")));
}

/// Where a project has a repository decides how soon its watch ends. That is
/// known under the name, so it follows the rename.
#[test]
fn a_rename_takes_along_where_the_project_has_the_repository() {
    let store = watching();
    store
        .note_repository_place("org/repo", "project", false)
        .unwrap();
    store
        .replace_github_app_repositories(&[listed(REPO, "Org/Renamed")], &[], 3)
        .unwrap();
    let places = "SELECT count(*) FROM watched_repository_places";
    assert_eq!(number(&store, places), 1);
    assert_eq!(
        number(
            &store,
            &format!("{places} WHERE repository='org/renamed' AND elsewhere=0")
        ),
        1
    );
    // The key's watch still goes by the former name.
    let store = watching();
    poll(&store);
    sql(
        &store,
        "UPDATE trigger_subscriptions SET made_for_key=1, project_id='project'",
    );
    store
        .note_repository_place("org/repo", "project", false)
        .unwrap();
    store
        .replace_github_app_repositories(&[listed(REPO, "org/renamed")], &[], 3)
        .unwrap();
    assert_eq!(number(&store, places), 2);
}

/// The list and its watches come from the version before. The next reading then
/// finds the new name, as if this version had read the list from the start.
#[test]
fn migration_117_knows_the_first_rename_after_the_update() {
    let scratch = crate::test_scratch::Scratch::database("former-names-migration");
    let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
    let index = crate::storage::MIGRATIONS
        .iter()
        .position(|migration| migration.version == 117)
        .unwrap();
    let before = cortexkit_store::open_sqlite(&descriptor).unwrap();
    before
        .migrate("plexus", &crate::storage::MIGRATIONS[..index])
        .unwrap();
    before
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO github_app_repositories VALUES (7,'jonas/shop',42);
                 INSERT INTO github_app_state(id,read_at_ms) VALUES (1,1);
                 INSERT INTO github_app_watches
                     VALUES (7,'jonas/shop','project','github-app:7',1,NULL);",
            )
        })
        .unwrap();
    drop(before);

    let store = PlexusStore::open(&descriptor).unwrap();
    assert_eq!(
        store.github_app_former_names().unwrap(),
        FormerNames::default()
    );
    let watch = store.github_app_watches().unwrap().remove(0);
    store
        .replace_github_app_repositories(&[listed(REPO, "jonas/store")], &[], 5)
        .unwrap();
    let names = store.github_app_former_names().unwrap();
    assert_eq!(names.present("jonas/shop"), "jonas/store");
    assert_eq!(
        number(&store, "SELECT since_ms FROM github_former_names"),
        5
    );
    assert_eq!(
        store.github_app_watches().unwrap(),
        [AppWatch {
            repository: "jonas/store".into(),
            ..watch
        }]
    );
}
