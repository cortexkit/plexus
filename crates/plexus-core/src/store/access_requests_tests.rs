use super::*;
use crate::storage::catalog_plugins::{AddedMcpManifest, InstallPicks, McpAuth};
use crate::storage::service_tool_lists::{list_read_on_conn, PersonSignIn};
use crate::storage::{plexus_store_descriptor, AuditRecord, GrantSummary};
use crate::test_scratch::{open_store, Scratch};

const ID: &str = "plugin-added__cloudflare";
const SIGN_IN: &str = "oauth:mcp:mcp.example.test";
const RESOURCE: &str = "https://mcp.example.test/mcp";
const DAY: i64 = DECLINED_FOR_MS;

fn set(scopes: &[&str]) -> Names {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

fn store(name: &str) -> (Scratch, PlexusStore) {
    let scratch = Scratch::database(name);
    let store = open_store(&plexus_store_descriptor(scratch.to_str().unwrap())).unwrap();
    store
        .add_mcp(
            AddedMcpManifest::new("Cloudflare", RESOURCE, McpAuth::Oauth).unwrap(),
            None,
            InstallPicks {
                review_id: "access-test".into(),
                agent_ids: ["ada", "bob", "eve"].map(String::from).into(),
            },
            |_| Some("plugin:local.cloudflare/v1".into()),
        )
        .unwrap();
    bind(&store, SIGN_IN);
    (scratch, store)
}

fn bind(store: &PlexusStore, credential: &str) {
    let install = store.catalog_plugin_installs().unwrap().remove(0);
    assert!(store
        .set_catalog_plugin_credential(&install, Some(credential))
        .unwrap());
}

fn ask(store: &PlexusStore, agent: &str, missing: &[&str], now: i64) -> AccessAnswer {
    let missing = set(missing);
    let challenged = &missing | &set(&["account:read"]);
    store
        .ask_for_access(
            &AccessAsk {
                connection_id: ID,
                credential_id: SIGN_IN,
                resource: RESOURCE,
                signed_in_at_ms: Some(10),
                missing: &missing,
                challenged: &challenged,
                wanted: None,
                agent_id: agent,
                grant_instance: "instance",
                tool: "Execute",
            },
            true,
            now,
        )
        .unwrap()
}

/// A call to a tool that the service doesn't list. Its words and permission
/// are made from its name.
fn want(store: &PlexusStore, agent: &str, tool: &str, now: i64) -> AccessAnswer {
    let wanted = WantedTool {
        words: format!("Choice {tool}"),
        scopes: set(&[&format!("{tool}:use")]),
    };
    store
        .ask_for_access(
            &AccessAsk {
                connection_id: ID,
                credential_id: SIGN_IN,
                resource: RESOURCE,
                signed_in_at_ms: Some(10),
                missing: &Names::new(),
                challenged: &wanted.scopes,
                wanted: Some((tool, &wanted)),
                agent_id: agent,
                grant_instance: "instance",
                tool,
            },
            true,
            now,
        )
        .unwrap()
}

/// The service's complete list, read with the sign-in of this time.
fn listed(store: &PlexusStore, at: i64, tools: &[&str]) -> Option<AccessRequest> {
    let sign_in = PersonSignIn {
        credential_id: SIGN_IN.into(),
        signed_in_at_ms: Some(at),
    };
    store
        .inner
        .with_overview_write(|conn| list_read_on_conn(conn, ID, RESOURCE, &sign_in, &set(tools)))
        .unwrap();
    open(store)
}

fn open(store: &PlexusStore) -> Option<AccessRequest> {
    let mut requests = store.access_requests().unwrap();
    assert!(requests.len() <= 1);
    requests.pop()
}

fn file(store: &PlexusStore, card: &str) -> AccessRequest {
    let request = open(store).unwrap();
    store.access_card_sent(&request, card, 1).unwrap();
    open(store).unwrap()
}

fn closings(store: &PlexusStore) -> Vec<(String, Option<String>)> {
    let rows = store.access_card_closings().unwrap();
    rows.into_iter()
        .map(|row| (row.card_id, row.reason))
        .collect()
}

fn notices(store: &PlexusStore) -> Vec<(String, bool, Names)> {
    let rows = store.access_notices(1).unwrap();
    rows.into_iter()
        .map(|row| (row.agent_id, row.added, row.permissions))
        .collect()
}

#[test]
fn a_second_permission_or_fonso_extends_the_one_request() {
    let (_scratch, store) = store("access-extend");
    assert_eq!(ask(&store, "ada", &["a:write"], 1), AccessAnswer::Asked);
    let first = file(&store, "el_1");
    assert_eq!((first.revision, first.sent_revision), (1, 1));
    assert_eq!(first.service, "Cloudflare");
    // The same call again says nothing new.
    assert_eq!(ask(&store, "ada", &["a:write"], 2), AccessAnswer::Asked);
    assert_eq!(open(&store).unwrap(), first);

    assert_eq!(ask(&store, "bob", &["b:write"], 3), AccessAnswer::Asked);
    let both = open(&store).unwrap();
    assert_eq!(both.request_id, first.request_id);
    assert_eq!(both.card_id.as_deref(), Some("el_1"));
    assert_eq!((both.revision, both.sent_revision), (2, 1));
    assert_eq!(both.missing, set(&["a:write", "b:write"]));
    assert_eq!(
        both.challenged,
        set(&["a:write", "account:read", "b:write"])
    );
    let askers: Vec<_> = both
        .askers
        .iter()
        .map(|asker| (asker.agent_id.as_str(), asker.permissions.clone()))
        .collect();
    assert_eq!(
        askers,
        [("ada", set(&["a:write"])), ("bob", set(&["b:write"]))]
    );
}

#[test]
fn a_request_never_grows_past_what_one_sign_in_can_ask_for() {
    let (_scratch, store) = store("access-bounds");
    let many = |prefix: &str, count: usize| -> Vec<String> {
        (0..count).map(|n| format!("{prefix}{n}")).collect()
    };
    let ask_many = |names: &[String]| {
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        assert_eq!(ask(&store, "ada", &names, 1), AccessAnswer::Asked);
        open(&store).unwrap()
    };
    ask_many(&many("a", 511));
    // With the permission it already has, that would be 513.
    let request = ask_many(&many("b", 1));
    assert_eq!(request.missing.len(), 512);
    assert_eq!(request.challenged, request.missing);
    let request = ask_many(&many("c", 1));
    assert_eq!(request.missing, set(&["c0"]));
    assert_eq!(request.challenged, set(&["account:read", "c0"]));
}

#[test]
fn not_now_holds_for_a_day_and_only_for_what_the_card_named() {
    let (_scratch, store) = store("access-not-now");
    ask(&store, "ada", &["a", "b"], 1);
    let request = file(&store, "el_1");
    // Bob's permission is still on its way to the card when the person answers.
    ask(&store, "bob", &["c"], 2);
    store
        .access_declined(&request.request_id, false, 100)
        .unwrap();
    assert_eq!(open(&store), None);
    assert_eq!(closings(&store), [], "the person closed the card");
    assert_eq!(
        notices(&store),
        [
            ("ada".into(), false, set(&["a", "b"])),
            ("bob".into(), false, set(&["c"]))
        ]
    );
    assert_eq!(
        ask(&store, "bob", &["b"], 100 + DAY - 1),
        AccessAnswer::Declined
    );
    assert_eq!(
        ask(&store, "bob", &["c"], 100 + DAY - 1),
        AccessAnswer::Asked
    );
    // A declined permission doesn't get onto another one's card by itself.
    assert_eq!(
        ask(&store, "ada", &["a"], 100 + DAY - 1),
        AccessAnswer::Declined
    );
    assert_eq!(ask(&store, "ada", &["a"], 100 + DAY), AccessAnswer::Asked);
}

/// Catches a "Not now" from a clock that was a day ahead that holds for two days.
#[test]
fn not_now_from_the_future_holds_for_a_day_from_now() {
    let (_scratch, store) = store("access-not-now-ahead");
    ask(&store, "ada", &["a"], 1);
    let request = file(&store, "el_1");
    store
        .access_declined(&request.request_id, false, 100 + DAY)
        .unwrap();
    assert_eq!(ask(&store, "ada", &["a"], 100), AccessAnswer::Declined);
    assert_eq!(
        ask(&store, "ada", &["a"], 100 + DAY - 1),
        AccessAnswer::Declined
    );
    assert_eq!(ask(&store, "ada", &["a"], 100 + DAY), AccessAnswer::Asked);
}

#[test]
fn dont_ask_again_holds_until_the_switch_is_on() {
    let (_scratch, store) = store("access-off");
    ask(&store, "ada", &["a"], 1);
    let request = file(&store, "el_1");
    store.access_declined(&request.request_id, true, 2).unwrap();
    assert_eq!(notices(&store), [("ada".into(), false, set(&["a"]))]);
    assert_eq!(closings(&store), []);
    assert_eq!(ask(&store, "bob", &["z"], 3 + DAY), AccessAnswer::Off);
    assert!(store.set_ask_for_access(ID, true, 4).unwrap());
    assert_eq!(ask(&store, "ada", &["a"], 5), AccessAnswer::Asked);
    // Off on the plugin's page ends the request that is open there.
    file(&store, "el_2");
    assert!(store.set_ask_for_access(ID, false, 6).unwrap());
    assert_eq!(open(&store), None);
    assert_eq!(closings(&store), [("el_2".into(), None)]);
    // On again ends an earlier "Not now", too.
    store.set_ask_for_access(ID, true, 7).unwrap();
    ask(&store, "ada", &["a"], 8);
    let request = file(&store, "el_3");
    store
        .access_declined(&request.request_id, false, 9)
        .unwrap();
    assert_eq!(ask(&store, "ada", &["a"], 10), AccessAnswer::Declined);
    store.set_ask_for_access(ID, true, 11).unwrap();
    assert_eq!(ask(&store, "ada", &["a"], 12), AccessAnswer::Asked);
    assert!(!store
        .set_ask_for_access("plugin-unknown", true, 13)
        .unwrap());
}

#[test]
fn a_new_sign_in_ends_the_request_only_with_everything_in_it() {
    let (_scratch, store) = store("access-sign-in");
    ask(&store, "ada", &["a", "b"], 1);
    let request = file(&store, "el_1");
    let seen = |at, scopes: Option<&Names>| {
        store
            .access_signed_in(&request.request_id, at, scopes, &Default::default(), 50)
            .unwrap();
        open(&store)
    };
    // The sign-in the service refused is no new one.
    assert_eq!(seen(10, Some(&set(&["a", "b"]))), Some(request.clone()));
    let partly = seen(11, Some(&set(&["a", "account:read"]))).unwrap();
    assert_eq!(partly.missing, set(&["b"]));
    assert!(partly.signed_in_without);
    assert_eq!(
        (partly.revision, partly.card_id.as_deref()),
        (2, Some("el_1"))
    );
    assert_eq!(notices(&store), []);
    assert_eq!(seen(12, Some(&set(&["a", "b"]))), None);
    assert_eq!(
        closings(&store),
        [("el_1".into(), Some("access_added".into()))]
    );
    assert_eq!(notices(&store), [("ada".into(), true, set(&["a", "b"]))]);
    // The next refusal is another request.
    ask(&store, "ada", &["c"], 60);
    assert_ne!(open(&store).unwrap().request_id, request.request_id);
}

/// The list decides about wanted tools and the grant about permissions, each
/// at its own time. "Not ticked" needs a sign-in after the request began.
#[test]
fn a_wanted_tool_is_there_when_the_list_has_it() {
    let (_scratch, store) = store("access-wanted");
    assert_eq!(want(&store, "ada", "a", 1), AccessAnswer::Asked);
    assert_eq!(want(&store, "bob", "b", 1), AccessAnswer::Asked);
    ask(&store, "bob", &["p"], 1);
    let request = file(&store, "el_1");
    assert_eq!(request.lacking(), set(&["Choice a", "Choice b", "p"]));
    assert_eq!(
        request.challenged,
        set(&["a:use", "account:read", "b:use", "p"])
    );
    // The list was read again, and nobody signed in.
    assert_eq!(listed(&store, 10, &["other"]), Some(request.clone()));

    // A grant says nothing about the tools, whatever it holds.
    let granted = set(&["p", "a:use", "b:use"]);
    store
        .access_signed_in(
            &request.request_id,
            11,
            Some(&granted),
            &Default::default(),
            2,
        )
        .unwrap();
    let request = open(&store).unwrap();
    assert_eq!(request.lacking(), set(&["Choice a", "Choice b"]));
    assert!(!request.signed_in_without && !request.listed_without);

    let request = listed(&store, 11, &["a"]).unwrap();
    assert_eq!(request.lacking(), set(&["Choice b"]));
    assert!(request.listed_without);
    // The same list once more, and one read with the older sign-in.
    assert_eq!(listed(&store, 11, &["a"]), Some(request.clone()));
    assert_eq!(listed(&store, 9, &["a"]), Some(request));
    // The service's own list wins, also without another sign-in.
    assert_eq!(listed(&store, 11, &["a", "b"]), None);
    assert_eq!(
        closings(&store),
        [("el_1".into(), Some("access_added".into()))]
    );
    assert_eq!(
        notices(&store),
        [
            ("ada".into(), true, set(&["Choice a"])),
            ("bob".into(), true, set(&["Choice b", "p"]))
        ]
    );
}

#[test]
fn not_now_counts_for_the_tools_that_the_card_named() {
    let (_scratch, store) = store("access-wanted-not-now");
    want(&store, "ada", "a", 1);
    let request = file(&store, "el_1");
    want(&store, "bob", "b", 2);
    store
        .access_declined(&request.request_id, false, 100)
        .unwrap();
    let almost = 100 + DAY - 1;
    assert_eq!(want(&store, "bob", "a", almost), AccessAnswer::Declined);
    // A permission with a tool's name is something else.
    assert_eq!(ask(&store, "bob", &["a"], almost), AccessAnswer::Asked);
    assert_eq!(want(&store, "bob", "b", almost), AccessAnswer::Asked);
    assert_eq!(want(&store, "ada", "a", 100 + DAY), AccessAnswer::Asked);
}

/// Who waits for nothing any more is told at once: neither the card nor a
/// later "Not now" is about them.
#[test]
fn a_fonso_whose_part_is_there_leaves_the_open_request() {
    let (_scratch, store) = store("access-part");
    let askers = |request: &AccessRequest| -> Vec<String> {
        let askers = request.askers.iter();
        askers.map(|asker| asker.agent_id.clone()).collect()
    };
    // Ada and Eve wait for permissions, Bob for a tool, Eve for both.
    ask(&store, "ada", &["p"], 1);
    want(&store, "bob", "a", 1);
    ask(&store, "eve", &["p", "q"], 1);
    want(&store, "eve", "b", 1);
    let request = file(&store, "el_1");
    assert_eq!(askers(&request), ["ada", "bob", "eve"]);

    store
        .access_signed_in(
            &request.request_id,
            11,
            Some(&set(&["p"])),
            &Default::default(),
            2,
        )
        .unwrap();
    assert_eq!(askers(&open(&store).unwrap()), ["bob", "eve"]);
    assert_eq!(notices(&store), [("ada".into(), true, set(&["p"]))]);
    assert_eq!(askers(&listed(&store, 11, &["a"]).unwrap()), ["eve"]);

    // Ada comes back with a new need, which is told apart from the first one.
    ask(&store, "ada", &["q"], 3);
    let request = open(&store).unwrap();
    assert_eq!(askers(&request), ["eve", "ada"]);
    store
        .access_declined(&request.request_id, false, 4)
        .unwrap();
    let mut told = store.access_notices(1).unwrap();
    told.sort_by_key(|notice| (notice.agent_id.clone(), !notice.added));
    let said: Vec<_> = told
        .iter()
        .map(|notice| (notice.agent_id.as_str(), notice.added, &notice.permissions))
        .collect();
    assert_eq!(
        said,
        [
            ("ada", true, &set(&["p"])),
            ("ada", false, &set(&["q"])),
            ("bob", true, &set(&["Choice a"])),
            // She got "p", so that wasn't declined.
            ("eve", false, &set(&["Choice b", "q"])),
        ]
    );
    let ids: BTreeSet<_> = told.iter().map(|notice| &notice.request_id).collect();
    assert_eq!(ids.len(), 4);
}

/// The card names who wants what, so a Fonso without the plugin isn't on it,
/// whichever way it lost the plugin.
#[test]
fn a_fonso_that_loses_the_plugin_leaves_the_open_request() {
    const PACKAGE: &str = "@local/plugin-cloudflare";
    let grant_of = |store: &PlexusStore, agent: &str| {
        let grants = store.grants_held_by_agent(agent).unwrap();
        grants[0].grant_id.clone()
    };
    type Lose = fn(&PlexusStore, &str, String);
    let ways: [(&str, Lose); 4] = [
        ("the plugin's page", |store, agent, _| {
            store
                .revoke_catalog_plugin_access(agent, PACKAGE, "test")
                .unwrap();
        }),
        ("the Permissions list", |store, agent, _| {
            store
                .write_permission_rows(|conn| {
                    store.revoke_catalog_plugin_access_on(
                        conn,
                        agent,
                        PACKAGE,
                        None,
                        "test",
                        cortexkit_fleet_guard::Scope::ThisComputer,
                    )
                })
                .unwrap();
        }),
        ("a deleted Fonso", |store, _, grant| {
            assert!(store.revoke_grant_as(OWNER, &grant, "plexus").unwrap());
        }),
        ("one grant", |store, _, grant| {
            let audit = |grant: &GrantSummary| {
                AuditRecord::ceremony(
                    OWNER,
                    None,
                    Some(&grant.connection_id),
                    "revoke_grant",
                    "read",
                    None,
                )
            };
            store
                .revoke_catalog_plugin_grant_audited(
                    OWNER,
                    &grant,
                    "test",
                    crate::storage::history_reports::PressBy::command(false),
                    &audit,
                )
                .unwrap()
                .unwrap();
        }),
    ];
    for (way, lose) in ways {
        let (_scratch, store) = store("access-lost");
        ask(&store, "ada", &["p", "q"], 1);
        want(&store, "ada", "a", 1);
        ask(&store, "bob", &["q"], 1);
        want(&store, "bob", "b", 1);
        file(&store, "el_1");
        let generation = || store.subscribe_connections_overview().borrow().structure;
        let before = generation();

        lose(&store, "ada", grant_of(&store, "ada"));
        let request = open(&store).expect(way);
        let askers: Vec<_> = request.askers.iter().map(|asker| &asker.agent_id).collect();
        assert_eq!(askers, ["bob"], "{way}");
        // Nor does the card ask for what only she needed.
        assert_eq!(request.lacking(), set(&["Choice b", "q"]), "{way}");
        assert_eq!(
            request.challenged,
            set(&["account:read", "b:use", "q"]),
            "{way}"
        );
        assert_ne!(request.revision, request.sent_revision, "{way}");
        assert_ne!(generation(), before, "{way}: the card is changed at once");
        assert_eq!(closings(&store), [], "{way}");

        lose(&store, "bob", grant_of(&store, "bob"));
        assert_eq!(open(&store), None, "{way}");
        assert_eq!(closings(&store), [("el_1".into(), None)], "{way}");
        // They hear about the removal itself.
        assert_eq!(notices(&store), [], "{way}");
        assert_eq!(
            ask(&store, "ada", &["p"], 2),
            AccessAnswer::Unavailable,
            "{way}"
        );
        assert_eq!(open(&store), None, "{way}");
    }
}

/// An update that keeps the access replaces the grants. A notice with the old
/// ones would be taken for one about access that is gone.
#[test]
fn what_is_still_to_be_said_names_the_present_grants() {
    let (_scratch, store) = store("access-instance");
    ask(&store, "ada", &["p"], 1);
    ask(&store, "bob", &["p", "q"], 1);
    let request = file(&store, "el_1");
    store
        .access_signed_in(
            &request.request_id,
            11,
            Some(&set(&["p"])),
            &Default::default(),
            2,
        )
        .unwrap();
    assert_eq!(store.access_notices(1).unwrap().len(), 1, "to Ada");

    let revision = open(&store).unwrap().revision;
    store.write_permission_rows(|_| Ok(())).unwrap();
    let instance = |agent| {
        store
            .catalog_plugin_grant_instance(agent, "@local/plugin-cloudflare")
            .unwrap()
            .unwrap()
    };
    let request = open(&store).unwrap();
    assert_eq!(request.askers[0].grant_instance, instance("bob"));
    assert_eq!(request.revision, revision, "the card says the same");
    let notice = store.access_notices(1).unwrap().remove(0);
    assert_eq!(notice.grant_instance, instance("ada"));
}

/// Restoring an older database brings the request and the grants back. The
/// journal file beside the database, which lists every revoked grant, isn't
/// restored with it, so opening the store takes these grants away again.
#[test]
fn a_restored_request_loses_the_fonsos_whose_grants_were_revoked_since() {
    let (scratch, store) = store("access-restored");
    ask(&store, "ada", &["p"], 1);
    file(&store, "el_1");
    let backup = scratch.path().with_extension("backup");
    let source = rusqlite::Connection::open(scratch.path()).unwrap();
    source
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    drop(source);
    store
        .revoke_catalog_plugin_access("ada", "@local/plugin-cloudflare", "test")
        .unwrap();
    drop(store);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", scratch.path().display()));
    }
    std::fs::rename(backup, scratch.path()).unwrap();
    let store = open_store(&plexus_store_descriptor(scratch.to_str().unwrap())).unwrap();
    assert_eq!(open(&store), None);
    assert_eq!(closings(&store), [("el_1".into(), None)]);
}

/// Catches a sign-in that nobody notices, because the one before was dated by a
/// clock that was ahead, and an older list of the vault that undoes a new one.
#[test]
fn an_earlier_time_counts_against_a_sign_in_that_was_known_before() {
    let (_scratch, store) = store("access-clock");
    let too_early = store.known_sign_ins().unwrap();
    ask(&store, "ada", &["p"], 1);
    want(&store, "ada", "a", 1);
    let request = file(&store, "el_1");
    let granted = set(&["p"]);
    let seen = |known: &KnownSignIns| {
        store
            .access_signed_in(&request.request_id, 9, Some(&granted), known, 2)
            .unwrap();
        open(&store).unwrap()
    };
    // The refused call asked the vault later, so this list is an older one.
    assert_eq!(seen(&too_early), request);

    let known = store.known_sign_ins().unwrap();
    assert!(known.any_later_than(|_| Some(9)));
    assert!(!known.any_later_than(|_| Some(10)));
    let after = seen(&known);
    assert_eq!(after.signed_in_at_ms, Some(9));
    assert_eq!(after.lacking(), set(&["Choice a"]));
    assert!(listed(&store, 9, &["other"]).unwrap().listed_without);
    // The vault isn't asked twice each time from now on.
    let known = store.known_sign_ins().unwrap();
    assert!(!known.any_later_than(|_| Some(9)));
}

/// Another account's list says nothing about the request.
#[test]
fn only_a_list_of_the_same_account_decides() {
    let (_scratch, store) = store("access-wanted-account");
    want(&store, "ada", "a", 1);
    let request = open(&store);
    let other = PersonSignIn {
        credential_id: "oauth:mcp:work".into(),
        signed_in_at_ms: Some(20),
    };
    store
        .inner
        .with_overview_write(|conn| list_read_on_conn(conn, ID, RESOURCE, &other, &set(&["a"])))
        .unwrap();
    assert_eq!(open(&store), request);
}

#[test]
fn an_answer_that_came_before_the_closing_counts() {
    let (_scratch, store) = store("access-race");
    ask(&store, "ada", &["a"], 1);
    let request = file(&store, "el_1");
    store
        .access_signed_in(&request.request_id, 11, None, &Default::default(), 2)
        .unwrap();
    let closing = store.access_card_closings().unwrap().remove(0);
    store.access_card_closed(&closing, true, 3).unwrap();
    assert_eq!(closings(&store), []);
    assert_eq!(ask(&store, "ada", &["a"], 4), AccessAnswer::Off);
}

#[test]
fn the_card_outlives_its_connection_until_it_is_closed() {
    for revoke in [false, true] {
        let (_scratch, store) = store("access-deleted");
        ask(&store, "ada", &["a"], 1);
        file(&store, "el_1");
        if revoke {
            store.revoke_connection(OWNER, ID).unwrap();
        } else {
            let target = store.added_mcp_target(ID).unwrap().unwrap();
            store.remove_mcp(&target, "test").unwrap().unwrap();
        }
        assert_eq!(open(&store), None, "revoke {revoke}");
        assert_eq!(closings(&store), [("el_1".into(), None)]);
        assert_eq!(notices(&store), []);
        assert_eq!(ask(&store, "ada", &["a"], 2), AccessAnswer::Unavailable);
    }
}

#[test]
fn a_card_filed_after_its_request_ended_is_closed() {
    let (_scratch, store) = store("access-late-card");
    ask(&store, "ada", &["a"], 1);
    let request = open(&store).unwrap();
    store.access_sign_in_gone(&request.request_id, 2).unwrap();
    assert_eq!(closings(&store), [], "nothing was filed yet");
    store.access_card_sent(&request, "el_1", 3).unwrap();
    assert_eq!(closings(&store), [("el_1".into(), None)]);
}

#[test]
fn another_account_starts_the_comparison_anew() {
    let (_scratch, store) = store("access-account");
    ask(&store, "ada", &["a"], 1);
    file(&store, "el_1");
    let (missing, challenged) = (set(&["b"]), set(&["b", "c"]));
    let other = AccessAsk {
        connection_id: ID,
        credential_id: "oauth:mcp:work",
        resource: RESOURCE,
        signed_in_at_ms: None,
        missing: &missing,
        challenged: &challenged,
        wanted: None,
        agent_id: "ada",
        grant_instance: "instance",
        tool: "Execute",
    };
    assert_eq!(
        store.ask_for_access(&other, true, 2).unwrap(),
        AccessAnswer::Asked
    );
    let request = open(&store).unwrap();
    assert_eq!(request.missing, missing);
    assert_eq!(request.challenged, challenged);
    assert_eq!(request.credential_id, "oauth:mcp:work");
    assert_eq!(request.card_id.as_deref(), Some("el_1"));
}

#[test]
fn nothing_is_stored_while_no_card_can_be_shown() {
    let (_scratch, store) = store("access-unavailable");
    let missing = set(&["a"]);
    let ask = AccessAsk {
        connection_id: ID,
        credential_id: SIGN_IN,
        resource: RESOURCE,
        signed_in_at_ms: None,
        missing: &missing,
        challenged: &missing,
        wanted: None,
        agent_id: "ada",
        grant_instance: "instance",
        tool: "Execute",
    };
    let answer = |can_file| store.ask_for_access(&ask, can_file, 1).unwrap();
    assert_eq!(answer(false), AccessAnswer::Unavailable);
    assert_eq!(open(&store), None);
    assert_eq!(answer(true), AccessAnswer::Asked);
    file(&store, "el_1");
    // Approvals already has the card; that it restarts now changes nothing.
    assert_eq!(answer(false), AccessAnswer::Asked);
}

#[test]
fn the_overview_shows_the_switch_and_the_open_card() {
    let (_scratch, store) = store("access-overview");
    let row = || {
        let overview = serde_json::to_value(store.connections_overview(1, false).unwrap()).unwrap();
        overview["connections"][0].clone()
    };
    let generation = || store.subscribe_connections_overview().borrow().structure;
    assert_eq!(row()["ask_for_access"], true);
    assert_eq!(row().get("needs_access"), None);
    ask(&store, "ada", &["a"], 7);
    assert_eq!(row().get("needs_access"), None, "the card isn't filed yet");
    let before = generation();
    file(&store, "el_1");
    assert_ne!(generation(), before);
    assert_eq!(
        row()["needs_access"],
        serde_json::json!({"scopes":["a"],"card_id":"el_1","asked_at_ms":7})
    );
    let before = generation();
    store.set_ask_for_access(ID, false, 8).unwrap();
    assert_ne!(generation(), before);
    assert_eq!(row()["ask_for_access"], false);
    assert_eq!(row().get("needs_access"), None);
}

#[test]
fn a_notice_nobody_can_take_ends_after_a_week() {
    let (_scratch, store) = store("access-notice");
    ask(&store, "ada", &["a"], 1);
    let request = file(&store, "el_1");
    store
        .access_declined(&request.request_id, false, 100)
        .unwrap();
    let notice = store.access_notices(99 + 7 * DAY).unwrap().remove(0);
    assert_eq!(notice.package, "@local/plugin-cloudflare");
    assert_eq!(notice.request_id, request.askers[0].notice_id);
    assert_eq!(store.access_notices(100 + 7 * DAY).unwrap(), []);
    store.access_notice_done(&notice, 101).unwrap();
    assert_eq!(store.access_notices(101).unwrap(), []);
}

/// Migration 102 adds its tables beside existing connections.
#[test]
fn migration_102_starts_empty() {
    use crate::storage::MIGRATIONS;
    let scratch = Scratch::database("access-migration");
    let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
    let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 102).unwrap();
    inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
    inner
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO connections (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                 VALUES ('direct','c','a','active',1,2)",
            )
        })
        .unwrap();
    let migrated = inner.migrate("plexus", &MIGRATIONS[..=boundary]).unwrap();
    assert_eq!(migrated.applied, 1);
    drop(inner);
    assert_eq!(
        open_store(&descriptor).unwrap().access_requests().unwrap(),
        []
    );
}
