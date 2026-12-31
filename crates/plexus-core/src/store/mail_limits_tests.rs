use super::*;
use crate::test_scratch::{open_store, Scratch};
use serde_json::json;

const AGENT: &str = "agent-mail";

fn apply(
    store: &PlexusStore,
    rows: &[(&str, &str, bool)],
    complete: bool,
    current: bool,
) -> Result<(), StoreError> {
    let entries: Vec<_> = rows
        .iter()
        .map(|(agent, rev, limited)| Entry {
            agent_id: (*agent).into(),
            restriction_revision: (*rev).into(),
            broad_access_restricted: *limited,
        })
        .collect();
    store.apply_mail_limits(OwnerSnapshot::Restrictions {
        entries: &entries,
        complete,
        state: if current {
            OwnerState::Current
        } else {
            OwnerState::Stale
        },
        group: None,
    })
}

fn open(path: &Path) -> PlexusStore {
    open_store(&crate::storage::plexus_store_descriptor(
        path.to_string_lossy(),
    ))
    .unwrap()
}

fn get(store: &PlexusStore, agent: &str) -> Option<(String, bool)> {
    store
        .inner
        .with_read(|conn| {
            Ok(row_on_conn(conn, agent)?.map(|row| (row.restriction_revision, row.limited)))
        })
        .unwrap()
}

#[test]
fn older_revision_cannot_restrict_again_after_a_lift() {
    let path = Scratch::database("mail-revisions");
    let store = open(path.path());
    apply(&store, &[(AGENT, "9", true)], true, true).unwrap();
    apply(&store, &[(AGENT, "10", false)], true, true).unwrap();
    apply(&store, &[(AGENT, "9", true)], true, true).unwrap();
    assert_eq!(get(&store, AGENT), Some(("10".into(), false)));
}

#[test]
fn absence_and_incomplete_or_stale_lifts_keep_a_limit() {
    let path = Scratch::database("mail-absence");
    let store = open(path.path());
    apply(&store, &[(AGENT, "9", true)], false, true).unwrap();
    assert!(!store.inner.mail_limits_known.load(Ordering::Acquire));
    apply(&store, &[(AGENT, "10", false)], true, false).unwrap();
    apply(&store, &[(AGENT, "10", false)], false, true).unwrap();
    assert!(!store.inner.mail_limits_known.load(Ordering::Acquire));
    apply(&store, &[("agent-else", "10", true)], true, true).unwrap();
    assert!(store.inner.mail_limits_known.load(Ordering::Acquire));
    assert_eq!(get(&store, AGENT), Some(("9".into(), true)));
}

#[test]
fn conflicting_equal_revisions_keep_the_stricter_decision() {
    let path = Scratch::database("mail-conflict");
    let store = open(path.path());
    apply(
        &store,
        &[(AGENT, "1", false), (AGENT, "1", true), (AGENT, "1", false)],
        true,
        true,
    )
    .unwrap();
    assert_eq!(get(&store, AGENT), Some(("1".into(), true)));
}

#[test]
fn mail_limit_floor_is_required_and_preserves_other_members() {
    let path = Scratch::database("mail-floor");
    let store = open(path.path());
    let floor = path.path().with_file_name(FLOOR);
    std::fs::create_dir(&floor).unwrap();
    assert!(apply(&store, &[(AGENT, "9", true)], true, true).is_err());
    assert_eq!(get(&store, AGENT), None);
    assert!(!store.inner.mail_limits_known.load(Ordering::Acquire));
    std::fs::remove_dir(&floor).unwrap();
    std::fs::write(&floor, r#"{"floors":{"other":3},"other_member":true}"#).unwrap();
    apply(&store, &[(AGENT, "9", true)], true, true).unwrap();
    let actual: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&floor).unwrap()).unwrap();
    assert_eq!(
        actual,
        json!({"floors":{"other":3,"mail-restriction":1},"other_member":true})
    );
    assert_eq!(get(&store, AGENT), Some(("9".into(), true)));
}

#[test]
fn mail_limits_and_explicit_lifts_survive_an_older_database() {
    let path = Scratch::database("mail-restore");
    let earlier = path.path().with_file_name("earlier.db");
    drop(open(path.path()));
    std::fs::copy(path.path(), &earlier).unwrap();
    {
        let store = open(path.path());
        apply(
            &store,
            &[(AGENT, "9", true), ("agent-else", "8", true)],
            true,
            true,
        )
        .unwrap();
        apply(&store, &[("agent-else", "10", false)], true, true).unwrap();
    }
    std::fs::copy(&earlier, path.path()).unwrap();
    let store = open(path.path());
    assert!(!store.inner.mail_limits_known.load(Ordering::Acquire));
    store.apply_mail_limits(OwnerSnapshot::NoFeature).unwrap();
    assert_eq!(get(&store, AGENT), Some(("9".into(), true)));
    assert_eq!(get(&store, "agent-else"), Some(("10".into(), false)));
}

#[test]
fn gmail_is_a_server_host_not_a_label_or_substring() {
    for (url, gmail) in [
        ("https://GmailMCP.GoogleAPIs.com:443/a", true),
        ("https://gmailmcp.googleapis.com./a", true),
        ("https://gmailmcp.googleapis.com.example.org/a", false),
        ("https://gmailmcp.googleapis.com@example.org/a", false),
        ("https://example.org/gmailmcp.googleapis.com", false),
        ("not a URL", false),
    ] {
        assert_eq!(mail_limit::is_gmail(url), gmail, "{url}");
    }
}

/// The hub that connects a person's computers can be away for hours, also
/// when this one starts.
#[test]
fn an_offline_owner_is_believed_only_in_a_group_whose_list_was_read() {
    let folder = Scratch::directory("mail-offline");
    let path = folder.path().join("store.db");
    let open = || {
        PlexusStore::open(&crate::storage::plexus_store_descriptor(
            path.to_string_lossy(),
        ))
        .unwrap()
    };
    let known = |store: &PlexusStore| store.inner.mail_limits_known.load(Ordering::Acquire);
    let offline = |store: &PlexusStore, complete| {
        store
            .apply_mail_limits(OwnerSnapshot::Restrictions {
                entries: &[],
                complete,
                state: OwnerState::Offline,
                group: None,
            })
            .unwrap();
    };
    let store = open();
    offline(&store, true);
    assert!(!known(&store), "the list was never read here");
    apply(&store, &[(AGENT, "9", true)], true, true).unwrap();
    drop(store);

    let store = open();
    apply(&store, &[], true, false).unwrap();
    assert!(!known(&store), "changes are still to be read");
    offline(&store, false);
    assert!(!known(&store), "a page is missing");
    offline(&store, true);
    assert!(known(&store));
    assert_eq!(get(&store, AGENT), Some(("9".into(), true)));
    drop(store);

    std::fs::write(folder.path().join(READ_IN), "another-group").unwrap();
    let store = open();
    offline(&store, true);
    assert!(!known(&store), "that was another group");
}
