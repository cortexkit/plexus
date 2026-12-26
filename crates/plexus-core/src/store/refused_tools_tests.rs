use super::*;
use crate::storage::catalog_plugins::{AddedMcpManifest, InstallPicks, McpAuth};
use crate::storage::{now_ms, plexus_store_descriptor, AuditRecord};
use crate::test_scratch::{open_store, Scratch};
use std::collections::BTreeMap;

const ID: &str = "plugin-added__cloudflare";
const SIGN_IN: &str = "oauth:mcp:mcp.example.test";
const ADDRESS: &str = "https://mcp.example.test/mcp";

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn store(name: &str) -> (Scratch, PlexusStore) {
    let scratch = Scratch::database(name);
    let store = open_store(&plexus_store_descriptor(scratch.to_str().unwrap())).unwrap();
    store
        .add_mcp(
            AddedMcpManifest::new("Cloudflare", ADDRESS, McpAuth::Oauth).unwrap(),
            None,
            InstallPicks {
                review_id: "refused-tools".into(),
                agent_ids: ["ada"].map(String::from).into(),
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

fn sign_in(at: Option<i64>, granted: Option<&[&str]>) -> RefusedSignIn {
    RefusedSignIn {
        credential_id: SIGN_IN.into(),
        signed_in_at_ms: at,
        granted: granted.map(set),
    }
}

/// The tools that are left out while nobody is asked.
fn left_out(store: &PlexusStore) -> BTreeSet<String> {
    store.set_ask_for_access(ID, false, 1).unwrap();
    let unasked = store.unasked_tools(ID).unwrap();
    assert!(!unasked.all);
    unasked.refused
}

fn structure(store: &PlexusStore) -> u64 {
    store.subscribe_connections_overview().borrow().structure
}

/// The audit row of a call that worked just now.
fn called(store: &PlexusStore, tool: &str) {
    let mut row = AuditRecord::ceremony(OWNER, None, Some(ID), tool, "read", None);
    row.gate = Some("dispatch".into());
    row.outcome = Some("completed".into());
    store.append_audit(&row).unwrap();
}

#[test]
fn a_refused_tool_is_left_out_only_while_nobody_is_asked() {
    let (_scratch, store) = store("refused-tools-asking");
    let first = sign_in(Some(10), None);
    store.note_refused_tool(ID, "execute", &first).unwrap();
    assert_eq!(store.unasked_tools(ID).unwrap(), UnaskedTools::default());
    assert_eq!(left_out(&store), set(&["execute"]));
    assert!(store.unasked_tools(ID).unwrap().contains("execute"));
    assert!(!store.unasked_tools(ID).unwrap().contains("search"));
    // The same refusal again, and a tool that was never refused, write nothing.
    let before = structure(&store);
    store.note_refused_tool(ID, "execute", &first).unwrap();
    store.note_working_tool(ID, "search").unwrap();
    assert_eq!(structure(&store), before);
    store.set_ask_for_access(ID, true, 1).unwrap();
    assert_eq!(store.unasked_tools(ID).unwrap(), UnaskedTools::default());
    // The person can have another account by now.
    store.set_ask_for_access(ID, false, 1).unwrap();
    store.sql_for_test(|conn| {
        conn.execute("UPDATE catalog_plugin_installs SET credential_id=NULL", [])
    });
    bind(&store, "oauth:mcp:work");
    assert_eq!(store.unasked_tools(ID).unwrap(), UnaskedTools::default());
    // A connection that doesn't exist has nothing to remember.
    store
        .note_refused_tool("plugin-gone", "execute", &first)
        .unwrap();
}

#[test]
fn a_tool_that_worked_with_this_sign_in_stays() {
    let (_scratch, store) = store("refused-tools-worked");
    let now = now_ms();
    for tool in ["execute", "deploy"] {
        called(&store, tool);
    }
    // It worked since this sign-in.
    let present = sign_in(Some(now - 60_000), None);
    store.note_refused_tool(ID, "execute", &present).unwrap();
    // It worked, but before the person signed in anew.
    let later = sign_in(Some(now + 3_600_000), None);
    store.note_refused_tool(ID, "deploy", &later).unwrap();
    store.note_refused_tool(ID, "purge", &present).unwrap();
    assert_eq!(left_out(&store), set(&["deploy", "purge"]));
    // It works after all.
    store.note_working_tool(ID, "purge").unwrap();
    assert_eq!(left_out(&store), set(&["deploy"]));
    // The next refusal doesn't take that back.
    store.note_refused_tool(ID, "purge", &present).unwrap();
    assert_eq!(left_out(&store), set(&["deploy"]));
}

#[test]
fn a_newer_sign_in_starts_anew() {
    let (_scratch, store) = store("refused-tools-newer");
    let refuse = |sign_in: &RefusedSignIn| {
        store.note_refused_tool(ID, "execute", sign_in).unwrap();
        assert_eq!(left_out(&store), set(&["execute"]));
    };
    let look = |now: Option<RefusedSignIn>| {
        store
            .forget_refusals_of_earlier_sign_ins(&Default::default(), |id| {
                assert_eq!(id, SIGN_IN);
                now.clone()
            })
            .unwrap();
        !left_out(&store).is_empty()
    };
    refuse(&sign_in(Some(10), Some(&["a"])));
    let before = structure(&store);
    // A renewed token, also with other permissions, is the same sign-in.
    assert!(look(Some(sign_in(Some(10), Some(&["a", "b"])))));
    assert_eq!(structure(&store), before);
    assert!(!look(Some(sign_in(Some(11), Some(&["a"])))));

    // A vault without the time: only a new permission says it.
    refuse(&sign_in(None, Some(&["a", "b"])));
    assert!(look(Some(sign_in(None, Some(&["b"])))));
    assert!(!look(Some(sign_in(None, Some(&["b", "c"])))));

    // The vault learns to say the time.
    refuse(&sign_in(None, Some(&["a"])));
    assert!(look(Some(sign_in(Some(20), Some(&["a"])))));
    assert!(look(Some(sign_in(Some(20), Some(&["a"])))));
    assert!(!look(Some(sign_in(Some(21), Some(&["a"])))));

    // The sign-in is gone.
    refuse(&sign_in(Some(30), None));
    assert!(!look(None));

    // A call can be refused before the vault's notice of the new sign-in is
    // read. It counts for that one.
    refuse(&sign_in(Some(40), None));
    store.note_working_tool(ID, "execute").unwrap();
    assert_eq!(left_out(&store), set(&[]));
    refuse(&sign_in(Some(now_ms() + 3_600_000), None));
}

/// Catches a tool that stays hidden because the refused sign-in was dated by a
/// clock that was ahead.
#[test]
fn a_sign_in_with_an_earlier_time_starts_anew() {
    let (_scratch, store) = store("refused-tools-clock");
    let too_early = store.known_sign_ins().unwrap();
    store
        .note_refused_tool(ID, "execute", &sign_in(Some(20), None))
        .unwrap();
    let known = store.known_sign_ins().unwrap();
    for (known, left) in [(too_early, set(&["execute"])), (known, set(&[]))] {
        store
            .forget_refusals_of_earlier_sign_ins(&known, |_| Some(sign_in(Some(10), None)))
            .unwrap();
        assert_eq!(left_out(&store), left);
    }
}

#[test]
fn without_any_declared_permission_every_tool_is_left_out() {
    let (_scratch, store) = store("refused-tools-none");
    store
        .inner
        .with_conn_fenced(|conn| {
            conn.execute(
                r#"UPDATE catalog_plugin_installs SET oauth_scopes='["dns:read","dns:write"]'"#,
                [],
            )
        })
        .unwrap();
    let every = || store.unasked_tools(ID).unwrap().contains("anything");
    let grant = |scopes: &[&str]| {
        store.note_granted_scopes(BTreeMap::from([(SIGN_IN.to_owned(), set(scopes))]));
    };
    grant(&["account:read"]);
    assert!(!every(), "the person is asked");
    store.set_ask_for_access(ID, false, 1).unwrap();
    assert!(every());
    grant(&["dns:read"]);
    assert!(!every(), "some of them are enough to try");
    store.note_granted_scopes(BTreeMap::new());
    assert!(!every(), "the vault doesn't know");
}

/// Migration 118 adds its table beside the connections of an older version.
#[test]
fn migration_118_starts_empty() {
    use crate::storage::MIGRATIONS;
    let scratch = Scratch::database("refused-tools-migration");
    let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
    let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
    let boundary = MIGRATIONS.iter().position(|m| m.version == 118).unwrap();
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
    let store = open_store(&descriptor).unwrap();
    assert_eq!(store.unasked_tools("c").unwrap(), UnaskedTools::default());
}
