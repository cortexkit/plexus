//! What a restored older database still has although a person ended it.

use super::*;
use crate::test_scratch::Scratch;

const OWNER: &str = "direct";

struct Computer {
    store: Option<PlexusStore>,
    scratch: Scratch,
}

impl Computer {
    fn new() -> Self {
        let mut computer = Self {
            scratch: Scratch::directory("connection-restore"),
            store: None,
        };
        computer.start();
        for id in ["mine", "other"] {
            computer.connect(id);
        }
        computer
    }

    fn start(&mut self) {
        self.store = None;
        let path = self.scratch.join("store.db");
        let descriptor = plexus_store_descriptor(path.to_str().unwrap());
        self.store = Some(PlexusStore::open(&descriptor).unwrap());
    }

    fn store(&self) -> &PlexusStore {
        self.store.as_ref().unwrap()
    }

    /// A connection as a person makes it by hand, with access for programs.
    fn connect(&self, id: &str) {
        let store = self.store();
        store
            .insert_connection(OWNER, id, "mock", "active", &serde_json::json!({}))
            .unwrap();
        store
            .insert_grant(&GrantInput {
                grant_id: new_id("grant"),
                principal: OWNER.into(),
                connection_id: id.into(),
                grantee_principal: OWNER.into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["*".into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
    }

    fn back_up(&self) -> PathBuf {
        let path = self.scratch.join("backup.db");
        let _ = std::fs::remove_file(&path);
        self.store()
            .inner
            .with_conn(|conn| conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()]))
            .unwrap();
        path
    }

    /// Put the backup in place and start, with today's journals beside it.
    fn restore(&mut self, backup: &Path) {
        self.store = None;
        for name in ["store.db", "store.db-wal", "store.db-shm"] {
            let _ = std::fs::remove_file(self.scratch.join(name));
        }
        std::fs::copy(backup, self.scratch.join("store.db")).unwrap();
        self.start();
    }

    fn status(&self, id: &str) -> (String, i64) {
        let connection = self.store().connection(OWNER, id).unwrap().unwrap();
        (connection.status, connection.generation)
    }

    fn grants(&self, id: &str) -> usize {
        let grants = self.store().list_grants(OWNER, id).unwrap();
        let live = grants.iter().filter(|grant| grant.revoked_at_ms.is_none());
        live.count()
    }

    fn delete(&self, id: &str) {
        for grant in self.store().list_grants(OWNER, id).unwrap() {
            self.store().revoke_grant(OWNER, &grant.grant_id).unwrap();
        }
        assert!(matches!(
            self.store().delete_connection(OWNER, id, true).unwrap(),
            DeleteConnectionOutcome::Deleted { .. }
        ));
    }

    fn ends_recorded(&self) -> usize {
        std::fs::read_to_string(self.scratch.join(crate::label_journal::NAME))
            .unwrap()
            .matches("lg_ended-connection:")
            .count()
    }
}

#[test]
fn a_revoked_connection_is_revoked_again_after_a_restore() {
    let mut computer = Computer::new();
    let backup = computer.back_up();
    assert!(computer.store().revoke_connection(OWNER, "mine").unwrap());
    // Nothing is left to revoke, so nothing more is recorded.
    assert!(!computer.store().revoke_connection(OWNER, "mine").unwrap());
    assert_eq!(computer.ends_recorded(), 1);
    let grants = computer.grants("mine");
    assert_eq!(grants, 1, "a revocation leaves the grants");

    computer.restore(&backup);
    let ended = computer.status("mine");
    assert_eq!(ended.0, "revoked");
    assert_eq!(computer.grants("mine"), grants);
    assert_eq!(computer.status("other").0, "active");
    computer.start();
    assert_eq!(computer.status("mine"), ended);
}

#[test]
fn restored_limits_use_the_latest_journal_entries_without_widening_the_store() {
    use serde_json::json;

    let mut computer = Computer::new();
    let schema =
        json!({"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"}}});
    let manifest = crate::manifest::ingest_value(json!({
        "schema_version":1,"key":"mock","name":"Fixture","description":"Storage regression fixture",
        "reuse_path":"mcp_direct","reuse_rationale":"tests","tier":"S1","availability":"ga",
        "transport":{"kind":"mcp_remote","url":"https://example.invalid/mcp"},"auth":{"mode":"api_key"},
        "credential_bindings":[{"ref_role":"api_key","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}],
        "resource_filters":{"required":[],"optional":["owner","repo"],"write_enabling":[]},
        "actions_baseline":[{"name":"read","risk":"read","input_schema":schema},
            {"name":"write","risk":"write","input_schema":schema}],
        "defaults":{"ask_first_risk":["write"],"rate_limit":{"calls_per_min":30}}
    })).unwrap();
    computer
        .store()
        .upsert_manifest(CATALOG_PRINCIPAL, &manifest)
        .unwrap();
    computer
        .store()
        .insert_grant(&GrantInput {
            grant_id: "configure-mine".into(),
            principal: OWNER.into(),
            connection_id: "mine".into(),
            grantee_principal: OWNER.into(),
            risk_ceiling: "write".into(),
            action_selectors: vec!["*".into()],
            authority_kind: "connection_admin".into(),
            expires_at: None,
        })
        .unwrap();
    let configure = |computer: &Computer, values: serde_json::Value| {
        let configured = computer
            .store()
            .configure_connection_filters_if_admin(OWNER, "mine", OWNER, &json!({"values":values}))
            .unwrap();
        assert!(
            matches!(configured, ConfigureOutcome::Configured(_)),
            "{configured:?}"
        );
    };
    configure(
        &computer,
        json!({"owner":["cedar", "birch"],"repo":"first"}),
    );
    computer
        .store()
        .set_web_search_allowance("exa", 50)
        .unwrap();
    computer
        .store()
        .set_web_search_allowance("tavily", 4)
        .unwrap();
    let backup = computer.back_up();

    configure(&computer, json!({"owner":["birch"]}));
    configure(&computer, json!({"owner":["cedar"]}));
    computer
        .store()
        .set_web_search_allowance("exa", 10)
        .unwrap();
    computer
        .store()
        .set_web_search_allowance("exa", 20)
        .unwrap();
    computer
        .store()
        .clear_web_search_allowance("tavily")
        .unwrap();
    let live = computer.status("mine");
    computer.start();
    assert_eq!(
        computer.status("mine"),
        live,
        "a healthy start doesn't write filters"
    );
    let filters = |computer: &Computer| {
        let connection = computer.store().connection(OWNER, "mine").unwrap();
        connection.unwrap().resource_filters
    };
    // As a plugin's update does, which leaves no line in the journal.
    let updated = json!({"required":[],"write_enabling":[],"values":{"owner":["cedar","elm"]}});
    assert!(computer
        .store()
        .set_connection_filters(OWNER, "mine", &updated)
        .unwrap());
    computer.start();
    assert_eq!(filters(&computer), updated, "an older line doesn't undo it");
    assert_eq!(
        computer.store().web_search_allowance("tavily").unwrap(),
        None
    );

    computer.restore(&backup);
    assert_eq!(
        filters(&computer)["values"],
        json!({"owner":["cedar"],"repo":"first"})
    );
    assert_eq!(
        computer.store().web_search_allowance("exa").unwrap(),
        Some(20)
    );
    assert_eq!(
        computer.store().web_search_allowance("tavily").unwrap(),
        Some(4)
    );
    let restored = computer.status("mine");
    computer.start();
    assert_eq!(
        computer.status("mine"),
        restored,
        "don't replay an already restored limit again"
    );
}

#[test]
fn a_limit_that_cannot_be_journaled_does_not_commit() {
    let computer = Computer::new();
    computer
        .store()
        .set_web_search_allowance("exa", 12)
        .unwrap();
    let path = computer.scratch.join(limits_journal::NAME);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(computer.store().set_web_search_allowance("exa", 1).is_err());
    assert_eq!(
        computer.store().web_search_allowance("exa").unwrap(),
        Some(12)
    );
    assert!(check_revocation_journals(computer.scratch.path())
        .iter()
        .any(|issue| issue.path == path));
    let descriptor = plexus_store_descriptor(computer.scratch.join("store.db").to_str().unwrap());
    assert!(PlexusStore::open(&descriptor).is_err());
}

#[test]
fn a_person_removed_search_key_is_remembered_even_if_its_connection_was_lost() {
    let mut computer = Computer::new();
    let before_key = computer.back_up().with_file_name("before-key.db");
    std::fs::copy(computer.scratch.join("backup.db"), &before_key).unwrap();
    let key = web_search_auto::SearchKey {
        provider: "exa".into(),
        credential_id: "apikey:exa".into(),
        incarnation: "cedar".into(),
        record_version: 1,
    };
    computer.connect("search-key");
    computer
        .store()
        .remember_auto_search_connection(OWNER, &key, "search-key")
        .unwrap();
    let with_key = computer.back_up();
    assert!(computer
        .store()
        .revoke_connection(OWNER, "search-key")
        .unwrap());
    computer.restore(&with_key);
    assert_eq!(computer.status("search-key").0, "revoked");
    computer.restore(&before_key);
    assert!(computer
        .store()
        .auto_search_connections(OWNER)
        .unwrap()
        .is_empty());
    let reissued = web_search_auto::SearchKey {
        record_version: 2,
        ..key.clone()
    };
    assert!(computer
        .store()
        .auto_search_key_removed(OWNER, &reissued)
        .unwrap());
    let new = web_search_auto::SearchKey {
        incarnation: "birch".into(),
        ..key
    };
    assert!(!computer
        .store()
        .auto_search_key_removed(OWNER, &new)
        .unwrap());
}

#[test]
fn a_deleted_connection_comes_back_revoked_and_one_made_again_stays() {
    let mut computer = Computer::new();
    let backup = computer.back_up();
    computer.delete("mine");
    computer.restore(&backup);
    assert_eq!(computer.status("mine").0, "revoked");

    computer.delete("mine");
    // The time a connection was made tells it from the earlier one.
    std::thread::sleep(std::time::Duration::from_millis(3));
    computer.connect("mine");
    let made_again = computer.back_up();
    computer.start();
    assert_eq!(computer.status("mine").0, "active");
    computer.restore(&made_again);
    assert_eq!(computer.status("mine").0, "active");
    assert_eq!(computer.grants("mine"), 1);
}

/// A new key brings back the connection that was revoked with the old one.
#[test]
fn a_connection_made_for_the_github_key_keeps_its_own_record() {
    let mut computer = Computer::new();
    computer.connect("conn-github");
    computer.store().sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO github_key_connections(connection_id,state,changed_at_ms)
             VALUES ('conn-github','live',1)",
            [],
        )
    });
    assert!(computer
        .store()
        .revoke_connection(OWNER, "conn-github")
        .unwrap());
    assert_eq!(computer.ends_recorded(), 0);
    computer.store().sql_for_test(|conn| {
        conn.execute(
            "UPDATE connections SET status='active' WHERE connection_id='conn-github'",
            [],
        )
    });
    computer.start();
    assert_eq!(computer.status("conn-github").0, "active");
}
