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
