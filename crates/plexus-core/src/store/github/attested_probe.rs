use super::{GithubHandle, PlexusStore};
use cortexkit_store::StoreError;
use rusqlite::{params, OptionalExtension};

pub(crate) struct ImportedIdentity {
    pub(crate) app_id: i64,
    pub(crate) agent: String,
    pub(crate) enabled: bool,
    pub(crate) next_probe_at_ms: Option<i64>,
}

pub(crate) struct ProbeClaim {
    pub(crate) credential_generation: i64,
    handle_generation: i64,
    next_probe_at_ms: i64,
}

impl PlexusStore {
    /// Reserve the next interval before contacting GitHub so another wake or a
    /// restart cannot cause a second attempt during that interval.
    pub(crate) fn claim_attested_probe(
        &self,
        handle: &GithubHandle,
        now: i64,
        next_probe_at_ms: i64,
    ) -> Result<Option<ProbeClaim>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            if super::agent_move::bot_setup_gate(conn, &handle.agent_id)?.is_some() {
                return Ok(None);
            }
            let claim = conn.query_row(
                "SELECT h.credential_generation,h.app_handle_generation
                 FROM github_attested_probe p JOIN github_app_handle h USING (app_handle_id)
                 JOIN connections c ON c.principal=h.connection_principal AND c.connection_id=h.connection_id
                 WHERE p.app_handle_id=?1 AND h.credential_reference=?2 AND h.app_id=?3 AND h.agent_id=?4
                       AND h.status='disabled' AND c.status='active'
                       -- One later than the next can be was planned with a wrong clock.
                       AND (p.next_probe_at_ms<=?5 OR p.next_probe_at_ms>?6)",
                params![handle.app_handle_id, handle.credential_reference, handle.app_id, handle.agent_id, now,
                    next_probe_at_ms],
                |row| Ok(ProbeClaim {
                    credential_generation: row.get(0)?, handle_generation: row.get(1)?, next_probe_at_ms,
                }),
            ).optional()?;
            if claim.is_some() {
                conn.execute(
                    "UPDATE github_attested_probe SET next_probe_at_ms=?2 WHERE app_handle_id=?1",
                    params![handle.app_handle_id, next_probe_at_ms],
                )?;
            }
            Ok(claim)
        })
    }

    /// A successful read cannot undo an intentional disable or an intervening
    /// handle/credential replacement. Publish proof and consume the marker together.
    pub(crate) fn complete_attested_probe(
        &self,
        handle: &GithubHandle,
        claim: ProbeClaim,
        proven_at: i64,
    ) -> Result<bool, StoreError> {
        let wrote = self.inner.with_overview_write(|conn| {
            if super::agent_move::bot_setup_gate(conn, &handle.agent_id)?.is_some() {
                return Ok(false);
            }
            let wrote = conn.execute(
                "UPDATE github_app_handle SET status='enabled',proven_at=?2
                 WHERE app_handle_id=?1 AND app_handle_generation=?3 AND credential_generation=?4
                   AND status='disabled' AND credential_reference=?5 AND app_id=?6 AND agent_id=?7
                   AND EXISTS (SELECT 1 FROM github_attested_probe p WHERE p.app_handle_id=?1 AND p.next_probe_at_ms=?8)
                   AND EXISTS (SELECT 1 FROM connections c WHERE c.principal=github_app_handle.connection_principal
                                 AND c.connection_id=github_app_handle.connection_id AND c.status='active')",
                params![handle.app_handle_id, proven_at, claim.handle_generation, claim.credential_generation,
                    handle.credential_reference, handle.app_id, handle.agent_id, claim.next_probe_at_ms],
            )? != 0;
            if wrote {
                conn.execute("DELETE FROM github_attested_probe WHERE app_handle_id=?1", [&handle.app_handle_id])?;
            }
            Ok(wrote)
        })?;
        if wrote {
            self.wake_github_bot_package();
        }
        Ok(wrote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    fn pending_handle(store: &PlexusStore) -> GithubHandle {
        let handle = GithubHandle {
            app_handle_id: "pending".into(),
            agent_id: "agent-pending".into(),
            app_id: 42,
            installation_id: None,
            credential_reference: "github_app:pending".into(),
            credential_generation: 0,
            status: "disabled".into(),
            proven_at: None,
            connection_principal: "direct".into(),
            connection_id: "github-handle-pending".into(),
        };
        store
            .insert_connection(
                "direct",
                &handle.connection_id,
                "github_rest",
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
        store.put_github_handle(&handle).unwrap();
        store.sql_for_test(|conn| {
            conn.execute("INSERT INTO github_attested_probe VALUES ('pending',1)", [])
        });
        handle
    }

    /// A move that arrives before or during the installation read. The staged
    /// bot's rows must stay as they are until the move is activated.
    #[test]
    fn an_arriving_bot_is_neither_claimed_for_a_probe_nor_enabled_by_one() {
        for during_the_read in [false, true] {
            let scratch = crate::test_scratch::Scratch::database("attested-probe-move");
            let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
                scratch.to_str().unwrap(),
            ))
            .unwrap();
            let handle = pending_handle(&store);
            let stage = || {
                store.sql_for_test(|conn| {
                    conn.execute(
                        "INSERT INTO agent_moves(cut_id,agent_id,side,step,refs)
                         VALUES ('cut-1','agent-pending','receiver','imported','[]')",
                        [],
                    )
                });
            };
            if during_the_read {
                let claim = store
                    .claim_attested_probe(&handle, 1, 901)
                    .unwrap()
                    .unwrap();
                stage();
                assert!(!store.complete_attested_probe(&handle, claim, 2).unwrap());
            } else {
                stage();
                assert!(store
                    .claim_attested_probe(&handle, 1, 901)
                    .unwrap()
                    .is_none());
            }
            let (stored, _) = store
                .github_handle_and_bindings("pending")
                .unwrap()
                .unwrap();
            assert_eq!(stored.status, "disabled");
            assert!(stored.proven_at.is_none());
        }
    }

    /// The caller found the Fonso here and then the move arrived or began. An
    /// installation that can't be read must not leave a disabled handle either.
    #[test]
    fn an_import_that_passed_its_checks_still_stops_at_a_move() {
        use crate::credentials::InstallationRepositories;
        use crate::github::control::{AttestedApp, InstallationReader};
        struct Installation(bool);
        impl InstallationReader for Installation {
            fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
                if self.0 {
                    Ok(InstallationRepositories::selected(["org/one"]))
                } else {
                    Err("installation_repositories_github_unavailable".into())
                }
            }
        }
        let app = AttestedApp {
            slug: "arriving",
            agent: "agent-arriving",
            app_id: 42,
        };
        for (side, step, handle, code) in [
            ("receiver", "imported", None, "agent_moving"),
            ("source", "prepared", None, "agent_moving"),
            ("source", "released", Some("arriving"), "agent_moved"),
        ] {
            for readable in [true, false] {
                let scratch = crate::test_scratch::Scratch::database("attested-import-move");
                let store = crate::test_scratch::open_store(
                    &crate::storage::plexus_store_descriptor(scratch.to_str().unwrap()),
                )
                .unwrap();
                store.sql_for_test(|conn| {
                    conn.execute(
                        "INSERT INTO agent_moves(cut_id,agent_id,side,step,refs,app_handle_id)
                         VALUES ('cut-1','agent-arriving',?1,?2,'[]',?3)",
                        params![side, step, handle],
                    )
                });
                let refused = app
                    .import(&store, &Installation(readable), 1, &|| true)
                    .err()
                    .expect("a move stops the import");
                assert_eq!(refused, code, "{step}");
                assert!(store
                    .github_handle_and_bindings("arriving")
                    .unwrap()
                    .is_none());
            }
        }
    }

    #[test]
    fn intentional_disable_removes_retry_eligibility_even_during_a_probe() {
        let scratch = crate::test_scratch::Scratch::database("attested-probe-disable");
        let store = crate::test_scratch::open_store(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "attested-probe-disable".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: scratch.path().to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        let handle = GithubHandle {
            app_handle_id: "pending".into(),
            agent_id: "agent-pending".into(),
            app_id: 42,
            installation_id: None,
            credential_reference: "github_app:pending".into(),
            credential_generation: 0,
            status: "disabled".into(),
            proven_at: None,
            connection_principal: "direct".into(),
            connection_id: "github-handle-pending".into(),
        };
        store
            .insert_connection(
                "direct",
                &handle.connection_id,
                "github_rest",
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
        let seed_pending = || {
            store.put_github_handle(&handle).unwrap();
            store
                .inner
                .with_conn_fenced(|conn| {
                    conn.execute("INSERT INTO github_attested_probe VALUES ('pending',1)", [])
                })
                .unwrap();
        };
        fn assert_no_marker(store: &PlexusStore) {
            let markers: i64 = store
                .inner
                .with_read(|conn| {
                    conn.query_row("SELECT COUNT(*) FROM github_attested_probe", [], |row| {
                        row.get(0)
                    })
                })
                .unwrap();
            assert_eq!(markers, 0);
        }

        seed_pending();
        let claim = store
            .claim_attested_probe(&handle, 1, 901)
            .unwrap()
            .unwrap();
        // An operator may disable a handle before its first successful proof.
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE github_app_handle SET status='disabled' WHERE app_handle_id='pending'",
                    [],
                )
            })
            .unwrap();
        assert_no_marker(&store);
        assert!(!store.complete_attested_probe(&handle, claim, 2).unwrap());
        assert!(store
            .claim_attested_probe(&handle, 1_000, 1_900)
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .github_handle_and_bindings("pending")
                .unwrap()
                .unwrap()
                .0
                .status,
            "disabled"
        );

        seed_pending();
        assert!(store.take_github_bot_binding_wake());
        store.retire_github_agent(&handle.agent_id).unwrap();
        assert!(
            store.take_github_bot_binding_wake(),
            "retirement must wake the reconciler"
        );
        assert_no_marker(&store);

        seed_pending();
        store
            .inner
            .with_conn_fenced(|conn| {
                conn.execute(
                    "DELETE FROM github_app_handle WHERE app_handle_id='pending'",
                    [],
                )
            })
            .unwrap();
        assert_no_marker(&store);

        seed_pending();
        assert!(store.take_github_bot_binding_wake());
        let claim = store
            .claim_attested_probe(&handle, 1, 901)
            .unwrap()
            .unwrap();
        assert!(!store.take_github_bot_binding_wake());
        assert!(store.complete_attested_probe(&handle, claim, 2).unwrap());
        assert!(
            store.take_github_bot_binding_wake(),
            "an enabled handle must wake the reconciler"
        );
    }

    /// The bindings list leaves out disabled bots, so its generation has to
    /// move when a bot appears in it or leaves it, and only then.
    #[test]
    fn enabling_and_disabling_a_bot_moves_the_generation_of_the_bindings_list() {
        let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        let handle = pending_handle(&store);
        let mut last = store.github_repo_binding_generation().unwrap();
        let mut moved = || {
            let now = store.github_repo_binding_generation().unwrap();
            now != std::mem::replace(&mut last, now)
        };
        let claim = store.claim_attested_probe(&handle, 1, 901).unwrap();
        assert!(!moved(), "a probe that only starts changes no bot");
        assert!(store
            .complete_attested_probe(&handle, claim.unwrap(), 2)
            .unwrap());
        assert!(moved(), "the bot is in the list now");
        store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE github_app_handle SET proven_at=3, status=status",
                [],
            )
        });
        assert!(!moved(), "a newer proof changes no bot");
        store.retire_github_agent(&handle.agent_id).unwrap();
        assert!(moved(), "the bot left the list");
        store.retire_github_agent(&handle.agent_id).unwrap();
        assert!(!moved(), "it was disabled before");
    }
}
