//! Revoke the grants of agents that Entorhinal's shared identity log has retired.
//!
//! Agent grants are keyed on a fleet-wide agent id. A bot write needs an authorized
//! delegating session stamp, but unreachable grants are still authority on
//! record. This sweep removes them and closes retired agents' live bot paths.
//!
//! The sweep only ever narrows authority, and only on a definite answer. A
//! retired verdict revokes; a live agent, an unknown id, an unreachable
//! registry, or an unrecognised reply leaves every row as it was. An unknown id
//! may mean the local shared-log reader has not caught up, which is not a
//! retirement, and an error is no claim at all.
//!
//! Handles are disabled and outstanding approvals denied after a definite
//! retirement. Bindings and policies remain for operator inspection and repair.

use crate::agent_registry::{AgentLookup, AgentRegistry};
use crate::storage::{AuditRecord, PlexusStore};
use cortexkit_store::StoreError;

/// Hourly backstop for the coalesced Entorhinal `agents` change wake.
pub const AGENT_RETIREMENT_SWEEP_INTERVAL_MS: i64 = 60 * 60 * 1000;

/// Reason recorded on the audit row of every grant this sweep revokes.
pub const AGENT_RETIRED_REASON: &str = "agent_retired";

/// What one sweep did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetirementSweep {
    /// Agents the registry reported retired, in the order they were resolved.
    pub agents_gone: Vec<String>,
    /// Grant rows removed across all retired agents.
    pub grants_revoked: usize,
    /// Agents left untouched because the registry could not give an answer.
    pub agents_unresolved: usize,
    /// The last agent processed before an unanswered call or the pass budget.
    /// The next sweep starts just after it.
    pub stopped_at: Option<String>,
    /// Grants of retired agents whose revocation failed in the store; they are
    /// still live and the next sweep retries them.
    pub revocation_failures: usize,
}

/// Where the next sweep starts, after one stopped at an unanswered lookup.
///
/// Stopping at the first unanswered lookup bounds how long an unreachable
/// registry holds the scheduler. On its own it also let an agent whose lookup
/// always goes unanswered shield every agent after it in id order, forever.
/// Resuming just after it puts it last in the next sweep, so every other agent
/// is asked first.
#[derive(Debug, Default)]
pub struct SweepResume(std::sync::Mutex<Option<String>>);

/// Resolve every agent that holds a grant and revoke all grants of each agent
/// the registry reports retired, in agent id order.
#[cfg(any(test, feature = "test-support"))]
pub fn sweep_retired_agents(
    store: &PlexusStore,
    registry: &dyn AgentRegistry,
) -> Result<RetirementSweep, StoreError> {
    sweep_retired_agents_from(store, registry, None)
}

/// [`sweep_retired_agents`], starting just after `resume_after` (the agent a
/// previous sweep stopped at) and wrapping round to it last.
///
/// Revocation goes through [`PlexusStore::revoke_grant`], the same path an
/// operator's revoke takes: the journal line is appended before the fenced
/// transaction snapshots the row into `grant_revocations` and deletes it. Each
/// revoked grant then gets its own audit row. A failure on one grant is logged
/// and counted rather than aborting, so one bad row cannot shield the rest.
fn sweep_retired_agents_from(
    store: &PlexusStore,
    registry: &dyn AgentRegistry,
    resume_after: Option<&str>,
) -> Result<RetirementSweep, StoreError> {
    let started = std::time::Instant::now();
    sweep_retired_agents_with_budget(store, registry, resume_after, || started.elapsed())
}

fn sweep_retired_agents_with_budget(
    store: &PlexusStore,
    registry: &dyn AgentRegistry,
    resume_after: Option<&str>,
    elapsed: impl Fn() -> std::time::Duration,
) -> Result<RetirementSweep, StoreError> {
    let mut sweep = RetirementSweep::default();
    let mut agents = store.agents_holding_grants()?;
    agents.extend(store.github_handle_agents()?);
    // A Fonso that was called retired by mistake holds no grants any more, so
    // it has to be asked about for this reason alone.
    let retired = store.fleet_retired_agents()?;
    agents.extend(retired.iter().cloned());
    agents.sort();
    agents.dedup();
    if let Some(after) = resume_after {
        let start = agents.partition_point(|agent| agent.as_str() <= after);
        agents.rotate_left(start);
    }
    for (index, agent_id) in agents.iter().enumerate() {
        match check_agent(store, registry, agent_id, &retired, &mut sweep) {
            Ok(true) => {}
            Err(error) => {
                sweep.revocation_failures += 1;
                tracing::warn!(
                    target: "governance",
                    %agent_id,
                    %error,
                    "retired agent cleanup failed"
                );
            }
            Ok(false) => {
                // The sweep runs inline in the scheduler pass, and a lookup
                // that goes unanswered has already waited out the route call's
                // full timeout (30 s by default). Asking every remaining agent
                // would hold polling for that long per agent, so stop at the
                // first unanswered lookup and leave the rest to the next sweep.
                sweep.agents_unresolved += agents.len() - index;
                sweep.stopped_at = Some(agent_id.clone());
                break;
            }
        }
        if index + 1 < agents.len() && elapsed() >= std::time::Duration::from_secs(2) {
            sweep.agents_unresolved += agents.len() - index - 1;
            sweep.stopped_at = Some(agent_id.clone());
            break;
        }
    }
    Ok(sweep)
}

fn check_agent(
    store: &PlexusStore,
    registry: &dyn AgentRegistry,
    agent_id: &str,
    retired: &std::collections::BTreeSet<String>,
    sweep: &mut RetirementSweep,
) -> Result<bool, StoreError> {
    match registry.lookup(agent_id) {
        AgentLookup::Unavailable => Ok(false),
        AgentLookup::Unknown => Ok(true),
        AgentLookup::Known => {
            if retired.contains(agent_id) {
                store.set_fleet_agent_retired(agent_id, false)?;
            }
            Ok(true)
        }
        AgentLookup::Retired => {
            sweep.agents_gone.push(agent_id.to_owned());
            // First, so that a signed permission can't give back in between
            // what is revoked here.
            if !retired.contains(agent_id) {
                store.set_fleet_agent_retired(agent_id, true)?;
            }
            store.retire_github_agent(agent_id)?;
            revoke_agent(store, agent_id, sweep)?;
            Ok(true)
        }
    }
}

fn revoke_agent(
    store: &PlexusStore,
    agent_id: &str,
    sweep: &mut RetirementSweep,
) -> Result<(), StoreError> {
    for grant in store.grants_held_by_agent(agent_id)? {
        match store.revoke_grant_as(&grant.principal, &grant.grant_id, "plexus") {
            // False means the row vanished between the read and the revoke,
            // which leaves nothing to record.
            Ok(false) => {}
            Ok(true) => {
                sweep.grants_revoked += 1;
                if let Err(error) = store.append_audit(&AuditRecord::agent_retired_revocation(
                    &grant.principal,
                    agent_id,
                    &grant.connection_id,
                    &grant.grant_id,
                )) {
                    tracing::error!(
                        target: "governance",
                        principal = %grant.principal,
                        grant_id = %grant.grant_id,
                        %error,
                        "audit append failed: agent_retired revoke_grant"
                    );
                }
            }
            Err(error) => {
                sweep.revocation_failures += 1;
                tracing::error!(
                    target: "governance",
                    %agent_id,
                    grant_id = %grant.grant_id,
                    %error,
                    "retired agent grant could not be revoked"
                );
            }
        }
    }
    Ok(())
}

/// Run one sweep and write its diagnostics. Never fails: like the scheduler's
/// other housekeeping, a problem here is logged and polling carries on.
pub fn run_and_report(store: &PlexusStore, registry: &dyn AgentRegistry, resume: &SweepResume) {
    run_and_report_with_sweep(store, resume, |after| {
        sweep_retired_agents_from(store, registry, after)
    });
}

fn run_and_report_with_sweep(
    store: &PlexusStore,
    resume: &SweepResume,
    sweep: impl FnOnce(Option<&str>) -> Result<RetirementSweep, StoreError>,
) {
    let mut resume_after = resume
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let sweep = match sweep(resume_after.as_deref()) {
        Ok(sweep) => sweep,
        Err(error) => {
            tracing::warn!(target: "governance", %error, "agent retirement sweep failed");
            return;
        }
    };
    *resume_after = sweep.stopped_at.clone();
    drop(resume_after);
    if sweep.agents_unresolved > 0 {
        tracing::warn!(
            target: "governance",
            agent_count = sweep.agents_unresolved,
            "agent retirement sweep deferred agents: registry unavailable or pass budget exhausted"
        );
    }
    if sweep.grants_revoked > 0 {
        tracing::info!(
            target: "governance",
            agents_gone_count = sweep.agents_gone.len(),
            grants_revoked_count = sweep.grants_revoked,
            "agent retirement sweep revoked grants"
        );
    }
    for agent_id in &sweep.agents_gone {
        match store.github_handles_for_agent(agent_id) {
            Ok(handles) => {
                for handle in handles {
                    tracing::info!(
                        target: "governance",
                        app_handle_id = %handle.app_handle_id,
                        %agent_id,
                        status = %handle.status,
                        repositories = ?handle.repositories,
                        "github handle belongs to retired agent; rebind its repositories to a new agent"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    target: "governance",
                    %agent_id,
                    %error,
                    "agent retirement sweep could not read the agent's handles"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_registry::StubAgentRegistry;
    use crate::storage::github_store::GithubHandle;
    use crate::storage::GrantInput;
    use crate::test_scratch::Scratch;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn sweep_with_frozen_clock(
        store: &PlexusStore,
        registry: &dyn AgentRegistry,
        resume_after: Option<&str>,
    ) -> Result<RetirementSweep, StoreError> {
        // These tests check registry and revocation behavior. A slow journal
        // fsync must not make them stop before reaching the remaining agents.
        sweep_retired_agents_with_budget(store, registry, resume_after, || Duration::ZERO)
    }

    struct ReplyPeer(serde_json::Value);
    impl crate::github_identity::PrefrontalRoutePeer for ReplyPeer {
        fn call(
            &self,
            op: &str,
            params: serde_json::Value,
        ) -> Result<serde_json::Value, crate::github_identity::PrefrontalRouteError> {
            assert_eq!(op, "agent.resolve");
            let id = params["agent_id"].as_str().unwrap();
            Ok(if id == "survivor" {
                crate::agent_registry::entorhinal_reply(id, "live")
            } else {
                self.0.clone()
            })
        }
    }

    fn sweep_entorhinal_reply(reply: serde_json::Value, retired: bool, unresolved: bool) {
        let (_scratch, store) = file_store("entorhinal-sweep");
        grant(&store, "direct", "conn", "g-agent", "agent-a");
        grant(&store, "direct", "conn", "g-survivor", "survivor");
        store
            .put_github_handle(&GithubHandle {
                app_handle_id: "app-a".into(),
                agent_id: "agent-a".into(),
                app_id: 1,
                installation_id: None,
                credential_reference: "github_app:app-a".into(),
                credential_generation: 0,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "conn".into(),
            })
            .unwrap();
        let registry = crate::agent_registry::EntorhinalAgentRegistry::new(std::sync::Arc::new(
            ReplyPeer(reply),
        ));
        let sweep = sweep_with_frozen_clock(&store, &registry, None).unwrap();
        assert_eq!(sweep.grants_revoked, usize::from(retired));
        assert_eq!(sweep.agents_unresolved > 0, unresolved);
        assert_eq!(
            store.grants_held_by_agent("agent-a").unwrap().len(),
            usize::from(!retired)
        );
        assert_eq!(
            store.github_handles_for_agent("agent-a").unwrap()[0].status,
            if retired { "disabled" } else { "enabled" }
        );
        let survivor = store.grants_held_by_agent("survivor").unwrap();
        assert_eq!(
            survivor.len(),
            1,
            "a merge must neither transfer nor revoke the survivor's authority"
        );
        assert_eq!(survivor[0].grant_id, "g-survivor");
    }

    #[test]
    fn entorhinal_retired_revokes_and_disables_bot() {
        sweep_entorhinal_reply(
            crate::agent_registry::entorhinal_reply("agent-a", "retired"),
            true,
            false,
        );
    }

    #[test]
    fn entorhinal_merged_revokes_without_transferring_authority() {
        sweep_entorhinal_reply(
            crate::agent_registry::entorhinal_reply("agent-a", "merged"),
            true,
            false,
        );
    }

    #[test]
    fn entorhinal_live_changes_nothing() {
        sweep_entorhinal_reply(
            crate::agent_registry::entorhinal_reply("agent-a", "live"),
            false,
            false,
        );
    }

    #[test]
    fn entorhinal_unknown_changes_nothing() {
        sweep_entorhinal_reply(
            crate::agent_registry::entorhinal_reply("agent-a", "unknown"),
            false,
            false,
        );
    }

    #[test]
    fn malformed_entorhinal_retirement_preserves_grants_and_bot() {
        let reply = crate::agent_registry::entorhinal_reply("agent-a", "retired");
        let mut missing = reply.clone();
        missing["result"].as_object_mut().unwrap().remove("gone");
        let mut wrong_echo = reply;
        wrong_echo["result"]["agent_id"] = serde_json::json!("other");
        for reply in [missing, wrong_echo] {
            sweep_entorhinal_reply(reply, false, true);
        }
    }

    #[test]
    fn shared_resume_serializes_entire_retirement_passes() {
        struct BlockingRegistry {
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl AgentRegistry for BlockingRegistry {
            fn lookup(&self, _: &str) -> AgentLookup {
                self.entered.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                AgentLookup::Unknown
            }
        }
        let (_scratch, store) = file_store("retirement-serialized");
        grant(&store, "direct", "conn", "grant", "agent");
        let store = std::sync::Arc::new(store);
        let resume = std::sync::Arc::new(SweepResume::default());
        let (entered, entering) = std::sync::mpsc::channel();
        let (release, releasing) = std::sync::mpsc::channel();
        let registry = std::sync::Arc::new(BlockingRegistry {
            entered,
            release: std::sync::Mutex::new(releasing),
        });
        let spawn = || {
            let (store, resume, registry) = (store.clone(), resume.clone(), registry.clone());
            std::thread::spawn(move || run_and_report(&store, registry.as_ref(), &resume))
        };
        let first = spawn();
        entering.recv_timeout(crate::bounded::HANG_GUARD).unwrap();
        let second = spawn();
        let overlapped = entering
            .recv_timeout(std::time::Duration::from_millis(50))
            .is_ok();
        release.send(()).unwrap();
        release.send(()).unwrap();
        first.join().unwrap();
        second.join().unwrap();
        assert!(
            !overlapped,
            "a second sweep entered the registry before the first pass released its lock"
        );
    }

    /// A file-backed store, because the revocation journal only exists beside
    /// a database file.
    fn file_store(label: &str) -> (Scratch, PlexusStore) {
        let scratch = Scratch::database(label);
        let descriptor = StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: label.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: scratch.path().to_string_lossy().into_owned(),
            },
        };
        let store = crate::test_scratch::open_store(&descriptor).expect("open store");
        (scratch, store)
    }

    fn journal_path(scratch: &Scratch) -> PathBuf {
        scratch.path().with_file_name(crate::grant_journal::NAME)
    }

    fn grant(store: &PlexusStore, principal: &str, connection: &str, id: &str, agent: &str) {
        store
            .insert_agent_grant_for_test(
                &GrantInput {
                    grant_id: id.into(),
                    principal: principal.into(),
                    connection_id: connection.into(),
                    grantee_principal: crate::github::AFT_PRINCIPAL.into(),
                    risk_ceiling: "write".into(),
                    action_selectors: vec!["github.issue.comment".into()],
                    authority_kind: crate::governance::AUTHORITY_INVOKE.into(),
                    expires_at: None,
                },
                agent,
            )
            .expect("insert agent grant");
    }

    #[test]
    fn retirement_pass_budget_resumes_without_waiting_on_every_agent() {
        let (_scratch, store) = file_store("retirement-budget");
        grant(&store, "direct", "connection", "grant-a", "agent-a");
        grant(&store, "direct", "connection", "grant-z", "agent-z");
        let registry = StubAgentRegistry::with_default_response(AgentLookup::Known);
        let at_budget = || Duration::from_secs(2);
        let first = sweep_retired_agents_with_budget(&store, &registry, None, at_budget).unwrap();
        assert_eq!(first.stopped_at.as_deref(), Some("agent-a"));
        assert_eq!(first.agents_unresolved, 1);
        assert_eq!(registry.requests(), ["agent-a"]);
        sweep_retired_agents_with_budget(&store, &registry, first.stopped_at.as_deref(), at_budget)
            .unwrap();
        assert_eq!(registry.requests(), ["agent-a", "agent-z"]);
    }

    #[test]
    fn one_retirement_cleanup_failure_does_not_block_later_agents() {
        let (scratch, store) = file_store("retirement-failure");
        grant(&store, "direct", "connection", "grant-a", "agent-a");
        grant(&store, "direct", "connection", "grant-z", "agent-z");
        store
            .put_github_handle(&GithubHandle {
                app_handle_id: "app-a".into(),
                agent_id: "agent-a".into(),
                app_id: 1,
                installation_id: None,
                credential_reference: "github_app:app-a".into(),
                credential_generation: 0,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "connection".into(),
            })
            .unwrap();
        rusqlite::Connection::open(scratch.path()).unwrap().execute_batch("CREATE TRIGGER fail_retirement BEFORE UPDATE ON github_app_handle WHEN OLD.agent_id='agent-a' BEGIN SELECT RAISE(FAIL,'unavailable'); END;").unwrap();
        let registry = StubAgentRegistry::with_default_response(AgentLookup::Retired);
        let sweep = sweep_with_frozen_clock(&store, &registry, None).unwrap();
        assert_eq!(sweep.revocation_failures, 1);
        assert_eq!(sweep.grants_revoked, 1);
        assert!(store.grants_held_by_agent("agent-z").unwrap().is_empty());
    }

    fn retirement_audit_rows(
        store: &PlexusStore,
        principal: &str,
    ) -> Vec<crate::storage::AuditRow> {
        store
            .list_audit(principal)
            .expect("list audit")
            .into_iter()
            .filter(|row| row.reason_code == AGENT_RETIRED_REASON)
            .collect()
    }

    /// Every file in the store's directory, by name, with its bytes.
    ///
    /// SQLite's `-shm` file is left out: it is the write-ahead log's shared
    /// memory index, and a plain read records its read position there, so it
    /// changes on any query. The database, its log, and the revocation journal
    /// are what hold data.
    fn directory_bytes(directory: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
            .expect("read store directory")
            .filter(|entry| {
                !entry.as_ref().is_ok_and(|entry| {
                    let name = entry.file_name();
                    // A held lease's byte-range lock prevents raw reads on Windows.
                    // The lease coordinates writers; it does not hold store contents.
                    (cfg!(windows)
                        && Path::new(&name)
                            .extension()
                            .is_some_and(|ext| ext == "lease"))
                        || name.to_string_lossy().ends_with("-shm")
                })
            })
            .map(|entry| {
                let entry = entry.expect("directory entry");
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    std::fs::read(entry.path()).expect("read store file"),
                )
            })
            .collect();
        files.sort();
        files
    }

    /// Names of the files that were added, removed, or rewritten between two
    /// [`directory_bytes`] readings, so a failure names the file, not a byte dump.
    fn changed_files(before: &[(String, Vec<u8>)], after: &[(String, Vec<u8>)]) -> Vec<String> {
        let mut names: Vec<String> = before
            .iter()
            .chain(after)
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names.dedup();
        names
            .into_iter()
            .filter(|name| {
                let find = |files: &[(String, Vec<u8>)]| {
                    files
                        .iter()
                        .find(|(file, _)| file == name)
                        .map(|(_, bytes)| bytes.clone())
                };
                find(before) != find(after)
            })
            .collect()
    }

    #[test]
    fn a_retired_agent_loses_every_grant_through_the_journalled_revocation_path() {
        let (scratch, store) = file_store("agent-retirement-gone");
        grant(
            &store,
            "direct",
            "github-handle-a",
            "grant-gone-1",
            "agent-gone",
        );
        grant(
            &store,
            "direct",
            "github-handle-b",
            "grant-gone-2",
            "agent-gone",
        );
        grant(
            &store,
            "other",
            "github-handle-c",
            "grant-gone-3",
            "agent-gone",
        );
        grant(
            &store,
            "direct",
            "github-handle-a",
            "grant-live",
            "agent-live",
        );
        store
            .put_github_handle(&GithubHandle {
                app_handle_id: "handle-gone".into(),
                agent_id: "agent-gone".into(),
                app_id: 1,
                installation_id: None,
                credential_reference: "github_app:gone".into(),
                credential_generation: 0,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "github-handle-a".into(),
            })
            .expect("handle");
        let db = rusqlite::Connection::open(scratch.path()).unwrap();
        for status in ["pending", "approved"] {
            db.execute("INSERT INTO action_requests(request_id,principal,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,agent_id) VALUES (?1,'direct','github-handle-a','write','{}','schema','direct',?1,9999999999999,1,'agent-gone')",[status]).unwrap();
        }
        let registry = StubAgentRegistry::with_default_response(AgentLookup::Known);
        registry.set_response("agent-gone", AgentLookup::Retired);

        let sweep = sweep_with_frozen_clock(&store, &registry, None).expect("sweep");

        assert_eq!(sweep.agents_gone, vec!["agent-gone".to_string()]);
        assert_eq!(sweep.grants_revoked, 3);
        assert!(
            store.grants_held_by_agent("agent-gone").unwrap().is_empty(),
            "a retired agent kept a grant row"
        );
        assert_eq!(
            store.grants_held_by_agent("agent-live").unwrap().len(),
            1,
            "a live agent's grant was touched"
        );
        // The snapshot: each revoked grant reappears as a revoked record.
        for (principal, connection, id) in [
            ("direct", "github-handle-a", "grant-gone-1"),
            ("direct", "github-handle-b", "grant-gone-2"),
            ("other", "github-handle-c", "grant-gone-3"),
        ] {
            let record = store
                .list_grants(principal, connection)
                .unwrap()
                .into_iter()
                .find(|record| record.grant_id == id)
                .unwrap_or_else(|| panic!("no grant_revocations snapshot for {id}"));
            assert!(
                record.revoked_at_ms.is_some(),
                "{id} was not snapshotted as revoked"
            );
        }
        let live = store
            .list_grants("direct", "github-handle-a")
            .unwrap()
            .into_iter()
            .find(|record| record.grant_id == "grant-live")
            .expect("live grant");
        assert!(
            live.revoked_at_ms.is_none(),
            "the live agent's grant was revoked"
        );
        // The journal: one line per revoked grant, and none for the live one.
        let mut journalled: Vec<String> = crate::grant_journal::read(&journal_path(&scratch))
            .expect("read journal")
            .into_iter()
            .map(|entry| entry.grant_id)
            .collect();
        journalled.sort();
        assert_eq!(journalled, ["grant-gone-1", "grant-gone-2", "grant-gone-3"]);
        // The audit: one row per grant, attributed to the retired agent.
        let direct = retirement_audit_rows(&store, "direct");
        assert_eq!(direct.len(), 2, "{direct:?}");
        assert_eq!(retirement_audit_rows(&store, "other").len(), 1);
        assert!(direct
            .iter()
            .all(|row| row.agent_id.as_deref() == Some("agent-gone")));
        // A definite retirement closes its live bot path but retains the binding.
        let handles = store.github_handles_for_agent("agent-gone").unwrap();
        assert_eq!(handles.len(), 1);
        assert_eq!(handles[0].status, "disabled");
        let denied: i64 = db.query_row("SELECT COUNT(*) FROM action_requests WHERE agent_id='agent-gone' AND status='denied'",[],|row|row.get(0)).unwrap();
        assert_eq!(denied, 2);
        assert_eq!(
            sweep_with_frozen_clock(&store, &registry, None)
                .unwrap()
                .agents_gone,
            ["agent-gone"]
        );
    }

    #[test]
    fn an_unavailable_registry_or_an_unknown_agent_changes_nothing() {
        let (scratch, store) = file_store("agent-retirement-no-answer");
        grant(
            &store,
            "direct",
            "conn",
            "grant-unavailable",
            "agent-unavailable",
        );
        // Named to sort before the unavailable agent: the sweep resolves
        // agents in id order and stops at the first unanswered lookup, so this
        // one has to come first to be resolved at all.
        grant(
            &store,
            "direct",
            "conn",
            "grant-unknown",
            "agent-answered-unknown",
        );
        let registry = StubAgentRegistry::with_default_response(AgentLookup::Known);
        registry.set_response("agent-unavailable", AgentLookup::Unavailable);
        registry.set_response("agent-answered-unknown", AgentLookup::Unknown);
        let before = directory_bytes(scratch.owned_directory());

        let sweep = sweep_with_frozen_clock(&store, &registry, None).expect("sweep");

        assert_eq!(
            registry.requests(),
            ["agent-answered-unknown", "agent-unavailable"],
            "both agents must have been resolved for this to prove anything"
        );
        // The byte comparison comes before the counters, so a sweep that
        // wrongly revokes is caught by what it did to the store, not only by
        // what it reported.
        let after = directory_bytes(scratch.owned_directory());
        assert_eq!(
            changed_files(&before, &after),
            Vec::<String>::new(),
            "the store changed without a retired verdict"
        );
        assert_eq!(sweep.agents_unresolved, 1);
        assert_eq!(sweep.grants_revoked, 0);
        assert!(sweep.agents_gone.is_empty());
        assert_eq!(store.agents_holding_grants().unwrap().len(), 2);
    }

    /// An unresponsive registry costs the scheduler one call timeout per sweep,
    /// not one per agent: the sweep stops at the first unanswered lookup, asks
    /// no one else, and revokes nothing, even for an agent that is retired.
    #[test]
    fn the_sweep_stops_at_the_first_unanswered_lookup() {
        let (_scratch, store) = file_store("agent-retirement-stop");
        grant(&store, "direct", "conn", "grant-a", "agent-a-unavailable");
        grant(&store, "direct", "conn", "grant-b", "agent-b-retired");
        grant(&store, "direct", "conn", "grant-c", "agent-c-known");
        let registry = StubAgentRegistry::with_default_response(AgentLookup::Known);
        registry.set_response("agent-a-unavailable", AgentLookup::Unavailable);
        registry.set_response("agent-b-retired", AgentLookup::Retired);

        let sweep = sweep_with_frozen_clock(&store, &registry, None).expect("sweep");

        assert_eq!(
            registry.requests(),
            ["agent-a-unavailable"],
            "the sweep asked the registry again after an unanswered lookup"
        );
        assert_eq!(sweep.agents_unresolved, 3);
        assert_eq!(sweep.grants_revoked, 0);
        assert_eq!(
            store.grants_held_by_agent("agent-b-retired").unwrap().len(),
            1,
            "a grant was revoked in a sweep that stopped before reaching it"
        );
    }

    /// An agent whose lookup always goes unanswered must not shield the agents
    /// after it in id order: the next sweep starts just after it, so every
    /// other agent is asked first and it is asked last. Each sweep still stops
    /// at its first unanswered lookup.
    #[test]
    fn the_next_sweep_resumes_after_the_agent_it_stopped_at() {
        let (_scratch, store) = file_store("agent-retirement-resume");
        grant(&store, "direct", "conn", "grant-a", "agent-a-unavailable");
        grant(&store, "direct", "conn", "grant-b", "agent-b-retired");
        grant(&store, "direct", "conn", "grant-c", "agent-c-known");
        let registry = StubAgentRegistry::with_default_response(AgentLookup::Known);
        registry.set_response("agent-a-unavailable", AgentLookup::Unavailable);
        registry.set_response("agent-b-retired", AgentLookup::Retired);
        let resume = SweepResume::default();

        let run = || {
            run_and_report_with_sweep(&store, &resume, |after| {
                sweep_with_frozen_clock(&store, &registry, after)
            });
        };
        run();
        assert_eq!(registry.requests(), ["agent-a-unavailable"]);
        run();

        assert_eq!(
            registry.requests(),
            [
                "agent-a-unavailable",
                "agent-b-retired",
                "agent-c-known",
                "agent-a-unavailable"
            ],
            "the second sweep must ask every other agent before the stuck one"
        );
        assert!(
            store
                .grants_held_by_agent("agent-b-retired")
                .unwrap()
                .is_empty(),
            "the retired agent behind the stuck one was never revoked"
        );
        let sweep =
            sweep_with_frozen_clock(&store, &registry, Some("agent-a-unavailable")).unwrap();
        assert_eq!(sweep.stopped_at.as_deref(), Some("agent-a-unavailable"));
        assert_eq!(sweep.agents_unresolved, 1);
    }
}
