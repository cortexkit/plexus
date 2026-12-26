use super::*;
use crate::credentials::{CkcredRouteError, InstallationRepositories};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    sync::{atomic::Ordering, Mutex},
};

mod bot_grants;
mod one_card;

const AGENT: &str = "agent_4444444444444444";
const REPO: &str = "octo-owner/new-repo";
const SLUG: &str = "plex-alfonso";
const NOW: i64 = 1_794_355_300_123;

#[test]
fn only_a_transport_failure_that_can_pass_is_asked_again_soon() {
    for code in [
        "unknown_method",
        "invalid_params",
        "invalid_request",
        "flow_scopes_unsupported",
        "invalid_control_body",
        "unknown_module",
    ] {
        assert!(!Failure::Transport(code.into()).ends_by_itself(), "{code}");
    }
    assert!(Failure::Transport("route_closed".into()).ends_by_itself());
}

#[derive(Default)]
struct Vault {
    calls: Mutex<Vec<(String, Value)>>,
    list: one_card::ListVault,
    long_lists: std::sync::atomic::AtomicBool,
    /// The answer to `manifest.propose_groups`. A vault without one is old.
    groups: Mutex<Option<Result<Value, CkcredRouteError>>>,
}
impl CkcredRoutePeer for Vault {
    fn takes_long_binding_lists(&self) -> bool {
        self.long_lists.load(Ordering::SeqCst)
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.into(), params.clone()));
        if method == "credential.installation_repositories" {
            assert_eq!(
                params,
                json!({"credential_id":format!("github_app:{SLUG}")})
            );
            return Ok(json!({"result":{
                "repository_selection":"selected","total_count":1,
                "repositories":[{"full_name":REPO,"private":false}]
            }}));
        }
        if method == "manifest.propose_bindings" {
            return self.list.answer(&params);
        }
        if method == "manifest.propose_groups" {
            assert_eq!(params, json!({}));
            let groups = self.groups.lock().unwrap().clone();
            return groups.unwrap_or_else(|| Ok(json!({"code":"unknown_method"})));
        }
        panic!("unexpected question: {method}")
    }
}

struct Reader {
    calls: Cell<usize>,
    snapshots: RefCell<Vec<InstallationRepositories>>,
    fail_handle: RefCell<Option<String>>,
    fail_with: Cell<Option<&'static str>>,
    move_away: RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>>,
}
impl Reader {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
            snapshots: RefCell::new(vec![listing(&[REPO])]),
            fail_handle: Default::default(),
            fail_with: Cell::new(None),
            move_away: Default::default(),
        }
    }
}
impl InstallationReader for Reader {
    fn repositories(&self, credential_id: &str) -> Result<InstallationRepositories, String> {
        self.calls.set(self.calls.get() + 1);
        if let Some(code) = self.fail_with.get() {
            return Err(code.into());
        }
        if self.fail_handle.borrow().as_deref() == Some(credential_id) {
            return Err("installation_repositories_github_unavailable".into());
        }
        if let Some(here) = self.move_away.borrow().as_ref() {
            here.store(false, Ordering::SeqCst);
        }
        self.snapshots
            .borrow()
            .first()
            .cloned()
            .ok_or("installation_repositories_unavailable".into())
    }
}
fn listing(repos: &[&str]) -> InstallationRepositories {
    InstallationRepositories::selected(repos.iter().copied())
}
fn handle() -> GithubHandle {
    GithubHandle {
        app_handle_id: SLUG.into(),
        agent_id: AGENT.into(),
        app_id: 4617236,
        installation_id: Some(1),
        credential_reference: format!("github_app:{SLUG}"),
        credential_generation: 1,
        status: "enabled".into(),
        proven_at: None,
        connection_principal: "direct".into(),
        connection_id: "handle-connection".into(),
    }
}
fn store() -> PlexusStore {
    let store = crate::test_scratch::open_store(&StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: crate::storage::new_id("manifest-binding"),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: crate::test_scratch::store_path(),
        },
    })
    .unwrap();
    store
        .insert_connection(
            "direct",
            "handle-connection",
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    store.put_github_handle(&handle()).unwrap();
    store
}
struct Fixture {
    store: PlexusStore,
    vault: Vault,
    reader: Reader,
    lives_here: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Fonsos that Agents and Projects places on another computer.
    elsewhere: std::rc::Rc<RefCell<BTreeSet<String>>>,
    gate: Box<dyn Fn(&str) -> bool>,
    /// Agents and Projects, which answers nothing until a test fills it.
    registry: std::sync::Arc<one_card::Registry>,
    agent_projects: AgentProjects,
    repository_registry: crate::repository_ownership::EntorhinalRepositoryRegistry,
    progress: Progress,
}
impl Fixture {
    fn new() -> Self {
        let lives_here = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let gate = lives_here.clone();
        let elsewhere = std::rc::Rc::new(RefCell::new(BTreeSet::<String>::new()));
        let remote = elsewhere.clone();
        let registry = std::sync::Arc::new(one_card::Registry::default());
        Self {
            store: store(),
            vault: Vault::default(),
            reader: Reader::new(),
            lives_here,
            elsewhere,
            gate: Box::new(move |agent| {
                gate.load(Ordering::SeqCst) && !remote.borrow().contains(agent)
            }),
            agent_projects: AgentProjects::new(Some(registry.clone())),
            repository_registry: crate::repository_ownership::EntorhinalRepositoryRegistry::new(
                registry.clone(),
            ),
            registry,
            progress: Progress::default(),
        }
    }
    fn pass(&mut self) -> DiscoveryPass<'_> {
        DiscoveryPass {
            store: &self.store,
            vault: &self.vault,
            reader: &self.reader,
            lives_here: self.gate.as_ref(),
            agent_projects: &self.agent_projects,
            repository_registry: Some(&self.repository_registry),
            progress: &mut self.progress,
        }
    }
    fn discover(&mut self) {
        self.pass().discover(NOW).unwrap();
    }
    fn record(&self) -> BindingRecord {
        self.store
            .github_manifest_bindings()
            .unwrap()
            .pop()
            .unwrap()
    }
    fn bound(&self) -> bool {
        self.store
            .github_manifest_repository_handle(REPO)
            .unwrap()
            .is_some()
    }
    fn add_earlier_handle(&self) -> GithubHandle {
        let mut earlier = handle();
        earlier.app_handle_id = "aaa".into();
        earlier.agent_id = "agent_5555555555555555".into();
        earlier.credential_reference = "github_app:aaa".into();
        earlier.connection_id = "earlier-handle-connection".into();
        self.store
            .insert_connection(
                "direct",
                &earlier.connection_id,
                "github_rest",
                "active",
                &json!({}),
            )
            .unwrap();
        self.store.put_github_handle(&earlier).unwrap();
        earlier
    }

    fn record_for(&self, handle: &GithubHandle, repository: &str) -> BindingRecord {
        self.store
            .github_manifest_bindings()
            .unwrap()
            .into_iter()
            .find(|r| r.app_handle_id == handle.app_handle_id && r.repository == repository)
            .unwrap()
    }
}

fn assert_withdrawn(record: &BindingRecord) {
    assert_eq!(record.state, "observed");
    assert_eq!(record.proposal_id, None);
    assert_eq!(record.card_id, None);
    assert!(record.present);
}

#[test]
fn installation_listing_does_not_prepare_an_app_credential() {
    let store = store();
    bot_grants::enter_grants_mode(&store);
    let vault = std::sync::Arc::new(Vault::default());
    let reader = crate::github::control::VaultInstallationReader::new(vault.clone());
    let mut progress = Progress::default();
    DiscoveryPass {
        store: &store,
        vault: vault.as_ref(),
        reader: &reader,
        lives_here: &|_: &str| true,
        agent_projects: &AgentProjects::new(None),
        repository_registry: None,
        progress: &mut progress,
    }
    .discover(NOW)
    .unwrap();
    let calls = vault.calls.lock().unwrap();
    assert!(calls
        .iter()
        .any(|(method, _)| method == "credential.installation_repositories"));
    assert!(calls
        .iter()
        .all(|(method, _)| method != "credential.get_scoped"));
}

/// Two computers can hold the same bots. Only the one where a Fonso lives reads
/// its installation, and a bot elsewhere doesn't hold back the others.
#[test]
fn a_bot_is_read_and_asked_for_only_where_its_fonso_lives() {
    let mut f = bot_grants::grants_mode();
    let earlier = f.add_earlier_handle();
    f.elsewhere.borrow_mut().insert(earlier.agent_id.clone());
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
    assert_eq!(f.record().agent_id, AGENT);

    f.elsewhere.borrow_mut().insert(AGENT.into());
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
}

#[test]
fn a_disabled_bot_is_not_read() {
    let mut f = bot_grants::grants_mode();
    let mut disabled = handle();
    disabled.status = "disabled".into();
    f.store.put_github_handle(&disabled).unwrap();
    f.discover();
    assert_eq!(f.reader.calls.get(), 0);
    assert!(f.store.github_manifest_bindings().unwrap().is_empty());
}

#[test]
fn a_look_spends_one_read_and_an_exhausted_budget_prevents_it() {
    let mut f = bot_grants::grants_mode();
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
    // Reserve the rest of the 3,500-request hourly allowance. The look already
    // spent one unit; one more must now be refused.
    for _ in 0..218 {
        f.store.reserve_github_bot_read(SLUG, 16, NOW).unwrap();
    }
    f.store.reserve_github_bot_read(SLUG, 11, NOW).unwrap();
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
}

/// An older version filed cards of its own and kept what it needed to follow
/// them. The next answer of the vault replaces such a record as a whole.
#[test]
fn the_next_look_settles_a_record_that_an_older_version_left() {
    let mut f = bot_grants::grants_mode();
    f.store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,proposal_id,manifest_version,
                manifest_sha256,statement_b64url,expires_at_ms,state,card_id,present,revision,card_approved)
             VALUES (?1,?2,?3,'own',29,'hash','statement',1,'card_conflict','own-card',1,3,1)",
            [SLUG, REPO, AGENT],
        )
    });
    f.discover();
    let record = f.record();
    assert_eq!(record.state, "pending");
    assert_eq!(record.card_id.as_deref(), Some("grant-card-1"));
    let cleared = f.store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT manifest_version IS NULL AND manifest_sha256 IS NULL AND statement_b64url IS NULL
                AND expires_at_ms IS NULL AND card_approved=0 FROM github_manifest_binding",
            [],
            |row| row.get::<_, bool>(0),
        )
    });
    assert!(cleared);
}
