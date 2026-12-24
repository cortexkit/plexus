use super::*;
use crate::credentials::{CkcredRouteError, InstallationRepositories};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::Ordering, Mutex},
};

mod bot_grants;
mod one_card;
mod policy_pairing;
mod settlement;

const AGENT: &str = "agent_4444444444444444";
const REPO: &str = "octo-owner/new-repo";
const SLUG: &str = "plex-alfonso";
const NOW: i64 = 1_794_355_300_123;
const VECTORS: &str = include_str!("../../../tests/fixtures/manifest-binding-v1.json");

fn sample(name: &str) -> Value {
    serde_json::from_str::<Value>(VECTORS).unwrap()["samples"][name].clone()
}

#[test]
fn producer_samples_pin_every_decoder_and_refusal_remedy() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(VECTORS)),
        "8c070db5272be78e6682714a53628453e5bf7fda5a43431d4e73b4d663218433"
    );
    let samples = serde_json::from_str::<Value>(VECTORS).unwrap()["samples"]
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(samples.len(), 45);
    let expected: BTreeMap<_, _> = [
        ("already_bound", Remedy::Retry),
        ("approval_invalid", Remedy::Stop),
        ("bound_to_other_agent", Remedy::TerminalRepository),
        ("expired", Remedy::TerminalRepository),
        ("github_unavailable", Remedy::Retry),
        ("home_unavailable", Remedy::Retry),
        ("identity_mismatch", Remedy::StopAgent),
        ("identity_unavailable", Remedy::Retry),
        ("installation_all", Remedy::TerminalRepository),
        ("installation_too_large", Remedy::Stop),
        ("installation_unusable", Remedy::Stop),
        ("invalid_params", Remedy::Stop),
        ("manifest_setup_incomplete", Remedy::Stop),
        ("not_found", Remedy::Stop),
        ("not_installed", Remedy::TerminalRepository),
        ("not_reproducible", Remedy::Stop),
        ("one_tap_disabled", Remedy::Retry),
        ("pairing_unavailable", Remedy::Retry),
        ("phone_not_registered", Remedy::Stop),
        ("remote_setup_incomplete", Remedy::Stop),
        ("secret_home_elsewhere", Remedy::Stop),
        ("secret_setup_incomplete", Remedy::Stop),
        ("stale_base", Remedy::Retry),
        ("store_error", Remedy::Retry),
        ("superseded", Remedy::Retry),
        ("unknown_version", Remedy::Retry),
    ]
    .into_iter()
    .collect();
    let mut seen = BTreeSet::new();
    for (name, value) in samples {
        match name.as_str() {
            name if name.starts_with("refusal.") => {
                let error = wire::response::<Proposal>(value).unwrap_err();
                assert_eq!(error.remedy(), expected[error.code()], "{name}");
                seen.insert(error.code().to_string());
                if error.code() == "already_bound" {
                    let Failure::Domain(refusal) = error else {
                        panic!()
                    };
                    assert_eq!(refusal.version, Some(30));
                    assert!(wire::valid_hash(
                        refusal.manifest_sha256.as_deref().unwrap()
                    ));
                }
            }
            "propose.reply" => {
                let reply: Proposal = wire::response(value).unwrap();
                let statement = reply.statement(AGENT, SLUG, REPO).unwrap();
                assert_eq!(
                    serde_json::from_value::<wire::Statement>(
                        sample("statement")["statement"].clone()
                    )
                    .unwrap(),
                    statement
                );
                assert_eq!(statement.repo, "Octo-Owner/New-Repo");
            }
            "statement" => {
                let proposal: Proposal = wire::response(sample("propose.reply")).unwrap();
                assert_eq!(proposal.statement_b64url, value["statement_b64url"]);
                assert_eq!(
                    proposal
                        .statement(AGENT, SLUG, REPO)
                        .unwrap()
                        .installation_permissions
                        .len(),
                    4
                );
            }
            "watch.empty" | "watch.stored" => {
                wire::Notice::decode(value).unwrap();
            }
            "active_status.ready" | "active_status.not_ready" => {
                let reply: ActiveStatus = wire::response(value).unwrap();
                assert_eq!(reply.policy, wire::PolicyPairing::Absent);
                let hash = sample("propose.reply")["result"]["manifest_sha256"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                assert_eq!(reply.ready_for(29, &hash), name == "active_status.ready");
            }
            "cross.manifest_to_secret" | "cross.secret_to_manifest" => {
                assert_eq!(
                    wire::response::<Value>(value["reply"].clone())
                        .unwrap_err()
                        .remedy(),
                    Remedy::Stop
                );
                assert!(value["request"]["params"]["envelope_b64url"].is_string());
            }
            "envelope" => {
                use base64::Engine;
                let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(value["envelope_b64url"].as_str().unwrap())
                    .unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap(),
                    value["envelope"]
                );
                assert_eq!(String::from_utf8(bytes).unwrap(), value["envelope_utf8"]);
            }
            "propose.request" => {
                assert_eq!(
                    value,
                    json!({"method":"manifest.propose_binding","params":{"agent_id":AGENT,"app_id":4617236,"app_slug":SLUG,"repo":REPO}})
                );
            }
            // These operations belong to the agent runtime or the approving device
            // (phone or desktop), not Plexus. Decode their producer shapes only in
            // tests; never add a sender here.
            "approve.reply" | "approve.resend" => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Approved {
                    status: String,
                    proposal_id: String,
                    version: i64,
                    manifest_sha256: String,
                }
                let reply: Approved = wire::response(value).unwrap();
                assert_eq!(reply.status, "approved");
                assert_eq!(reply.version, 29);
                assert_eq!(
                    reply.proposal_id,
                    sample("propose.reply")["result"]["proposal_id"]
                );
                assert!(wire::valid_hash(&reply.manifest_sha256));
            }
            "latest.reply" => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Envelope {
                    key_id: String,
                    manifest_bytes: String,
                    signature: String,
                }
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Latest {
                    version: i64,
                    envelope: Envelope,
                }
                let reply: Latest = wire::response(value).unwrap();
                assert_eq!(reply.version, 29);
                assert_eq!(reply.envelope.key_id.len(), 16);
                assert!(
                    serde_json::from_str::<Value>(&reply.envelope.manifest_bytes).unwrap()
                        ["bindings"]["Octo-Owner/New-Repo"]
                        == AGENT
                );
                assert!(!reply.envelope.signature.is_empty());
            }
            "report.reply" => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Reported {
                    status: String,
                    member_id: String,
                    version: i64,
                }
                let reply: Reported = wire::response(value).unwrap();
                assert_eq!(reply.status, "recorded");
                assert_eq!(reply.version, 29);
                assert!(reply.member_id.starts_with("fed-computer:"));
            }
            "approve.request" => {
                assert_eq!(value["method"], "manifest.approve");
                assert_eq!(
                    value["params"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>(),
                    vec!["envelope_b64url", "signature_b64url"]
                );
            }
            "report.request" => {
                assert_eq!(value["method"], "manifest.report_active");
                assert_eq!(value["params"]["version"], 29);
                assert_eq!(value["params"]["verdict"], "valid");
                assert!(value["params"]["reason"].is_null());
            }
            _ => panic!("uncovered producer sample {name}"),
        }
    }
    assert_eq!(seen, expected.keys().map(|s| s.to_string()).collect());
}

#[test]
fn unknown_or_malformed_commitments_fail_closed() {
    let proposal: Proposal = wire::response(sample("propose.reply")).unwrap();
    assert!(proposal.statement("other", SLUG, REPO).is_err());
    assert!(proposal.statement(AGENT, "other", REPO).is_err());
    assert!(proposal.statement(AGENT, SLUG, "org/other").is_err());
    let mut invalid = proposal.clone();
    invalid.manifest_sha256 = "0".repeat(64);
    assert!(invalid.statement(AGENT, SLUG, REPO).is_err());
    invalid = proposal.clone();
    invalid.statement_b64url.push('=');
    assert!(invalid.statement(AGENT, SLUG, REPO).is_err());
    invalid = proposal;
    invalid.expires_at_ms += 1;
    assert!(invalid.statement(AGENT, SLUG, REPO).is_err());
    let mut ready: ActiveStatus = wire::response(sample("active_status.ready")).unwrap();
    let hash = ready.manifest_sha256.clone();
    ready.computers[0].payload_sha256 = Some("0".repeat(64));
    assert!(!ready.ready_for(29, &hash));
    ready.computers.clear();
    assert!(!ready.ready_for(29, &hash));
    assert!(!ready.ready_for(30, &hash));
    let error = wire::response::<Value>(
        json!({"result":{"error":{"class":"transient","code":"new_code"}}}),
    )
    .unwrap_err();
    assert_eq!(error.remedy(), Remedy::Stop);
    for code in [
        "unknown_method",
        "invalid_params",
        "invalid_request",
        "flow_scopes_unsupported",
        "invalid_control_body",
        "unknown_module",
    ] {
        assert_eq!(wire::transport_remedy(code), Remedy::Stop);
    }
    assert_eq!(wire::transport_remedy("route_closed"), Remedy::Retry);
    assert!(wire::Notice::decode(
        json!({"kind":"changed","epoch":"x","seq":1,"version":29,"manifest_sha256":null})
    )
    .is_err());
}

struct Vault {
    calls: Mutex<Vec<(String, Value)>>,
    reply: Mutex<Value>,
    agent_replies: Mutex<BTreeMap<String, Value>>,
    repository_replies: Mutex<BTreeMap<String, Value>>,
    list: one_card::ListVault,
    /// The answer to `manifest.propose_groups`. A vault without one is old.
    groups: Mutex<Option<Result<Value, CkcredRouteError>>>,
    status: Mutex<Value>,
}
impl Vault {
    fn new() -> Self {
        Self {
            calls: Mutex::new(vec![]),
            reply: Mutex::new(sample("propose.reply")),
            agent_replies: Mutex::new(BTreeMap::new()),
            repository_replies: Mutex::new(BTreeMap::new()),
            list: Default::default(),
            groups: Mutex::default(),
            status: Mutex::new(sample("active_status.not_ready")),
        }
    }
    fn proposals(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == "manifest.propose_binding")
            .count()
    }
    fn refuse_agent(&self, handle: &GithubHandle, fixture: &str) {
        self.agent_replies
            .lock()
            .unwrap()
            .insert(handle.agent_id.clone(), sample(fixture));
    }
}
impl CkcredRoutePeer for Vault {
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
        Ok(if method == "manifest.propose_binding" {
            if let Some(reply) = self
                .agent_replies
                .lock()
                .unwrap()
                .get(params["agent_id"].as_str().unwrap())
            {
                return Ok(reply.clone());
            }
            self.repository_replies
                .lock()
                .unwrap()
                .get(params["repo"].as_str().unwrap())
                .cloned()
                .unwrap_or_else(|| self.reply.lock().unwrap().clone())
        } else {
            assert_eq!(method, "manifest.active_status");
            self.status.lock().unwrap().clone()
        })
    }
}

struct Cards {
    available: Cell<bool>,
    state: Cell<CardState>,
    filed: Cell<usize>,
    attempts: Cell<usize>,
    lose_reply: Cell<bool>,
    conflict: Cell<bool>,
    statements: RefCell<BTreeMap<String, String>>,
    states: RefCell<BTreeMap<String, CardState>>,
    filed_ids: RefCell<BTreeSet<String>>,
    checked: RefCell<Vec<String>>,
    actions: RefCell<Vec<String>>,
    read_error: Cell<Option<&'static str>>,
    withdraw_error: Cell<Option<&'static str>>,
    lose_withdraw_reply: Cell<bool>,
}
impl Cards {
    fn new() -> Self {
        Self {
            available: Cell::new(true),
            state: Cell::new(CardState::Pending),
            filed: Cell::new(0),
            attempts: Cell::new(0),
            lose_reply: Cell::new(false),
            conflict: Cell::new(false),
            statements: RefCell::new(BTreeMap::from([(
                sample("propose.reply")["result"]["statement_b64url"]
                    .as_str()
                    .unwrap()
                    .into(),
                "card-1".into(),
            )])),
            states: RefCell::new(BTreeMap::new()),
            filed_ids: RefCell::new(BTreeSet::new()),
            checked: RefCell::new(Vec::new()),
            actions: RefCell::new(Vec::new()),
            read_error: Cell::new(None),
            withdraw_error: Cell::new(None),
            lose_withdraw_reply: Cell::new(false),
        }
    }
}
impl BindingCards for Cards {
    fn manifest_binding_card(&self, request: CardRequest<'_>) -> Result<CardReply, String> {
        if !self.available.get() {
            return Ok(CardReply::KindNotAvailable);
        }
        Ok(match request {
            CardRequest::Available => CardReply::Available,
            CardRequest::File { handle, proposal } => {
                assert_eq!(handle.app_id, 4617236);
                let id = self.statements.borrow()[&proposal.statement_b64url].clone();
                self.actions.borrow_mut().push(format!("file:{id}"));
                self.attempts.set(self.attempts.get() + 1);
                if self.conflict.get() {
                    return Ok(CardReply::Conflict);
                }
                self.filed_ids.borrow_mut().insert(id.clone());
                self.filed.set(self.filed_ids.borrow().len());
                if self.lose_reply.replace(false) {
                    return Err("lost_reply".into());
                }
                CardReply::Filed(id)
            }
            CardRequest::Get { card_id, .. } | CardRequest::Await { card_id, .. } => {
                assert!(self.statements.borrow().values().any(|id| id == card_id));
                self.checked.borrow_mut().push(card_id.into());
                if let Some(code) = self.read_error.get() {
                    return Err(code.into());
                }
                CardReply::State(
                    self.states
                        .borrow()
                        .get(card_id)
                        .copied()
                        .unwrap_or_else(|| self.state.get()),
                )
            }
            CardRequest::Withdraw { card_id } => {
                self.actions
                    .borrow_mut()
                    .push(format!("withdraw:{card_id}"));
                if let Some(code) = self.withdraw_error.get() {
                    return Err(code.into());
                }
                self.states
                    .borrow_mut()
                    .insert(card_id.into(), CardState::Withdrawn);
                if self.lose_withdraw_reply.replace(false) {
                    return Err("lost_withdraw_reply".into());
                }
                CardReply::Withdrawn
            }
        })
    }
}

struct Reader {
    calls: Cell<usize>,
    snapshots: std::cell::RefCell<Vec<InstallationRepositories>>,
    fail_handle: std::cell::RefCell<Option<String>>,
    fail_with: Cell<Option<&'static str>>,
    move_away: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>>,
}
impl Reader {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
            snapshots: std::cell::RefCell::new(vec![listing(&[REPO])]),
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
    cards: Cards,
    reader: Reader,
    lives_here: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Fonsos that Agents and Projects places on another computer.
    elsewhere: std::rc::Rc<std::cell::RefCell<BTreeSet<String>>>,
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
        let elsewhere = std::rc::Rc::new(std::cell::RefCell::new(BTreeSet::<String>::new()));
        let remote = elsewhere.clone();
        let registry = std::sync::Arc::new(one_card::Registry::default());
        Self {
            store: store(),
            vault: Vault::new(),
            cards: Cards::new(),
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
    fn pass(&mut self) -> ApprovalPass<'_> {
        ApprovalPass {
            store: &self.store,
            vault: &self.vault,
            cards: &self.cards,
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
    fn notice(&mut self) {
        self.pass().notice(sample("watch.stored"), NOW).unwrap();
    }

    fn repositories(&self, repositories: &[&str]) {
        *self.reader.snapshots.borrow_mut() = vec![listing(repositories)];
        for (index, repository) in repositories.iter().enumerate() {
            self.proposal_for(&handle(), repository, 28, index);
        }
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

    fn proposal_for(
        &self,
        handle: &GithubHandle,
        repository: &str,
        prior_version: i64,
        index: usize,
    ) -> Proposal {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

        let mut reply = sample("propose.reply");
        let result = &mut reply["result"];
        let mut statement: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(result["statement_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        result["proposal_id"] = json!(format!("{:026}", index + 1));
        result["manifest_version"] = json!(prior_version + 1);
        result["manifest_sha256"] = json!(format!("{:032x}{index:032x}", prior_version + 1));
        for field in [
            "proposal_id",
            "manifest_version",
            "manifest_sha256",
            "expires_at_ms",
        ] {
            statement[field] = result[field].clone();
        }
        statement["repo"] = json!(repository);
        statement["agent_id"] = json!(handle.agent_id);
        statement["app_slug"] = json!(handle.app_handle_id);
        statement["prior_version"] = json!(prior_version);
        statement["prior_sha256"] = json!(format!("{prior_version:064x}"));
        result["statement_b64url"] =
            json!(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&statement).unwrap()));
        let proposal: Proposal = wire::response(reply.clone()).unwrap();
        self.cards.statements.borrow_mut().insert(
            proposal.statement_b64url.clone(),
            format!("card-{}", proposal.proposal_id),
        );
        self.vault
            .repository_replies
            .lock()
            .unwrap()
            .insert(repository.into(), reply);
        proposal
    }

    fn seed_waiting(&self, handle: &GithubHandle, repository: &str, index: usize) -> BindingRecord {
        self.seed_waiting_on(handle, repository, 28, index)
    }

    fn seed_waiting_on(
        &self,
        handle: &GithubHandle,
        repository: &str,
        prior_version: i64,
        index: usize,
    ) -> BindingRecord {
        let proposal = self.proposal_for(handle, repository, prior_version, index);
        let mut record = BindingRecord::observed(handle, repository);
        record.proposal_id = Some(proposal.proposal_id.clone());
        record.manifest_version = Some(proposal.manifest_version);
        record.manifest_sha256 = Some(proposal.manifest_sha256);
        record.statement_b64url = Some(proposal.statement_b64url);
        record.expires_at_ms = Some(proposal.expires_at_ms);
        record.state = "pending".into();
        record.card_id = Some(format!("card-{}", proposal.proposal_id));
        assert!(self
            .store
            .save_github_manifest_binding(&record, None)
            .unwrap());
        record.revision += 1;
        record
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
    assert_eq!(record.manifest_version, None);
    assert_eq!(record.manifest_sha256, None);
    assert_eq!(record.statement_b64url, None);
    assert_eq!(record.expires_at_ms, None);
    assert_eq!(record.card_id, None);
    assert!(record.present);
}

fn notice_for(record: &BindingRecord) -> Value {
    let mut notice = sample("watch.stored");
    notice["version"] = json!(record.manifest_version);
    notice["manifest_sha256"] = json!(record.manifest_sha256);
    notice
}

#[test]
fn notice_withdraws_superseded_cards_but_preserves_the_approved_and_declined_records() {
    let mut f = Fixture::new();
    let a = f.seed_waiting(&handle(), REPO, 0);
    let b = f.seed_waiting(&handle(), "octo-owner/b", 1);
    let mut c = f.seed_waiting(&handle(), "octo-owner/c", 2);
    c.state = "card_conflict".into();
    assert!(f.store.save_github_manifest_binding(&c, None).unwrap());
    let d = f.seed_waiting(&handle(), "octo-owner/d", 3);
    f.cards
        .states
        .borrow_mut()
        .insert(d.card_id.clone().unwrap(), CardState::Declined);
    f.pass().notice(notice_for(&a), NOW).unwrap();
    assert_eq!(f.record_for(&handle(), REPO).state, "awaiting_active");
    assert_eq!(f.record_for(&handle(), REPO).card_id, a.card_id);
    assert_withdrawn(&f.record_for(&handle(), &b.repository));
    assert_withdrawn(&f.record_for(&handle(), &c.repository));
    assert_eq!(f.record_for(&handle(), &d.repository).state, "declined");
    assert_eq!(f.record_for(&handle(), &d.repository).card_id, d.card_id);
    assert_eq!(
        *f.cards.actions.borrow(),
        vec![
            format!("withdraw:{}", b.card_id.unwrap()),
            format!("withdraw:{}", c.card_id.unwrap()),
        ]
    );
    assert_eq!(
        f.store
            .list_audit("reserved:plexus")
            .unwrap()
            .iter()
            .filter(|a| a.reason_code == "github_manifest_card_withdrawn")
            .count(),
        2
    );
    f.pass().notice(notice_for(&a), NOW).unwrap();
    assert_eq!(f.cards.actions.borrow().len(), 2);
    assert!(!f.bound());
}

#[test]
fn notice_only_withdraws_present_cards_at_or_before_the_stored_version() {
    let mut f = Fixture::new();
    let a = f.seed_waiting(&handle(), REPO, 0);
    let older = f.seed_waiting_on(&handle(), "octo-owner/b", 27, 1);
    let future = f.seed_waiting_on(&handle(), "octo-owner/c", 29, 2);
    let absent = f.seed_waiting(&handle(), "octo-owner/d", 3);
    f.store
        .observe_github_manifest_installation(
            &handle(),
            &[
                REPO.into(),
                older.repository.clone(),
                future.repository.clone(),
            ],
        )
        .unwrap();
    let absent = f.record_for(&handle(), &absent.repository);
    f.pass().notice(notice_for(&a), NOW).unwrap();
    assert_withdrawn(&f.record_for(&handle(), &older.repository));
    assert_eq!(f.record_for(&handle(), &future.repository), future);
    assert_eq!(f.record_for(&handle(), &absent.repository), absent);
    assert_eq!(
        *f.cards.actions.borrow(),
        vec![format!("withdraw:{}", older.card_id.unwrap())]
    );
}

#[test]
fn reproposal_withdraws_the_old_card_before_filing_including_saved_card_conflicts() {
    for conflict in [false, true] {
        let mut f = Fixture::new();
        let mut old = f.seed_waiting(&handle(), REPO, 0);
        if conflict {
            old.state = "card_conflict".into();
            assert!(f.store.save_github_manifest_binding(&old, None).unwrap());
        }
        let proposal = f.proposal_for(&handle(), REPO, 29, 1);
        f.discover();
        let record = f.record();
        assert_eq!(record.state, "pending");
        assert_eq!(record.proposal_id, Some(proposal.proposal_id));
        assert_eq!(record.manifest_version, Some(30));
        assert_eq!(
            *f.cards.actions.borrow(),
            vec![
                format!("withdraw:{}", old.card_id.unwrap()),
                format!("file:{}", record.card_id.unwrap()),
            ]
        );
        assert!(!f.bound());
    }
}

#[test]
fn withdrawal_failure_preserves_the_record_and_retries_without_filing_or_binding() {
    for (from_notice, conflict) in [(false, false), (true, false), (true, true)] {
        let mut f = Fixture::new();
        let mut old = f.seed_waiting(&handle(), REPO, 0);
        if conflict {
            old.state = "card_conflict".into();
            assert!(f.store.save_github_manifest_binding(&old, None).unwrap());
            old.revision += 1;
        }
        let mut notice = notice_for(&old);
        notice["manifest_sha256"] = json!("a".repeat(64));
        f.proposal_for(&handle(), REPO, 29, 1);
        f.cards.withdraw_error.set(Some("consent_unavailable"));
        for _ in 0..2 {
            if from_notice {
                f.pass().notice(notice.clone(), NOW).unwrap();
            } else {
                f.discover();
            }
            assert_eq!(f.record(), old);
            assert_eq!(f.cards.attempts.get(), 0);
            assert!(!f.bound());
        }
        f.cards.withdraw_error.set(None);
        f.pass().discover(NOW + 30_000).unwrap();
        assert_eq!(f.record().manifest_version, Some(30));
        assert_eq!(f.cards.attempts.get(), 1);
        assert_eq!(
            f.cards
                .actions
                .borrow()
                .iter()
                .filter(|a| a.starts_with("withdraw:"))
                .count(),
            2
        );
    }
}

#[test]
fn a_lost_withdraw_reply_recovers_the_reset_on_the_next_pass() {
    let mut f = Fixture::new();
    let old = f.seed_waiting(&handle(), REPO, 0);
    let mut notice = notice_for(&old);
    notice["manifest_sha256"] = json!("a".repeat(64));
    f.cards.lose_withdraw_reply.set(true);
    f.pass().notice(notice, NOW).unwrap();
    assert_eq!(f.record(), old);
    f.progress = Progress::default();
    f.discover();
    assert_withdrawn(&f.record());
    assert_eq!(f.cards.actions.borrow().len(), 1);
    assert_eq!(f.cards.attempts.get(), 0);
    f.proposal_for(&handle(), REPO, 29, 1);
    f.discover();
    assert_eq!(f.record().manifest_version, Some(30));
    assert_eq!(f.cards.attempts.get(), 1);
}

#[test]
fn two_repositories_share_one_owner_slot() {
    let mut f = Fixture::new();
    f.repositories(&["octo-owner/z-repo", REPO]);
    f.discover();
    assert_eq!(f.vault.proposals(), 1);
    assert_eq!(f.cards.attempts.get(), 1);
    assert_eq!(f.cards.filed.get(), 1);
    assert_eq!(f.vault.calls.lock().unwrap()[0].1["repo"], REPO);
    assert_eq!(f.record().state, "pending");
    assert!(!f.progress.stopped());
}

#[test]
fn decline_or_expiry_frees_the_owner_slot_in_the_same_pass() {
    for (answer, state) in [
        (CardState::Declined, "declined"),
        (CardState::Expired, "expired"),
    ] {
        let mut f = Fixture::new();
        f.repositories(&[REPO, "octo-owner/z-repo"]);
        f.discover();
        let first = f.record();
        f.cards
            .states
            .borrow_mut()
            .insert(first.card_id.unwrap(), answer);
        f.discover();
        assert_eq!(f.record_for(&handle(), REPO).state, state);
        assert_eq!(f.vault.proposals(), 2);
        assert_eq!(f.cards.filed.get(), 2);
        assert_eq!(
            f.record_for(&handle(), "octo-owner/z-repo").state,
            "pending"
        );
    }
}

#[test]
fn approval_notice_frees_the_owner_slot_on_the_new_base_next_pass() {
    let mut f = Fixture::new();
    f.repositories(&[REPO, "octo-owner/z-repo"]);
    f.discover();
    let first = f.record();
    let mut notice = sample("watch.stored");
    notice["version"] = json!(29);
    notice["manifest_sha256"] = json!(first.manifest_sha256.unwrap());
    f.pass().notice(notice, NOW).unwrap();
    assert_eq!(f.record().state, "awaiting_active");
    assert_eq!(f.vault.proposals(), 1);
    f.proposal_for(&handle(), "octo-owner/z-repo", 29, 2);
    f.discover();
    assert_eq!(f.vault.proposals(), 2);
    assert_eq!(f.cards.filed.get(), 2);
    let second = f.record_for(&handle(), "octo-owner/z-repo");
    assert_eq!(second.state, "pending");
    let proposal: Proposal =
        wire::response(f.vault.repository_replies.lock().unwrap()["octo-owner/z-repo"].clone())
            .unwrap();
    let statement = proposal
        .statement(AGENT, SLUG, "octo-owner/z-repo")
        .unwrap();
    assert_eq!(statement.prior_version, 29);
    assert_eq!(second.manifest_version, Some(30));
    assert_eq!(f.record_for(&handle(), REPO).state, "awaiting_active");
}

#[test]
fn five_existing_waiters_only_repropose_the_first_by_handle_then_repository() {
    for first_has_card in [false, true] {
        let mut f = Fixture::new();
        let repositories = [
            REPO,
            "octo-owner/a",
            "octo-owner/b",
            "octo-owner/c",
            "octo-owner/z",
        ];
        f.repositories(&repositories);
        let earlier = f.add_earlier_handle();
        let current = handle();
        // Insert in reverse order so neither insertion nor listing order selects the slot.
        for (index, repository) in repositories.iter().enumerate().rev() {
            let owner = if index >= 3 { &earlier } else { &current };
            let mut record = f.seed_waiting(owner, repository, index);
            if index == 3 && !first_has_card {
                record.card_id = None;
                assert!(f.store.save_github_manifest_binding(&record, None).unwrap());
            }
        }
        f.discover();
        assert_eq!(f.vault.proposals(), 1);
        assert_eq!(f.vault.calls.lock().unwrap()[0].1["app_slug"], "aaa");
        assert_eq!(f.vault.calls.lock().unwrap()[0].1["repo"], "octo-owner/c");
        assert_eq!(f.cards.attempts.get(), usize::from(!first_has_card));
        assert_eq!(
            f.cards.checked.borrow().len(),
            4 + usize::from(first_has_card)
        );
        assert_eq!(f.store.github_manifest_bindings().unwrap().len(), 5);
    }
}

#[test]
fn card_conflict_occupies_the_slot_without_reproposing_or_refiling() {
    let mut f = Fixture::new();
    f.repositories(&[REPO, "octo-owner/z-repo"]);
    f.cards.conflict.set(true);
    f.discover();
    f.discover();
    assert_eq!(f.record().state, "card_conflict");
    assert_eq!(f.vault.proposals(), 1);
    assert_eq!(f.cards.attempts.get(), 1);
    assert_eq!(f.cards.filed.get(), 0);
}

#[test]
fn expired_card_conflict_releases_the_slot_to_the_next_repository() {
    let mut f = Fixture::new();
    let next = "octo-owner/z-repo";
    f.repositories(&[REPO, next]);
    let mut conflict = f.seed_waiting(&handle(), REPO, 0);
    conflict.state = "card_conflict".into();
    conflict.card_id = None;
    conflict.expires_at_ms = Some(NOW);
    assert!(f
        .store
        .save_github_manifest_binding(&conflict, None)
        .unwrap());
    f.discover();
    assert_eq!(f.record_for(&handle(), REPO).state, "expired");
    assert_eq!(f.record_for(&handle(), next).state, "pending");
    assert_eq!(f.vault.calls.lock().unwrap()[0].1["repo"], next);
}

#[test]
fn card_conflict_with_a_saved_card_settles_before_the_slot_decision() {
    for answer in [CardState::Declined, CardState::Expired] {
        let mut f = Fixture::new();
        f.repositories(&[REPO, "octo-owner/z-repo"]);
        let mut first = f.seed_waiting(&handle(), REPO, 0);
        first.state = "card_conflict".into();
        assert!(f.store.save_github_manifest_binding(&first, None).unwrap());
        f.cards
            .states
            .borrow_mut()
            .insert(first.card_id.unwrap(), answer);
        f.discover();
        assert_eq!(f.cards.checked.borrow().len(), 1);
        assert_eq!(f.vault.proposals(), 1);
        assert_eq!(
            f.vault.calls.lock().unwrap()[0].1["repo"],
            "octo-owner/z-repo"
        );
    }
}

#[test]
fn a_waiter_outside_the_slot_still_settles_its_card() {
    let mut f = Fixture::new();
    f.repositories(&[REPO, "octo-owner/z-repo"]);
    f.seed_waiting(&handle(), REPO, 0);
    let second = f.seed_waiting(&handle(), "octo-owner/z-repo", 1);
    f.cards
        .states
        .borrow_mut()
        .insert(second.card_id.unwrap(), CardState::Declined);
    f.discover();
    assert_eq!(f.cards.checked.borrow().len(), 2);
    assert_eq!(
        f.record_for(&handle(), "octo-owner/z-repo").state,
        "declined"
    );
    assert_eq!(f.vault.proposals(), 1);
    assert_eq!(f.vault.calls.lock().unwrap()[0].1["repo"], REPO);
}

#[test]
fn an_absent_waiter_does_not_occupy_the_slot() {
    let mut f = Fixture::new();
    f.repositories(&["octo-owner/z-repo"]);
    f.seed_waiting(&handle(), REPO, 1);
    f.discover();
    assert!(!f.record_for(&handle(), REPO).present);
    assert_eq!(f.vault.proposals(), 1);
    assert_eq!(
        f.vault.calls.lock().unwrap()[0].1["repo"],
        "octo-owner/z-repo"
    );
}

#[test]
fn already_bound_frees_the_owner_slot_in_the_same_pass() {
    let mut f = Fixture::new();
    f.repositories(&[REPO, "octo-owner/z-repo"]);
    f.discover();
    let mut already = sample("refusal.already_bound");
    already["result"]["error"]["version"] = json!(29);
    already["result"]["error"]["manifest_sha256"] = json!(f.record().manifest_sha256.unwrap());
    f.vault
        .repository_replies
        .lock()
        .unwrap()
        .insert(REPO.into(), already);
    f.discover();
    assert_eq!(f.record_for(&handle(), REPO).state, "awaiting_active");
    assert_eq!(
        f.record_for(&handle(), "octo-owner/z-repo").state,
        "pending"
    );
    assert_eq!(f.vault.proposals(), 3);
    assert_eq!(f.cards.filed.get(), 2);
}

#[test]
fn installation_listing_does_not_prepare_an_app_credential() {
    let store = store();
    let vault = std::sync::Arc::new(Vault::new());
    let reader = crate::github::control::VaultInstallationReader::new(vault.clone());
    let cards = Cards::new();
    let lives_here = |_: &str| true;
    let mut progress = Progress::default();
    ApprovalPass {
        store: &store,
        vault: vault.as_ref(),
        cards: &cards,
        reader: &reader,
        lives_here: &lives_here,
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

#[test]
fn unavailable_card_kind_sends_no_propose_request() {
    let mut f = Fixture::new();
    f.cards.available.set(false);
    f.discover();
    f.discover();
    assert_eq!(f.reader.calls.get(), 2);
    assert_eq!(f.vault.proposals(), 0);
    assert_eq!(f.cards.filed.get(), 0);
    assert!(!f.bound());
    assert!(f.store.list_audit("reserved:plexus").unwrap().is_empty());
    assert!(f.store.github_manifest_bindings().unwrap().is_empty());
}

#[test]
fn a_fonso_living_elsewhere_has_no_effects_here_and_disabled_is_dormant() {
    let mut f = Fixture::new();
    f.lives_here.store(false, Ordering::SeqCst);
    f.discover();
    f.notice();
    f.pass().follow_ready(NOW).unwrap();
    assert_eq!(f.reader.calls.get(), 0);
    assert!(f.vault.calls.lock().unwrap().is_empty());
    assert!(f.store.github_manifest_bindings().unwrap().is_empty());
    f.lives_here.store(true, Ordering::SeqCst);
    *f.vault.reply.lock().unwrap() = sample("refusal.one_tap_disabled");
    f.discover();
    f.discover();
    assert_eq!(f.vault.proposals(), 2);
    assert_eq!(f.cards.filed.get(), 0);
    assert!(!f.bound());
    assert_eq!(f.progress.disabled_logged_at, Some(NOW));
    assert!(f.store.github_manifest_bindings().unwrap().is_empty());
    assert!(!f.progress.stopped);
    assert!(f.store.list_audit("reserved:plexus").unwrap().is_empty());
    f.pass().discover(NOW + 3_600_000).unwrap();
    assert_eq!(f.progress.disabled_logged_at, Some(NOW + 3_600_000));
}

#[test]
fn card_survives_restart_and_a_lost_file_reply_is_deduplicated() {
    let mut f = Fixture::new();
    f.cards.lose_reply.set(true);
    f.discover();
    assert_eq!(f.record().state, "pending");
    assert!(f.record().card_id.is_none());
    f.progress = Progress::default();
    f.discover();
    assert_eq!(f.cards.filed.get(), 1);
    assert_eq!(f.cards.attempts.get(), 2);
    assert_eq!(f.record().card_id.as_deref(), Some("card-1"));
    f.progress = Progress::default();
    f.discover();
    assert_eq!(f.cards.attempts.get(), 2);
    let audit = f.store.list_audit("reserved:plexus").unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|a| a.reason_code == "github_manifest_proposed")
            .count(),
        1
    );
    assert_eq!(
        audit
            .iter()
            .filter(|a| a.reason_code == "github_manifest_card_filed")
            .count(),
        1
    );
    assert!(audit
        .iter()
        .all(|a| a.agent_id.as_deref() == Some(AGENT) && a.app_handle_id.as_deref() == Some(SLUG)));
}

#[test]
fn matching_notice_waits_for_every_computer_and_binds_without_grants() {
    let mut f = Fixture::new();
    f.discover();
    assert_eq!(
        f.vault.calls.lock().unwrap()[0],
        (
            "manifest.propose_binding".into(),
            sample("propose.request")["params"].clone()
        )
    );
    let mut wrong = sample("watch.stored");
    wrong["version"] = json!(28);
    wrong["manifest_sha256"] = json!("0".repeat(64));
    f.pass().notice(wrong, NOW).unwrap();
    assert_eq!(f.record().state, "pending");
    f.notice();
    assert_eq!(f.record().state, "awaiting_active");
    assert!(!f.bound());
    *f.vault.status.lock().unwrap() = sample("refusal.unknown_version");
    f.pass().follow_ready(NOW).unwrap();
    assert!(!f.bound());
    assert!(!f.progress.stopped);
    *f.vault.status.lock().unwrap() = sample("active_status.ready");
    f.pass().follow_ready(NOW).unwrap();
    assert!(f.bound());
    assert_eq!(f.record().state, "bound");
    let audit = f.store.list_audit("reserved:plexus").unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|a| a.reason_code == "github_manifest_bound")
            .count(),
        1
    );
    assert_eq!(
        f.store.read_github_bindings().unwrap()["repo_binding_generation"],
        1
    );
    assert!(f
        .store
        .list_grants("direct", "handle-connection")
        .unwrap()
        .is_empty());
    f.discover();
    f.notice();
    assert_eq!(f.vault.proposals(), 1);
}

#[test]
fn missed_notice_converges_via_already_bound_without_a_second_card() {
    let mut f = Fixture::new();
    f.discover();
    let mut already = sample("refusal.already_bound");
    already["result"]["error"]["version"] = json!(29);
    already["result"]["error"]["manifest_sha256"] =
        sample("propose.reply")["result"]["manifest_sha256"].clone();
    *f.vault.reply.lock().unwrap() = already;
    *f.vault.status.lock().unwrap() = sample("active_status.ready");
    f.progress = Progress::default();
    f.discover();
    assert!(f.bound());
    assert_eq!(f.cards.attempts.get(), 1);
}

#[test]
fn decline_and_expiry_require_observed_removal_then_readdition() {
    for (answer, state, event) in [
        (CardState::Declined, "declined", "github_manifest_declined"),
        (CardState::Expired, "expired", "github_manifest_expired"),
    ] {
        let mut f = Fixture::new();
        f.discover();
        f.cards.state.set(answer);
        f.discover();
        assert_eq!(f.record().state, state);
        f.discover();
        f.notice();
        assert_eq!(f.vault.proposals(), 1);
        assert!(!f.bound());
        assert_eq!(
            f.store
                .list_audit("reserved:plexus")
                .unwrap()
                .iter()
                .filter(|a| a.reason_code == event)
                .count(),
            1
        );
        // An incomplete listing is not evidence that the repository left.
        *f.reader.snapshots.borrow_mut() = vec![InstallationRepositories {
            total_count: 1,
            ..listing(&[])
        }];
        f.discover();
        assert!(f.record().present);
        *f.reader.snapshots.borrow_mut() = vec![listing(&[])];
        f.discover();
        assert!(!f.record().present);
        *f.reader.snapshots.borrow_mut() = vec![listing(&[REPO])];
        f.cards.state.set(CardState::Pending);
        f.discover();
        assert_eq!(f.vault.proposals(), 2);
        assert_eq!(f.record().state, "pending");
    }
}

#[test]
fn skips_all_selection_existing_bindings_and_disabled_handles() {
    let mut f = Fixture::new();
    f.reader.snapshots.borrow_mut()[0].repository_selection = "all".into();
    f.discover();
    assert_eq!(f.vault.proposals(), 0);
    assert!(f.store.github_manifest_bindings().unwrap().is_empty());
    assert_eq!(f.reader.calls.get(), 1);
    *f.reader.snapshots.borrow_mut() = vec![listing(&[REPO])];
    f.store.bind_github_repo(REPO, SLUG).unwrap();
    f.discover();
    assert_eq!(f.vault.proposals(), 0);
    let mut disabled = handle();
    disabled.status = "disabled".into();
    f.store.put_github_handle(&disabled).unwrap();
    let before = f.reader.calls.get();
    f.discover();
    assert_eq!(f.reader.calls.get(), before);
    let mut other = Fixture::new();
    let mut h = handle();
    h.app_handle_id = "other".into();
    h.agent_id = "other-agent".into();
    h.credential_reference = "github_app:other".into();
    h.connection_id = "other-connection".into();
    h.status = "disabled".into();
    other.store.put_github_handle(&h).unwrap();
    other
        .store
        .insert_connection(
            "direct",
            "other-connection",
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    other.store.bind_github_repo(REPO, "other").unwrap();
    other.discover();
    other.discover();
    assert_eq!(other.vault.proposals(), 0);
    assert!(other.store.github_manifest_bindings().unwrap().is_empty());
}

#[test]
fn one_snapshot_spends_one_read_and_budget_exhaustion_prevents_a_read() {
    let mut f = Fixture::new();
    f.cards.available.set(false);
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
    // Reserve the rest of the 3,500-request hourly allowance. The discovery
    // snapshot already spent one unit; one more must now be refused.
    for _ in 0..218 {
        f.store.reserve_github_bot_read(SLUG, 16, NOW).unwrap();
    }
    f.store.reserve_github_bot_read(SLUG, 11, NOW).unwrap();
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
    assert_eq!(f.vault.proposals(), 0);
}

#[test]
fn bind_rechecks_installation_and_transaction_rolls_back_on_stale_progress() {
    let mut f = Fixture::new();
    f.discover();
    f.notice();
    *f.vault.status.lock().unwrap() = sample("active_status.ready");
    *f.reader.snapshots.borrow_mut() = vec![listing(&[])];
    f.pass().follow_ready(NOW).unwrap();
    assert!(!f.bound());
    let stale = f.record();
    f.store
        .observe_github_manifest_installation(&handle(), &[])
        .unwrap();
    f.store
        .observe_github_manifest_installation(&handle(), &[REPO.into()])
        .unwrap();
    assert!(f
        .store
        .bind_github_manifest_repository(&stale, vec![REPO.into()])
        .is_err());
    assert!(!f.bound());
    assert!(!f
        .store
        .list_audit("reserved:plexus")
        .unwrap()
        .iter()
        .any(|a| a.reason_code == "github_manifest_bound"));
}

#[test]
fn an_installation_or_bind_failure_does_not_block_later_ready_records() {
    for installation_failure in [true, false] {
        let mut f = Fixture::new();
        f.discover();
        f.notice();
        let ready = f.record();
        let mut earlier = handle();
        earlier.app_handle_id = "aaa".into();
        earlier.agent_id = "agent_5555555555555555".into();
        earlier.credential_reference = "github_app:aaa".into();
        earlier.connection_id = "earlier-handle-connection".into();
        f.store
            .insert_connection(
                "direct",
                &earlier.connection_id,
                "github_rest",
                "active",
                &json!({}),
            )
            .unwrap();
        f.store.put_github_handle(&earlier).unwrap();
        let mut blocked = BindingRecord::observed(&earlier, "octo-owner/absent");
        blocked.state = "awaiting_active".into();
        blocked.manifest_version = ready.manifest_version;
        blocked.manifest_sha256 = ready.manifest_sha256;
        assert!(f
            .store
            .save_github_manifest_binding(&blocked, None)
            .unwrap());
        if installation_failure {
            *f.reader.fail_handle.borrow_mut() =
                Some(format!("github_app:{}", earlier.app_handle_id));
        }
        *f.vault.status.lock().unwrap() = sample("active_status.ready");
        f.pass().follow_ready(NOW).unwrap();
        assert!(f.bound());
        assert_eq!(
            f.record_for(&earlier, "octo-owner/absent").state,
            "awaiting_active"
        );
    }
}

#[test]
fn process_restart_reopens_the_saved_proposal_without_refiling_its_card() {
    let scratch = crate::test_scratch::Scratch::database("manifest-restart");
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: crate::storage::new_id("manifest-restart"),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: scratch.path().to_string_lossy().into_owned(),
        },
    };
    let mut f = Fixture::new();
    f.store = crate::test_scratch::open_store(&descriptor).unwrap();
    f.store
        .insert_connection(
            "direct",
            "handle-connection",
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    f.store.put_github_handle(&handle()).unwrap();
    f.discover();
    let before = f.record();
    drop(std::mem::replace(&mut f.store, store()));
    f.store = PlexusStore::open(&descriptor).unwrap();
    f.progress = Progress::default();
    assert_eq!(f.record(), before);
    f.discover();
    assert_eq!(f.cards.attempts.get(), 1);
    assert_eq!(f.record().proposal_id, before.proposal_id);
}

#[test]
fn a_pending_proposal_of_a_fonso_elsewhere_does_not_hold_back_local_bots() {
    let mut f = Fixture::new();
    let earlier = f.add_earlier_handle();
    let mut stale = BindingRecord::observed(&earlier, "org/elsewhere");
    stale.state = "pending".into();
    assert!(f.store.save_github_manifest_binding(&stale, None).unwrap());
    *f.reader.fail_handle.borrow_mut() = Some(earlier.credential_reference.clone());

    f.discover();
    assert_eq!(f.cards.filed.get(), 0, "one unanswered proposal at a time");

    f.elsewhere.borrow_mut().insert(earlier.agent_id.clone());
    let reads = f.reader.calls.get();
    f.discover();
    assert_eq!(f.cards.filed.get(), 1, "the local bot's card is filed");
    assert_eq!(
        f.reader.calls.get(),
        reads + 1,
        "only the local bot is read"
    );
}

/// The App key is in the vaults of two computers, each with its own store and
/// its own approvals. The person must get each card once.
#[test]
fn two_computers_with_the_same_app_key_file_each_card_once_across_a_move() {
    let (mut old, mut new) = (Fixture::new(), Fixture::new());
    let filed = |old: &Fixture, new: &Fixture| (old.cards.filed.get(), new.cards.filed.get());
    let mut at = NOW;
    let mut discover = |old: &mut Fixture, new: &mut Fixture| {
        for computer in [old, new] {
            computer.pass().discover(at).unwrap();
        }
        at += DISCOVERY_INTERVAL.as_millis() as i64;
    };
    new.lives_here.store(false, Ordering::SeqCst);
    discover(&mut old, &mut new);
    assert_eq!(filed(&old, &new), (1, 0), "before the move");

    // A bot with an open card can't start moving, so the old computer has none.
    let mut fresh = Fixture::new();
    std::mem::swap(&mut old, &mut fresh);
    for computer in [&old, &new] {
        computer.lives_here.store(false, Ordering::SeqCst);
    }
    discover(&mut old, &mut new);
    assert_eq!(filed(&old, &new), (0, 0), "while the bot moves");
    assert_eq!(old.reader.calls.get() + new.reader.calls.get(), 0);

    new.lives_here.store(true, Ordering::SeqCst);
    discover(&mut old, &mut new);
    assert_eq!(filed(&old, &new), (0, 1), "after the move");
}

#[test]
fn a_move_during_listing_prevents_proposal_and_local_progress() {
    let mut f = Fixture::new();
    *f.reader.move_away.borrow_mut() = Some(f.lives_here.clone());
    f.discover();
    assert_eq!(f.reader.calls.get(), 1);
    assert_eq!(f.vault.proposals(), 0);
    assert!(f.store.github_manifest_bindings().unwrap().is_empty());
}

#[test]
fn supersession_reproposes_on_next_pass() {
    let mut f = Fixture::new();
    *f.vault.reply.lock().unwrap() = sample("refusal.superseded");
    f.discover();
    assert_eq!(f.cards.filed.get(), 0);
    assert!(!f.progress.stopped());
    *f.vault.reply.lock().unwrap() = sample("propose.reply");
    f.discover();
    assert_eq!(f.cards.filed.get(), 1);
}

#[test]
fn identity_mismatch_stops_proposals_for_only_that_agent() {
    let mut f = Fixture::new();
    let earlier = f.add_earlier_handle();
    f.repositories(&[REPO, "octo-owner/second"]);
    f.vault.refuse_agent(&earlier, "refusal.identity_mismatch");

    f.discover();
    assert_eq!(f.cards.filed.get(), 1, "the other bot can still propose");
    assert!(!f.progress.stopped());
    f.discover();

    let calls = f.vault.calls.lock().unwrap();
    let targets: Vec<_> = calls
        .iter()
        .map(|(method, params)| {
            assert_eq!(method, "manifest.propose_binding");
            (
                params["agent_id"].as_str().unwrap(),
                params["repo"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        targets,
        [
            (earlier.agent_id.as_str(), REPO),
            (AGENT, REPO),
            (AGENT, REPO)
        ]
    );
}

#[test]
fn identity_mismatch_preserves_only_live_owner_decisions() {
    for has_card in [true, false] {
        let mut f = Fixture::new();
        let earlier = f.add_earlier_handle();
        let waiting_repo = "octo-owner/second";
        f.repositories(&[REPO, waiting_repo]);
        let mut pending = f.seed_waiting(&earlier, waiting_repo, 2);
        let card = pending.card_id.clone().unwrap();
        if !has_card {
            pending.card_id = None;
            assert!(f
                .store
                .save_github_manifest_binding(&pending, None)
                .unwrap());
        }
        f.vault.refuse_agent(&earlier, "refusal.identity_mismatch");

        f.discover();
        if has_card {
            assert_eq!(f.vault.proposals(), 1, "the live card occupies the slot");
            assert_eq!(f.cards.filed.get(), 0);
            f.discover();
            assert_eq!(
                f.cards.checked.borrow().as_slice(),
                [card.as_str(), card.as_str()]
            );
            assert_eq!(f.vault.proposals(), 1, "the stopped bot does not retry");

            f.cards
                .states
                .borrow_mut()
                .insert(card, CardState::Declined);
            f.discover();
            assert_eq!(f.record_for(&earlier, waiting_repo).state, "declined");
        }
        assert_eq!(f.cards.filed.get(), 1, "B can propose once no card is live");
        assert_eq!(f.vault.proposals(), 2);
        assert_eq!(f.vault.calls.lock().unwrap()[1].1["agent_id"], AGENT);
    }
}

#[test]
fn global_refusal_still_stops_proposals_for_all_agents() {
    let mut f = Fixture::new();
    let earlier = f.add_earlier_handle();
    f.vault
        .refuse_agent(&earlier, "refusal.manifest_setup_incomplete");

    f.discover();
    assert!(f.progress.stopped());
    let before = f.reader.calls.get();
    f.discover();
    assert_eq!(f.reader.calls.get(), before);
    assert_eq!(f.vault.proposals(), 1);
}

#[test]
fn a_cross_session_card_conflict_is_durable_and_only_the_watch_advances_it() {
    let mut f = Fixture::new();
    f.cards.conflict.set(true);
    f.discover();
    assert_eq!(f.record().state, "card_conflict");
    assert_eq!(f.cards.attempts.get(), 1);
    f.progress = Progress::default();
    f.discover();
    assert_eq!(f.cards.attempts.get(), 1);
    assert_eq!(f.vault.proposals(), 1);
    *f.vault.status.lock().unwrap() = sample("active_status.ready");
    f.notice();
    assert!(f.bound());
    assert_eq!(f.cards.filed.get(), 0);
}

#[test]
fn real_card_adapter_samples_feed_the_discovery_and_activation_sequence() {
    use crate::consent_card::{ConsentCards, ElicitationCallError, ElicitationRoute};
    struct Route {
        outcome: &'static str,
    }
    impl ElicitationRoute for Route {
        fn call_scoped(
            &self,
            _: &crate::scope::CallScope,
            _: &str,
            _: Value,
            _: std::time::Duration,
        ) -> Result<Value, ElicitationCallError> {
            panic!("unexpected scoped card")
        }
        fn call_unscoped(
            &self,
            method: &str,
            _: Value,
            _: std::time::Duration,
        ) -> Result<Value, ElicitationCallError> {
            if method == "consent.request" {
                return Ok(json!({"elicitation_id":"el_1"}));
            }
            let op = if method == "consent.get" {
                "get"
            } else {
                assert_eq!(method, "consent.await");
                "await"
            };
            let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../plexus-module/tests/fixtures/cingulate-consent-requester/vectors/manifest-binding-v1/filer-{op}-{}.json",self.outcome));
            Ok(
                serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap()["reply"]
                    ["result"]
                    .clone(),
            )
        }
    }
    for outcome in ["allowed", "declined", "expired"] {
        let mut f = Fixture::new();
        let cards = ConsentCards::new(std::sync::Arc::new(Route { outcome }));
        {
            let mut pass = f.pass();
            pass.cards = &cards;
            pass.discover(NOW).unwrap();
        }
        assert_eq!(f.record().card_id.as_deref(), Some("el_1"));
        assert!(!f.bound());
        {
            let mut pass = f.pass();
            pass.cards = &cards;
            pass.notice(sample("watch.stored"), NOW).unwrap();
        }
        assert!(!f.bound());
        *f.vault.status.lock().unwrap() = sample("active_status.ready");
        {
            let mut pass = f.pass();
            pass.cards = &cards;
            pass.follow_ready(NOW).unwrap();
        }
        assert_eq!(f.bound(), outcome == "allowed");
        if outcome != "allowed" {
            assert_eq!(
                f.record().state,
                if outcome == "declined" {
                    "declined"
                } else {
                    "expired"
                }
            );
        }
    }
}
