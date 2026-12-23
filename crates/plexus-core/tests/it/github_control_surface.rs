use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use plexus_core::catalog::facade_only_from_stored_manifest;
use plexus_core::credentials::InstallationRepositories;
use plexus_core::github::control::{
    self, AgentPermission, InstallationReader, Inventory, InventoryHandle,
};
use plexus_core::storage::PlexusStore;
use plexus_core::{ingest_value, CATALOG_PRINCIPAL};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};

fn store() -> PlexusStore {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let store = plexus_core::test_scratch::open_store(&StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: format!(
            "github-control-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: plexus_core::test_scratch::store_path(),
        },
    })
    .unwrap();
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &github_manifest())
        .unwrap();
    store
}

// Parse the shipped reviewed JSONC rather than deriving expected catalog rows
// from the seeder under test.
fn github_manifest() -> plexus_core::IngestedManifest {
    let source = include_str!(concat!("../", "../../../catalog/github_rest.jsonc"));
    let clean = subc_jsonc::jsonc_to_json(source).expect("shipped catalog is valid JSONC");
    ingest_value(serde_json::from_str(&clean).unwrap()).unwrap()
}

struct Reader(AtomicUsize);
impl InstallationReader for Reader {
    fn repositories(&self, credential_id: &str) -> Result<InstallationRepositories, String> {
        self.0.fetch_add(1, Ordering::Relaxed);
        if credential_id == "github_app:bad" {
            return Err("installation_repositories_github_unavailable".into());
        }
        if credential_id == "github_app:retired" {
            return Err("installation_repositories_not_found".into());
        }
        let repositories = (0..100)
            .map(|i| format!("org/repo{i}"))
            .chain(["org/last".into(), "org/unbound".into()]);
        Ok(InstallationRepositories::selected(repositories))
    }
}

fn inventory() -> Inventory {
    Inventory {
        version: "github-grant-import.v1".into(),
        handles: vec![InventoryHandle {
            app_handle_id: "app-one".into(),
            agent_id: "agent-one".into(),
            app_id: 42,
            installation_id: None,
            credential_id: "github_app:app-one".into(),
            status: "enabled".into(),
            grants: vec![AgentPermission {
                action: "create_issue".into(),
                repository: "org/last".into(),
                provenance: "today-grant-1".into(),
                policy: "allow".into(),
            }],
        }],
    }
}

#[derive(Default)]
struct ListingVault {
    methods: std::sync::Mutex<Vec<String>>,
}

impl plexus_core::credentials::CkcredRoutePeer for ListingVault {
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
        self.methods.lock().unwrap().push(method.into());
        assert_eq!(method, "credential.installation_repositories");
        assert_eq!(params, json!({"credential_id":"github_app:app-one"}));
        Ok(json!({"result":{
            "repository_selection":"selected","total_count":1,
            "repositories":[{"full_name":"org/last","private":false}]
        }}))
    }
}

#[test]
fn import_lists_repositories_without_preparing_an_app_credential() {
    let store = store();
    let vault = std::sync::Arc::new(ListingVault::default());
    let reader = control::VaultInstallationReader::new(vault.clone());
    control::import(&store, "direct", &inventory(), &reader, true).unwrap();
    assert_eq!(
        vault.methods.lock().unwrap().as_slice(),
        ["credential.installation_repositories"]
    );
}

#[test]
fn probe_lists_repositories_without_preparing_an_app_credential() {
    let store = store();
    let vault = std::sync::Arc::new(ListingVault::default());
    let reader = control::VaultInstallationReader::new(vault.clone());
    control::import(&store, "direct", &inventory(), &reader, false).unwrap();
    vault.methods.lock().unwrap().clear();
    control::probe(&store, "direct", "app-one", &reader, 1).unwrap();
    assert_eq!(
        vault.methods.lock().unwrap().as_slice(),
        ["credential.installation_repositories"]
    );
}

struct UnsupportedVault {
    code: &'static str,
    methods: std::sync::Mutex<Vec<String>>,
}

impl plexus_core::credentials::CkcredRoutePeer for UnsupportedVault {
    fn call(
        &self,
        method: &str,
        _: Value,
    ) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
        self.methods.lock().unwrap().push(method.into());
        Ok(json!({"code":self.code}))
    }
}

#[test]
fn an_unsupported_vault_listing_never_falls_back_to_a_scoped_credential() {
    for code in ["unknown_method", "unsupported_method"] {
        let vault = std::sync::Arc::new(UnsupportedVault {
            code,
            methods: std::sync::Mutex::new(Vec::new()),
        });
        let reader = control::VaultInstallationReader::new(vault.clone());
        assert_eq!(
            reader.repositories("github_app:app-one").unwrap_err(),
            "installation_repositories_unsupported"
        );
        assert_eq!(
            vault.methods.lock().unwrap().as_slice(),
            ["credential.installation_repositories"]
        );
    }
}

#[test]
fn inventory_handle_and_credential_must_name_the_same_app() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    let mut input = inventory();
    input.handles[0].credential_id = "github_app:other".into();
    assert_eq!(
        control::import(&store, "direct", &input, &reader, true).unwrap_err(),
        "inventory_handle_invalid"
    );
    assert_eq!(reader.0.load(Ordering::Relaxed), 0);
}

#[test]
fn import_preview_detects_existing_handle_before_apply() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    control::import(&store, "direct", &inventory(), &reader, false).unwrap();
    assert!(control::import(&store, "direct", &inventory(), &reader, true).is_err());
}

#[test]
fn import_mints_one_agent_grant_per_action_not_per_repository() {
    let store = store();
    let mut input = inventory();
    let mut second = input.handles[0].grants[0].clone();
    second.repository = "org/repo0".into();
    input.handles[0].grants.push(second);
    let plan = control::import(
        &store,
        "direct",
        &input,
        &Reader(AtomicUsize::new(0)),
        false,
    )
    .unwrap();
    assert_eq!(plan["agents"]["agent-one"].as_array().unwrap().len(), 2);
    assert_eq!(
        store
            .list_grants("direct", "github-handle-app-one")
            .unwrap()
            .iter()
            .filter(|grant| grant.grant_id.contains(":agent:"))
            .count(),
        1
    );
}

#[test]
fn failed_probe_clears_previous_proof() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    control::import(&store, "direct", &inventory(), &reader, false).unwrap();
    control::probe(&store, "direct", "app-one", &reader, 1).unwrap();
    store
        .bind_github_repo("org/inaccessible", "app-one")
        .unwrap();
    assert!(control::probe(&store, "direct", "app-one", &reader, 2).is_err());
    assert_eq!(
        store
            .github_handle_and_bindings("app-one")
            .unwrap()
            .unwrap()
            .0
            .proven_at,
        None
    );
}

#[test]
fn probe_cannot_prove_a_rotated_credential_or_changed_binding() {
    struct ChangingReader<'a> {
        store: &'a PlexusStore,
        rotate: bool,
    }
    impl InstallationReader for ChangingReader<'_> {
        fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
            if self.rotate {
                let (mut handle, _) = self
                    .store
                    .github_handle_and_bindings("app-one")
                    .unwrap()
                    .unwrap();
                handle.credential_generation += 1;
                self.store.put_github_handle(&handle).unwrap();
            } else {
                self.store.bind_github_repo("org/new", "app-one").unwrap();
            }
            Ok(InstallationRepositories::selected(["org/last"]))
        }
    }
    for rotate in [false, true] {
        let store = store();
        control::import(
            &store,
            "direct",
            &inventory(),
            &Reader(AtomicUsize::new(0)),
            false,
        )
        .unwrap();
        assert_eq!(
            control::probe(
                &store,
                "direct",
                "app-one",
                &ChangingReader {
                    store: &store,
                    rotate
                },
                1
            )
            .unwrap_err(),
            "store_failure"
        );
        assert_eq!(
            store
                .github_handle_and_bindings("app-one")
                .unwrap()
                .unwrap()
                .0
                .proven_at,
            None
        );
    }
}

#[test]
fn import_requires_direct_and_does_not_read_vault_on_refusal() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    assert_eq!(
        control::import(
            &store,
            plexus_core::github::AFT_PRINCIPAL,
            &inventory(),
            &reader,
            false
        )
        .unwrap_err(),
        "operator_authority_required"
    );
    assert_eq!(reader.0.load(Ordering::Relaxed), 0);
    assert!(store
        .github_handle_and_bindings("app-one")
        .unwrap()
        .is_none());
}

#[test]
fn import_plan_grants_aft_basal_and_only_the_current_prefrontal_principal() {
    let store = store();
    let plan = control::import(
        &store,
        "direct",
        &inventory(),
        &Reader(AtomicUsize::new(0)),
        true,
    )
    .unwrap();
    let grants = plan["module_grants"].as_array().unwrap();
    assert_eq!(
        grants
            .iter()
            .map(|row| row["grantee_principal"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["reserved:aft", "reserved:prefrontal", "reserved:basal"]
    );
}

#[test]
fn import_resolves_repositories_through_one_vault_snapshot() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    let plan = control::import(&store, "direct", &inventory(), &reader, true).unwrap();
    assert_eq!(plan["agents"]["agent-one"][0]["repository"], "org/last");
    assert_eq!(plan["module_grants"].as_array().unwrap().len(), 3);
    assert_eq!(reader.0.load(Ordering::Relaxed), 1);
    assert!(store
        .github_handle_and_bindings("app-one")
        .unwrap()
        .is_none());
    control::import(&store, "direct", &inventory(), &reader, false).unwrap();
    assert_eq!(
        store
            .github_handle_and_bindings("app-one")
            .unwrap()
            .unwrap()
            .1,
        vec!["org/last"]
    );
    assert_eq!(store.github_repo_binding_generation().unwrap(), 1);
    // An imported handle's allowlist has the same shape bind_github_repo
    // writes: the single installation owner plus bare repository names, since
    // REST calls carry owner and repo as separate path arguments.
    let filters = store
        .connection("direct", "github-handle-app-one")
        .unwrap()
        .unwrap()
        .resource_filters;
    assert_eq!(filters["values"]["owner"], "org");
    assert_eq!(filters["values"]["repo"], serde_json::json!(["last"]));
    assert_eq!(
        filters["write_enabling"],
        serde_json::json!(["owner", "repo"])
    );
    let seeded = store
        .list_catalog_actions_all("direct", "github-handle-app-one")
        .unwrap();
    let declared = github_manifest().manifest.actions_baseline;
    assert_eq!(
        seeded.len(),
        declared.len(),
        "every reviewed action must be seeded"
    );
    for declaration in &declared {
        let action = seeded
            .iter()
            .find(|action| action.name == declaration.name)
            .unwrap_or_else(|| panic!("missing reviewed action {}", declaration.name));
        assert_eq!(
            action.risk,
            match declaration.risk {
                plexus_core::manifest::Risk::Read => "read",
                plexus_core::manifest::Risk::Write => "write",
                plexus_core::manifest::Risk::Destructive => "destructive",
            },
            "{} risk",
            action.name
        );
        assert_eq!(
            facade_only_from_stored_manifest(&store, action),
            declaration.facade_only,
            "{} facade_only",
            action.name
        );
    }
    let grants = store
        .list_grants("direct", "github-handle-app-one")
        .unwrap();
    let basal = grants
        .iter()
        .find(|row| row.grantee_principal == "reserved:basal")
        .unwrap();
    assert_eq!(basal.authority_kind, "invoke");
    assert_eq!(basal.risk_ceiling, "write");
    assert_eq!(
        basal.action_selectors,
        [
            "github.issue.get",
            "github.issue.search",
            "github.issue_comment.get",
            "github.issue_comments.list",
            "add_reaction"
        ]
    );
    assert_eq!(
        plan["module_grants"][2]["action_selectors"],
        serde_json::json!(basal.action_selectors)
    );
    assert_eq!(grants.len(), 4);
    assert_eq!(
        grants
            .iter()
            .filter(|row| row.grantee_principal == plexus_core::github::AFT_PRINCIPAL)
            .count(),
        2
    );
    assert!(grants
        .iter()
        .any(|row| row.grant_id.contains("today-grant-1")));
    for principal in [
        plexus_core::github::AFT_PRINCIPAL,
        plexus_core::github::PREFRONTAL_PRINCIPAL,
        "reserved:prefrontal",
    ] {
        assert_eq!(
            store
                .connection_for_invoke(principal, "github-handle-app-one")
                .unwrap()
                .unwrap()
                .principal,
            "direct"
        );
    }
    assert!(
        control::import(&store, "direct", &inventory(), &reader, false).is_err(),
        "import only once"
    );
    for grant in grants {
        assert!(store.revoke_grant("direct", &grant.grant_id).unwrap());
    }
    assert!(store
        .list_grants("direct", "github-handle-app-one")
        .unwrap()
        .iter()
        .all(|row| row.revoked_at_ms.is_some()));
    assert!(!store
        .github_module_grant("github-handle-app-one", plexus_core::github::AFT_PRINCIPAL)
        .unwrap());
}

#[test]
fn import_rolls_back_connection_handle_bindings_and_grants_on_a_late_error() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    let mut input = inventory();
    let mut second = input.handles[0].clone();
    second.app_handle_id = "app-two".into();
    second.agent_id = "agent-two".into();
    second.credential_id = "github_app:app-two".into();
    second.grants[0].provenance = "today-grant-2".into();
    second.grants[0].repository = "org/last".into();
    input.handles.push(second);
    assert!(control::import(&store, "direct", &input, &reader, false).is_err());
    assert!(store
        .github_handle_and_bindings("app-one")
        .unwrap()
        .is_none());
    assert!(store
        .github_handle_and_bindings("app-two")
        .unwrap()
        .is_none());
    for id in ["github-handle-app-one", "github-handle-app-two"] {
        assert!(
            store
                .list_catalog_actions_all("direct", id)
                .unwrap()
                .is_empty(),
            "failed import left catalog rows for {id}"
        );
    }
    assert_eq!(store.github_repo_binding_generation().unwrap(), 0);
    assert!(!store
        .github_module_grant("github-handle-app-one", plexus_core::github::AFT_PRINCIPAL)
        .unwrap());
}

#[test]
fn bindings_read_requires_a_module_grant_and_reports_rebinding_generation() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    let connection = "github-handle-app-one";
    assert_eq!(
        control::bindings_read(&store, plexus_core::github::AFT_PRINCIPAL, connection)
            .unwrap_err()
            .reason_code(),
        "module_grant_absent"
    );
    let mut input = inventory();
    let mut second = input.handles[0].clone();
    second.app_handle_id = "app-two".into();
    second.agent_id = "agent-two".into();
    second.credential_id = "github_app:app-two".into();
    second.grants[0].repository = "org/repo0".into();
    input.handles.push(second);
    control::import(&store, "direct", &input, &reader, false).unwrap();
    let before =
        control::bindings_read(&store, plexus_core::github::AFT_PRINCIPAL, connection).unwrap();
    assert_eq!(
        before["bindings"],
        json!([{"repository":"org/last","app_handle_id":"app-one","agent_id":"agent-one"}])
    );
    assert_eq!(
        control::bindings_read(&store, "reserved:other", connection)
            .unwrap_err()
            .reason_code(),
        "module_grant_absent"
    );
    assert_eq!(
        control::bindings_read(
            &store,
            plexus_core::github::PREFRONTAL_PRINCIPAL,
            connection
        )
        .unwrap()["bindings"],
        before["bindings"]
    );
    store.bind_github_repo("org/last", "app-two").unwrap();
    let after =
        control::bindings_read(&store, plexus_core::github::AFT_PRINCIPAL, connection).unwrap();
    assert!(
        after["repo_binding_generation"].as_i64().unwrap()
            > before["repo_binding_generation"].as_i64().unwrap()
    );
    assert_eq!(after["bindings"], json!([]));
}

#[test]
fn bindings_read_for_agent_selects_only_permitted_agent_rows() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    let mut input = inventory();
    let mut second = input.handles[0].clone();
    second.app_handle_id = "app-two".into();
    second.agent_id = "agent-two".into();
    second.credential_id = "github_app:app-two".into();
    second.grants[0].repository = "org/repo0".into();
    input.handles.push(second);
    control::import(&store, "direct", &input, &reader, false).unwrap();
    store.bind_github_repo("org/aaa", "app-two").unwrap();
    let generation = store.github_repo_binding_generation().unwrap();
    assert_eq!(
        control::bindings_read_for_agent(&store, plexus_core::github::AFT_PRINCIPAL, "agent-two")
            .unwrap(),
        json!({"repo_binding_generation":generation,"bindings":[
            {"repository":"org/aaa","app_handle_id":"app-two","agent_id":"agent-two"},
            {"repository":"org/repo0","app_handle_id":"app-two","agent_id":"agent-two"}
        ],"unusable":[]})
    );
    for (connection, expires_at) in [
        ("github-handle-app-one", None),
        ("github-handle-app-two", Some(1)),
    ] {
        store
            .insert_grant(&plexus_core::GrantInput {
                grant_id: format!("reader-{connection}"),
                principal: "direct".into(),
                connection_id: connection.into(),
                grantee_principal: "reserved:reader".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec![],
                authority_kind: "invoke".into(),
                expires_at,
            })
            .unwrap();
    }
    let generation = store.github_repo_binding_generation().unwrap();
    assert_eq!(
        control::bindings_read_for_agent(&store, "reserved:reader", "agent-one").unwrap(),
        json!({"repo_binding_generation":generation,"bindings":[
            {"repository":"org/last","app_handle_id":"app-one","agent_id":"agent-one"}
        ]})
    );
    for (caller, agent) in [
        ("reserved:reader", "agent-two"),
        ("reserved:other", "agent-one"),
    ] {
        assert_eq!(
            control::bindings_read_for_agent(&store, caller, agent).unwrap(),
            json!({"repo_binding_generation":generation,"bindings":[]})
        );
    }
}

#[test]
fn probe_requires_direct_and_records_proof_only_after_complete_readback() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    control::import(&store, "direct", &inventory(), &reader, false).unwrap();
    assert_eq!(
        control::probe(
            &store,
            plexus_core::github::AFT_PRINCIPAL,
            "app-one",
            &reader,
            0
        )
        .unwrap_err(),
        "operator_authority_required"
    );
    assert_eq!(
        store
            .github_handle_and_bindings("app-one")
            .unwrap()
            .unwrap()
            .0
            .proven_at,
        None
    );
    store
        .bind_github_repo("org/inaccessible", "app-one")
        .unwrap();
    assert!(control::probe(&store, "direct", "app-one", &reader, 0)
        .unwrap_err()
        .contains("org/inaccessible"));
    assert_eq!(
        store
            .github_handle_and_bindings("app-one")
            .unwrap()
            .unwrap()
            .0
            .proven_at,
        None
    );
    store.unbind_github_repo("org/inaccessible").unwrap();
    control::probe(&store, "direct", "app-one", &reader, 8).unwrap();
    assert_eq!(
        store
            .github_handle_and_bindings("app-one")
            .unwrap()
            .unwrap()
            .0
            .proven_at,
        Some(8)
    );
}

/// The import refuses an ask_first policy on a read, a repository the
/// installation does not list, and an installation listing the vault refuses.
#[test]
fn inventory_rejects_ask_first_reads_unreachable_repos_and_refused_installations() {
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    let mut input = inventory();
    input.handles[0].grants[0].action = "github.issue.get".into();
    input.handles[0].grants[0].policy = "ask_first".into();
    assert_eq!(
        control::import(&store, "direct", &input, &reader, false).unwrap_err(),
        "inventory_grant_invalid"
    );
    input.handles[0].grants[0].policy = "allow".into();
    input.handles[0].grants[0].repository = "org/not-listed".into();
    assert!(control::import(&store, "direct", &input, &reader, false)
        .unwrap_err()
        .contains("org/not-listed"));
    input.handles[0].credential_id = "github_app:retired".into();
    input.handles[0].app_handle_id = "retired".into();
    assert_eq!(
        control::import(&store, "direct", &input, &reader, false).unwrap_err(),
        "installation_repositories_not_found"
    );
}

/// A vault that resolves every scoped read to the credential it was asked for,
/// with the credential id itself as the token, and counts the reads.
#[derive(Default)]
struct CountingVault(AtomicUsize);
impl plexus_core::credentials::CkcredRoutePeer for CountingVault {
    fn call(
        &self,
        _: &str,
        params: Value,
    ) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let id = params["credential_id"].as_str().unwrap_or_default();
        Ok(json!({"result": {
            "payload": id.as_bytes(),
            "expires_at_ms": 3_600_000,
            "record_version": 1,
            "credential_id": id,
        }}))
    }
}

/// The probe and the bind do not disturb the dispatch token cached for the
/// handle row's current credential generation.
#[test]
fn probe_and_bind_keep_the_dispatch_token_of_the_handles_generation() {
    use plexus_core::credentials::CkcredCredentialSource;
    use plexus_core::github::credential::HandleCredentialPreparer;
    let store = store();
    let reader = Reader(AtomicUsize::new(0));
    control::import(&store, "direct", &inventory(), &reader, false).unwrap();
    // The handle's credential has been rotated past the imported generation.
    let (mut handle, _) = store
        .github_handle_and_bindings("app-one")
        .unwrap()
        .unwrap();
    handle.credential_generation = 3;
    store.put_github_handle(&handle).unwrap();
    let vault = std::sync::Arc::new(CountingVault::default());
    let preparer = HandleCredentialPreparer::new(
        CkcredCredentialSource::new(vault.clone()),
        std::sync::Arc::new(|| 0),
    );
    // Dispatch prepares the handle's current generation.
    preparer
        .prepare("app-one", 3, "github_app:app-one")
        .unwrap();
    control::probe(&store, "direct", "app-one", &reader, 1).unwrap();
    control::bind(
        &store,
        "direct",
        "app-one",
        &["org/repo1".to_owned()],
        &reader,
        false,
    )
    .unwrap();
    preparer
        .prepare("app-one", 3, "github_app:app-one")
        .unwrap();
    assert_eq!(
        vault.0.load(Ordering::SeqCst),
        1,
        "the probe and bind used no installation token, and the second dispatch used the cache"
    );
}

struct BotGateStore;
impl plexus_core::github::facade::gates::GateStore for BotGateStore {
    fn handle(
        &self,
        _: &str,
    ) -> Result<Option<plexus_core::github::facade::gates::Handle>, String> {
        Ok(Some(plexus_core::github::facade::gates::Handle {
            app_handle_id: "app-fixture".into(),
            agent_id: "agent-fixture".into(),
            connection_id: "github-handle-app-fixture".into(),
            connection_principal: "direct".into(),
            credential_reference: "github_app:app-fixture".into(),
            status: "enabled".into(),
            proven: true,
        }))
    }
    fn handle_for_agent(
        &self,
        agent: &str,
    ) -> Result<Option<plexus_core::github::facade::gates::Handle>, String> {
        Ok(self
            .handle("app-fixture")?
            .filter(|handle| handle.agent_id == agent))
    }
    fn binding(
        &self,
        _: &str,
    ) -> Result<Option<(plexus_core::github::resolver::Binding, String)>, String> {
        Ok(Some((
            plexus_core::github::resolver::Binding {
                app_handle_id: "app-fixture".into(),
                connection_id: "github-handle-app-fixture".into(),
            },
            "agent-fixture".into(),
        )))
    }
    fn authority(
        &self,
        _: &plexus_core::github::facade::gates::Handle,
        _: &str,
        _: &str,
        _: &plexus_core::github::facade::request_map::MappedRequest,
        _: &str,
    ) -> Result<plexus_core::github::facade::gates::Authority, String> {
        Ok(plexus_core::github::facade::gates::Authority {
            module_grant: false,
            agent_grant: true,
            pair_allowed: true,
            module_effect: "allow".into(),
            agent_effect: None,
            baseline: Value::Null,
        })
    }
    fn receipt(
        &self,
        _: &str,
        _: &str,
    ) -> Result<Option<plexus_core::github::receipt::Receipt>, String> {
        Ok(None)
    }
    fn claim(
        &self,
        _: &str,
        _: &str,
        _: &plexus_core::github::facade::request_map::MappedRequest,
        _: &plexus_core::github::facade::gates::Handle,
        _: &str,
        _: &Value,
        _: &[plexus_core::github::receipt::Effect],
        _: bool,
        _: i64,
        _: i64,
    ) -> Result<plexus_core::github::receipt::Claim, String> {
        panic!("missing module grant reached claim")
    }
}

#[test]
fn bot_request_requires_a_module_grant_even_with_a_delegating_stamp() {
    let scope = crate::scope_support::delegating_scope("agent-fixture");
    let request = json!({"repository":"org/last","action":"issue create","title":"hello"});
    for caller in [plexus_core::github::AFT_PRINCIPAL, "reserved:other"] {
        let reply = plexus_core::github::facade::gates::run_scoped(
            &BotGateStore,
            caller,
            Some(&scope),
            &request,
            "nonce",
            "request-id",
            "owner",
            1_700_000_100_000,
            120,
        );
        assert_eq!(reply.refusal_code.as_deref(), Some("module_grant_absent"));
        assert_eq!(reply.gate, "G6");
    }
}

#[test]
fn import_and_read_upgrade_share_all_bot_read_actions() {
    let expected = [
        "github.repo.get",
        "github.search.code",
        "github.search.issues",
        "github.pulls.open",
        "github.actions.job.get",
        "github.actions.job_log",
    ];
    assert_eq!(plexus_core::github::reads::bot::GRANT_ACTIONS, expected);
    let store = store();
    control::import(
        &store,
        "direct",
        &inventory(),
        &Reader(AtomicUsize::new(0)),
        false,
    )
    .unwrap();
    let request = plexus_core::storage::github_store::GithubHandleReadGrant {
        app_handle_id: Some("app-one".into()),
        all_handles: false,
        module: "reserved:aft".into(),
        actions: expected.iter().map(|action| (*action).to_owned()).collect(),
        dry_run: false,
    };
    let plan = control::grant_read(&store, "direct", &request).unwrap();
    assert_eq!(
        plan["handles"][0]["ceiling_additions"],
        serde_json::json!([])
    );
    assert_eq!(
        plan["handles"][0]["catalog_additions"],
        serde_json::json!([])
    );
    assert_eq!(plan["handles"][0]["grants"][0]["op"], "unchanged");
}
