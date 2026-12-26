use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use plexus_core::credentials::{ResolvedCredential, StubCredentialSource};
use plexus_core::github::credential::{
    test_support::FixedHandleReadToken, HandleCredentialProvider,
};
use plexus_core::github::reads::{read, ReadError};
use plexus_core::governance::{Denial, GovernanceEngine, ResolverDenial};
use plexus_core::storage::github_store::{GithubGovernanceSeams, GithubHandle, GithubImportRow};
use plexus_core::transport::{Transport, TransportRequest, TransportResponse};
use plexus_core::{ingest_value, PlexusStore, CATALOG_PRINCIPAL};
use serde_json::json;
use std::sync::{Arc, Mutex};

const PRINCIPAL: &str = plexus_core::github::PREFRONTAL_PRINCIPAL;
const NARROWED_READ: &[u8] = b"narrowed-handle-read";

#[derive(Default)]
struct Wire {
    events: Mutex<Vec<String>>,
    requests: Mutex<Vec<TransportRequest>>,
}
impl Transport for Wire {
    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        let event = if credential.payload() == NARROWED_READ {
            "github:narrowed"
        } else {
            "github"
        };
        self.events.lock().unwrap().push(event.into());
        let answer = match request.action.as_str() {
            "github.issue.get" => json!({"number":7}),
            "github.issue.search" => json!({"items":[
                {"repository_url":"https://api.github.com/repos/o/x"},
                {"repository_url":"https://api.github.com/repos/o/unbound"}],"total_count":2}),
            "github.issue_comments.list" => {
                if request.args["page"] == 1 {
                    json!((0..100).map(|n| json!({"id":n})).collect::<Vec<_>>())
                } else {
                    json!([{"id":101}])
                }
            }
            other => panic!("unexpected action {other}"),
        };
        self.requests.lock().unwrap().push(request);
        TransportResponse::success(answer)
    }
}
impl HandleCredentialProvider for Wire {
    fn prepare(
        &self,
        _: &str,
        _: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, &'static str> {
        self.events
            .lock()
            .unwrap()
            .push(format!("scoped:{reference}"));
        Ok(ResolvedCredential::anonymous())
    }
    fn vendor_status(&self, _: &str, _: i64, _: &str, _: u64, _: u16) {}
}

fn manifest() -> plexus_core::IngestedManifest {
    let source = include_str!(concat!("../", "../../../catalog/github_rest.jsonc"));
    let clean = subc_jsonc::jsonc_to_json(source).expect("shipped catalog is valid JSONC");
    ingest_value(serde_json::from_str(&clean).unwrap()).unwrap()
}

fn setup() -> (
    Arc<PlexusStore>,
    GovernanceEngine<StubCredentialSource, Wire>,
    Arc<Wire>,
) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: format!(
            "wake-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: plexus_core::test_scratch::store_path(),
        },
    };
    let store = Arc::new(plexus_core::test_scratch::open_store(&descriptor).unwrap());
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &manifest())
        .unwrap();
    for (id, repositories) in [("x", vec!["o/x", "o/also-x"]), ("y", vec!["o/y"])] {
        store
            .import_github_handles(&[GithubImportRow {
                handle: GithubHandle {
                    app_handle_id: id.into(),
                    agent_id: format!("agent-{id}"),
                    app_id: 1,
                    installation_id: None,
                    credential_reference: format!("github_app:{id}"),
                    credential_generation: 0,
                    status: "enabled".into(),
                    proven_at: None,
                    connection_principal: "direct".into(),
                    connection_id: format!("github-handle-{id}"),
                },
                repositories: repositories.into_iter().map(str::to_owned).collect(),
                grants: vec![],
                module_actions: vec![
                    "github.issue.get".into(),
                    "github.issue_comments.list".into(),
                    "github.issue.search".into(),
                ],
                policies: vec![],
            }])
            .unwrap();
    }
    let wire = Arc::new(Wire::default());
    let mut engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::default()),
        wire.clone(),
    )
    .with_governance_seams(Arc::new(GithubGovernanceSeams {
        store: store.clone(),
        credential_provider: Some(wire.clone()),
    }));
    store.assume_github_vault_view();
    engine.set_github_policy_tokens(Arc::new(FixedHandleReadToken(ResolvedCredential::new(
        NARROWED_READ.to_vec(),
        None,
        1,
    ))));
    (store, engine, wire)
}

#[test]
fn prefrontal_reads_use_bound_handle_and_narrowed_token() {
    let (store, engine, wire) = setup();
    assert!(wire.events.lock().unwrap().is_empty());
    assert_eq!(
        read(
            &engine,
            PRINCIPAL,
            "github.issue.get",
            &json!("o/x"),
            &json!({"issue_number":7})
        )
        .unwrap()["number"],
        7
    );
    assert_eq!(*wire.events.lock().unwrap(), ["github:narrowed"]);
    let request = &wire.requests.lock().unwrap()[0];
    assert_eq!(request.connection_id, "github-handle-x");
    assert_eq!(request.args["owner"], "o");
    assert_eq!(request.args["repo"], "x");
    assert!(store.list_action_requests(PRINCIPAL).unwrap().is_empty());
    let rows = store.list_audit("direct").unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].request_id, rows[1].request_id);
}

#[test]
fn resolver_refusals_do_not_load_a_connection_or_contact_vault() {
    for (action, repository, args, reason) in [
        (
            "github.issue.get",
            json!("o/unbound"),
            json!({"issue_number":7}),
            ResolverDenial::RepositoryUnbound,
        ),
        (
            "github.issue.get",
            json!("o/x"),
            json!({"issue_number":7,"repo":"y"}),
            ResolverDenial::RepositoryUnbound,
        ),
        (
            "github.issue.search",
            json!(["o/x", "o/y"]),
            json!({"terms":"bug"}),
            ResolverDenial::RequestFieldForbidden {
                field: "repositories".into(),
            },
        ),
        (
            "github.issue.search",
            json!(["o/x"]),
            json!({"terms":"bug repo:o/y"}),
            ResolverDenial::RequestFieldForbidden {
                field: "query_qualifier".into(),
            },
        ),
    ] {
        let (store, engine, wire) = setup();
        assert_eq!(
            read(&engine, PRINCIPAL, action, &repository, &args),
            Err(ReadError::Denied(Denial::Resolver(reason)))
        );
        assert!(wire.events.lock().unwrap().is_empty());
        assert!(
            store.list_audit("direct").unwrap().is_empty(),
            "connection was loaded before resolver refusal"
        );
        let rows = store.list_audit(PRINCIPAL).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].gate.as_deref(), Some("github_resolver"));
        assert_eq!(rows[0].agent_id, None);
        assert_eq!(rows[0].agent_handle, None);
        assert_eq!(rows[0].connection_id, None);
    }
}

#[test]
fn unsupported_action_refuses_before_binding_lookup() {
    let (store, engine, wire) = setup();
    assert_eq!(
        read(
            &engine,
            PRINCIPAL,
            "add_issue_comment",
            &json!("o/x"),
            &json!({})
        ),
        Err(ReadError::UnsupportedAction)
    );
    assert!(store.list_audit(PRINCIPAL).unwrap().is_empty());
    assert!(wire.events.lock().unwrap().is_empty());
}

#[test]
fn search_qualifies_server_side_filters_unbound_hits_and_uses_one_reservation() {
    let (store, engine, wire) = setup();
    let answer = read(
        &engine,
        PRINCIPAL,
        "github.issue.search",
        &json!(["o/x"]),
        &json!({"terms":"bug"}),
    )
    .unwrap();
    assert_eq!(
        answer["items"],
        json!([{"repository_url":"https://api.github.com/repos/o/x"}])
    );
    let requests = wire.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].args["q"], "bug repo:o/x");
    drop(requests);
    let rows = store.list_audit("direct").unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].request_id, rows[1].request_id);
    assert_eq!(rows[0].reason_code, "credential_resolved");
    assert_eq!(rows[1].reason_code, "dispatched");
}

#[test]
fn comments_list_walks_all_pages() {
    let (_, engine, wire) = setup();
    let answer = read(
        &engine,
        PRINCIPAL,
        "github.issue_comments.list",
        &json!("o/x"),
        &json!({"issue_number":7}),
    )
    .unwrap();
    assert_eq!(answer.as_array().unwrap().len(), 101);
    assert_eq!(
        *wire.events.lock().unwrap(),
        ["github:narrowed", "github:narrowed"]
    );
    let requests = wire.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].args["page"], 1);
    assert_eq!(requests[1].args["page"], 2);
}
