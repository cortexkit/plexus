//! Pinned Spending Tracker request bodies for every search connector.
//!
//! Regenerate with:
//! `PLEXUS_REGENERATE_SEARCH_USAGE_REPORTS=1 cargo test --locked -p plexus-module --test conformance search_budget::usage_reports::`

use super::*;
use plexus_core::instance_url::InstanceUrl;
use plexus_core::manifest::{AppManifest, IngestedManifest};
use plexus_core::usage::UsageDrain;
use plexus_core::web_search::providers::{ProviderName, VaultCredential, PROVIDER_NAMES};
use plexus_core::AuthorizationRequest;
use std::collections::{BTreeMap, BTreeSet};

const FIXTURE: &str = "tests/fixtures/search-usage-reports-v1";
const REGENERATE: &str = "PLEXUS_REGENERATE_SEARCH_USAGE_REPORTS";
const NOW: i64 = 1_750_000_000_000;

struct Case {
    filename: String,
    connection_id: String,
    action: String,
    credential_id: String,
    request_id: String,
    arguments: Value,
    expected_provider: String,
    expected_model: String,
}

fn manifest(provider: &ProviderName) -> IngestedManifest {
    let filename = Path::new(provider.manifest).file_name().unwrap();
    let source = fs::read_to_string(shipped_catalog_dir().join(filename)).unwrap();
    ingest_value(serde_json::from_str(&subc_jsonc::jsonc_to_json(&source).unwrap()).unwrap())
        .unwrap()
}

fn arguments(provider: &str, action: &str) -> Value {
    match (provider, action) {
        ("exa", "get_contents") => json!({"urls":["https://example.com"]}),
        ("exa", "find_similar") => json!({"url":"https://example.com"}),
        ("brave" | "jina", "search") => json!({"q":"fixture"}),
        ("kimi", "search") => json!({"text_query":"fixture"}),
        ("parallel", "search") => json!({
            "search_queries":["fixture"],
            "advanced_settings":{"max_results":1}
        }),
        ("perplexity", "search") => json!({"query":"fixture","max_results":1}),
        ("searxng", "search") => json!({"q":"fixture","format":"json","language":"all"}),
        (
            "exa" | "tavily" | "deepseek" | "firecrawl" | "kagi" | "ollama" | "synthetic"
            | "tinyfish",
            "search",
        )
        | ("zai", "web_search_prime") => json!({"query":"fixture"}),
        _ => panic!("missing usage-report arguments for {provider} {action}"),
    }
}

fn case(
    provider: &ProviderName,
    manifest: &AppManifest,
    action: &str,
    credential_id: &str,
) -> Case {
    let baseline = manifest
        .actions_baseline
        .iter()
        .find(|candidate| candidate.name == action)
        .unwrap();
    let (expected_provider, expected_model) = baseline.usage.as_ref().map_or_else(
        || (provider.app_key.to_owned(), action.to_owned()),
        |usage| (usage.provider.clone(), usage.model.clone()),
    );
    let stem = match (provider.name, action) {
        ("exa", "get_contents") => "exa-contents".to_owned(),
        ("exa", "find_similar") => "exa-find-similar".to_owned(),
        (_, "search") => format!("{}-search", provider.name),
        _ => format!("{}-{action}", provider.name),
    };
    Case {
        filename: format!("{stem}.request.json"),
        connection_id: provider.connection_id.to_owned(),
        action: action.to_owned(),
        credential_id: credential_id.to_owned(),
        request_id: format!("search-usage-{stem}"),
        arguments: arguments(provider.name, action),
        expected_provider,
        expected_model,
    }
}

fn add_provider(store: &PlexusStore, provider: &ProviderName) -> Vec<Case> {
    let manifest = manifest(provider);
    store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    store
        .insert_connection(
            "direct",
            provider.connection_id,
            provider.app_key,
            "pending",
            &json!({"required":[],"optional":[],"write_enabling":[]}),
        )
        .unwrap();
    let credential_id = match provider.credential {
        VaultCredential::Required(id) | VaultCredential::Optional(id) => id,
    };
    let instance = (provider.name == "searxng")
        .then(|| InstanceUrl::parse("https://search.example.test/").unwrap());
    let ticket = store
        .create_binding_ticket_with_instance(
            "direct",
            provider.connection_id,
            "credential_reference",
            credential_id.as_bytes(),
            instance.as_ref(),
        )
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    store
        .seed_catalog_from_manifest("direct", provider.connection_id, provider.app_key)
        .unwrap();
    store
        .insert_grant(&GrantInput {
            principal: "direct".into(),
            connection_id: provider.connection_id.into(),
            grant_id: format!("search-usage-grant-{}", provider.name),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: manifest
                .manifest
                .actions_baseline
                .iter()
                .map(|action| action.name.clone())
                .collect(),
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();

    let mut cases = vec![case(
        provider,
        &manifest.manifest,
        provider.action,
        credential_id,
    )];
    if provider.name == "exa" {
        for action in ["get_contents", "find_similar"] {
            cases.push(case(provider, &manifest.manifest, action, credential_id));
        }
    }
    cases
}

fn write_or_compare(dir: &Path, name: &str, bytes: &[u8], regenerate: bool) {
    let path = dir.join(name);
    if regenerate {
        fs::write(&path, bytes).unwrap();
    } else {
        let pinned = fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(pinned, bytes, "{}", path.display());
    }
}

fn pin_samples(samples: Vec<(String, Vec<u8>)>) {
    let regenerate = std::env::var(REGENERATE).as_deref() == Ok("1");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    if regenerate {
        fs::create_dir_all(&dir).unwrap();
    }
    let readme = fs::read(dir.join("README.md")).unwrap();
    let mut hashes = BTreeMap::from([(
        "README.md".to_owned(),
        plexus_core::jcs::sha256_hex(&readme),
    )]);
    let mut expected_names = BTreeSet::from(["README.md".to_owned(), "SHA256SUMS".to_owned()]);
    for (name, wire) in samples {
        let mut bytes = wire;
        bytes.push(b'\n');
        hashes.insert(name.clone(), plexus_core::jcs::sha256_hex(&bytes));
        expected_names.insert(name.clone());
        write_or_compare(&dir, &name, &bytes, regenerate);
    }
    if !regenerate {
        let actual_names = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .into_string()
                    .expect("UTF-8 fixture filename")
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(actual_names, expected_names, "fixture folder contents");
    }
    let mut sums = String::new();
    for (name, hash) in hashes {
        sums.push_str(&format!("{hash}  {name}\n"));
    }
    write_or_compare(&dir, "SHA256SUMS", sums.as_bytes(), regenerate);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_report_samples_cover_every_search_provider() {
    let db = Scratch::database("search-usage-report-samples");
    let store =
        Arc::new(PlexusStore::open(&plexus_store_descriptor(db.path().to_string_lossy())).unwrap());
    let cases = PROVIDER_NAMES
        .iter()
        .flat_map(|provider| add_provider(&store, provider))
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), PROVIDER_NAMES.len() + 2);

    let credentials = Arc::new(StubCredentialSource::with_default_success(
        b"synthetic-search-key".to_vec(),
    ));
    let transport = Arc::new(MockTransport::default());
    transport.set_response(MockResponse::Success(json!({"ok":true})));
    let engine = GovernanceEngine::new(store.clone(), credentials, transport.clone())
        .with_clock(Arc::new(|| NOW));
    for case in &cases {
        let outcome = engine
            .invoke_held_with_usage(
                AuthorizationRequest::new(
                    "direct",
                    &case.connection_id,
                    &case.action,
                    case.arguments.clone(),
                )
                .with_request_id(&case.request_id),
                Instant::now() + Duration::from_secs(3),
                None,
            )
            .unwrap();
        assert_eq!(
            outcome.transmission,
            plexus_core::transport::TransmissionState::Sent,
            "{}",
            case.filename
        );
    }
    assert_eq!(transport.requests().len(), cases.len());

    // Deliver the durable reports through the same route and drain used by the
    // running Service Connections scheduler. The stand-in records the literal
    // request frame body, before any fixture formatting.
    let catalog = Scratch::directory("search-usage-report-catalog");
    let (daemon, connection) = start_live_daemon_with_fixtures(
        catalog.path().to_path_buf(),
        NonceHandoff::Legacy,
        &["astrocyte"],
    )
    .await;
    let tracker = budget_peer(&connection, &daemon, Principal::Direct).await;
    let mut operator = connect_client(&connection).await;
    wait_for_peer(&mut operator, "astrocyte").await;
    let route = Arc::new(
        SubcPrefrontalRoutePeer::connect_unbound(
            &daemon.connection_file_path,
            BindIdentity::new("plexus", "search-usage-report-samples"),
        )
        .unwrap(),
    );
    let mut drain = UsageDrain::new(store, route);
    for _ in 0..cases.len().div_ceil(8) {
        drain.drain(|| NOW);
    }
    tracker.wait_usage(cases.len()).await;

    let calls = tracker.calls.lock().unwrap();
    let mut samples = Vec::new();
    for case in &cases {
        let call = calls
            .iter()
            .find(|call| {
                call.envelope["method"] == "spend.event.ingest"
                    && call.envelope["params"]["producer_ref"] == case.request_id
            })
            .unwrap_or_else(|| panic!("missing usage report for {}", case.filename));
        let params = &call.envelope["params"];
        assert_eq!(
            params["provider"], case.expected_provider,
            "{}",
            case.filename
        );
        assert_eq!(params["model"], case.expected_model, "{}", case.filename);
        assert_eq!(
            params["auth_selection"], case.credential_id,
            "{}",
            case.filename
        );
        assert_eq!(params["occurred_at_ms"], NOW, "{}", case.filename);
        assert_eq!(params["producer"], "plexus", "{}", case.filename);
        assert_eq!(
            params["measurements"],
            json!([{
                "kind":"billed",
                "quantity_exponent":0,
                "quantity_units":1,
                "role":"request",
                "source":"plexus",
                "unit":"request"
            }]),
            "{}",
            case.filename
        );
        assert!(params.get("charge_basis").is_none(), "{}", case.filename);
        samples.push((case.filename.clone(), call.wire.clone()));
    }
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.envelope["method"] == "spend.event.ingest")
            .count(),
        cases.len()
    );
    drop(calls);
    pin_samples(samples);
}
