//! Store and runtime fixtures shared by the unit and integration tests.

use super::{
    health, MockTransport, ModuleRuntime, ModuleState, PlexusStore, Scratch, StubCredentialSource,
};
use plexus_core::github::credential::{
    test_support::FixedHandleReadToken, HandleCredentialProvider,
};
use plexus_core::storage::github_store::{GithubGovernanceSeams, GithubHandle, GithubImportRow};
use plexus_core::{ingest_value, MockResponse, CATALOG_PRINCIPAL};
use serde_json::json;
#[cfg(test)]
use std::fmt::Write as _;
use std::{path::Path, sync::Arc};

/// Pins named captures and the README explaining how consumers decode them.
#[cfg(test)]
pub(crate) fn check_captured_samples(
    fixture: &str,
    regenerate_env: &str,
    mut samples: Vec<(&str, serde_json::Value)>,
) {
    let regenerate = std::env::var(regenerate_env).as_deref() == Ok("1");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let check = |name, bytes: &[u8]| {
        let path = dir.join(name);
        if regenerate {
            std::fs::write(&path, bytes).unwrap();
        } else {
            let pinned = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert_eq!(
                std::str::from_utf8(&pinned).unwrap(),
                std::str::from_utf8(bytes).unwrap(),
                "{}",
                path.display()
            );
        }
    };
    let readme = std::fs::read(dir.join("README.md")).unwrap();
    samples.sort_unstable_by_key(|(name, _)| *name);
    let mut generated = std::collections::BTreeMap::new();
    generated.insert(
        "README.md".to_owned(),
        plexus_core::jcs::sha256_hex(&readme),
    );
    let mut pending = Vec::new();
    for (name, sample) in samples {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
        generated.insert(
            name.to_owned(),
            plexus_core::jcs::sha256_hex(bytes.as_bytes()),
        );
        pending.push((name, bytes));
    }
    // Include every other file already in the folder (for example the
    // app-only `paste-parse/` examples) by reading its bytes, so a
    // regeneration keeps its hash and compare mode still pins it.
    let mut extra = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().is_some_and(|name| name != "SHA256SUMS") {
                let relative = path
                    .strip_prefix(&dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if !generated.contains_key(&relative) {
                    extra.push(relative);
                }
            }
        }
    }
    extra.sort();
    for relative in extra {
        let bytes = std::fs::read(dir.join(&relative)).unwrap();
        generated.insert(relative, plexus_core::jcs::sha256_hex(&bytes));
    }
    let mut sums = String::new();
    for (name, hash) in &generated {
        writeln!(sums, "{hash}  {name}").unwrap();
    }
    for (name, bytes) in pending {
        check(name, bytes.as_bytes());
    }
    check("SHA256SUMS", sums.as_bytes());
}

pub(super) fn github_manifest() -> plexus_core::IngestedManifest {
    let source = include_str!("../../../catalog/github_rest.jsonc");
    ingest_value(serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap())
        .unwrap()
}

pub(super) fn imported_runtime() -> (
    Arc<ModuleState>,
    Arc<PlexusStore>,
    Arc<MockTransport>,
    Scratch,
) {
    imported_runtime_with_actions(&[
        "github.issue.get",
        "github.issue_comments.list",
        "github.issue.search",
    ])
}

#[cfg(test)]
pub(super) fn revoke_basal_github_bot_default(store: &PlexusStore, bot_login: &str) {
    use plexus_core::permissions::{self, ListedRow, RevokeOutcome};

    let now = plexus_core::storage::now_ms();
    let row = permissions::list(store, None, now)
        .unwrap()
        .into_iter()
        .find(|row| {
            matches!(row, ListedRow::GithubBotDefault(_))
                && row.to_wire()["subject_label"] == bot_login
        })
        .unwrap_or_else(|| panic!("missing default grant for {bot_login}"));
    let outcome = permissions::revoke(store, "reserved:cingulate", row.id(), now).unwrap();
    assert!(matches!(outcome, RevokeOutcome::Revoked(grants) if grants.len() == 1));
}

pub(super) fn imported_runtime_with_actions(
    actions: &[&str],
) -> (
    Arc<ModuleState>,
    Arc<PlexusStore>,
    Arc<MockTransport>,
    Scratch,
) {
    imported_runtime_with_provider(actions, anonymous_handle_credentials())
}

/// [`imported_runtime_with_actions`] whose bot tokens come from `provider`,
/// so a test can see what the vault is told about a vendor reply.
pub(super) fn imported_runtime_with_provider(
    actions: &[&str],
    provider: Arc<dyn HandleCredentialProvider>,
) -> (
    Arc<ModuleState>,
    Arc<PlexusStore>,
    Arc<MockTransport>,
    Scratch,
) {
    let scratch = Scratch::database("github-read-frame");
    let store = Arc::new(open_file_store(&scratch));
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &github_manifest())
        .unwrap();
    store
        .import_github_handles(&[GithubImportRow {
            handle: GithubHandle {
                app_handle_id: "app-x".into(),
                agent_id: "agent-x".into(),
                app_id: 1,
                installation_id: None,
                credential_reference: "github_app:app-x".into(),
                credential_generation: 0,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: "github-handle-app-x".into(),
            },
            repositories: vec!["o/x".into()],
            grants: vec![],
            module_actions: actions.iter().map(|action| (*action).to_owned()).collect(),
            policies: vec![],
        }])
        .unwrap();
    store.assume_github_vault_view();
    let transport = Arc::new(MockTransport::default());
    transport.set_response(MockResponse::Success(json!({"items":[
        {"repository_url":"https://api.github.com/repos/o/x"},
        {"repository_url":"https://api.github.com/repos/o/unbound"}
    ]})));
    let mut runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
        store.clone(),
        Arc::new(StubCredentialSource::default()),
        transport.clone(),
    );
    runtime.engine = runtime
        .engine
        .with_governance_seams(Arc::new(GithubGovernanceSeams {
            store: store.clone(),
            credential_provider: Some(provider),
        }));
    runtime
        .engine
        .set_github_policy_tokens(Arc::new(FixedHandleReadToken(
            plexus_core::ResolvedCredential::anonymous(),
        )));
    (
        Arc::new(ModuleState {
            health: Arc::new(health::HealthState::new()),
            runtime,
        }),
        store,
        transport,
        scratch,
    )
}

/// A bot-token source that hands every handle an anonymous credential, for
/// tests whose vendor is a mock transport that never reads the token.
pub(super) fn anonymous_handle_credentials(
) -> Arc<dyn plexus_core::github::credential::HandleCredentialProvider> {
    struct Anonymous;
    impl plexus_core::github::credential::HandleCredentialProvider for Anonymous {
        fn prepare(
            &self,
            _: &str,
            _: i64,
            _: &str,
        ) -> Result<plexus_core::ResolvedCredential, &'static str> {
            Ok(plexus_core::ResolvedCredential::anonymous())
        }
        fn vendor_status(&self, _: &str, _: i64, _: &str, _: u64, _: u16) {}
    }
    Arc::new(Anonymous)
}

/// A migrated store in the SQLite database file at `path`, namespaced by that
/// path, the way most fixtures open theirs.
pub(crate) fn open_file_store(path: &Path) -> PlexusStore {
    let location = path.to_string_lossy().into_owned();
    plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(location))
        .expect("open the test store file")
}
#[cfg(test)]
pub(crate) mod entorhinal_wire;
