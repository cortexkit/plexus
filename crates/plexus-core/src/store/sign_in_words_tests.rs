use super::*;
use crate::credentials::PermanentCredentialError;
use serde_json::{json, Value};

/// A store with one plugin's manifest, but without the plugin itself.
fn store_with(auth: Value, ref_role: &str) -> (crate::test_scratch::Scratch, PlexusStore) {
    let scratch = crate::test_scratch::Scratch::database("sign-in-words");
    let store = crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
        scratch.to_string_lossy(),
    ))
    .unwrap();
    let manifest = crate::manifest::ingest_value(json!({
        "schema_version": 1, "key": "ck__notes", "name": "Notes", "description": "Fixture",
        "tier": "S2", "reuse_path": "mcp_direct", "reuse_rationale": "Fixture",
        "transport": {"kind": "mcp_remote", "url": "https://example.test/mcp"},
        "auth": auth,
        "credential_bindings": [{"ref_role": ref_role, "placement": "header",
            "key": "Authorization", "prefix": "Bearer ", "required": true}],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "tools": "from_server", "actions_baseline": [],
        "defaults": {"ask_first_risk": ["write"]}, "availability": "ga"
    }))
    .unwrap();
    store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    (scratch, store)
}

#[test]
fn the_sentence_names_the_plugin_and_what_it_lacks() {
    let (_scratch, store) = store_with(
        json!({"mode": "oauth", "oauth": {"profile_id": "mcp"}}),
        "access_token",
    );
    assert_eq!(
        store.sign_in_needed_text("ck__notes"),
        "Notes needs a sign-in. The person can do it in Alfonso, on its page in the Catalog. \
         Don't repeat the call before that."
    );
    let (_scratch, store) = store_with(json!({"mode": "api_key"}), "api_key");
    assert_eq!(
        store.sign_in_needed_text("ck__notes"),
        "Notes needs a working key. The person can enter it in Alfonso, under 'Sign-ins & keys'. \
         Don't repeat the call before that."
    );
}

#[test]
fn only_what_the_person_can_change_has_a_sentence() {
    let (_scratch, store) = store_with(json!({"mode": "api_key"}), "api_key");
    let text = |error| store.no_credential_text("direct", "notes", "ck__notes", &error);
    assert_eq!(
        text(CredentialError::Transient(
            TransientCredentialError::HomeUnreachable
        )),
        "The sign-in for Notes is kept on another of the person's computers, which can't be \
         reached now. It works again when that computer is on."
    );
    for error in [
        // This connection belongs to no installed plugin.
        CredentialError::AuthRequired,
        CredentialError::Permanent(PermanentCredentialError::NotFound),
        CredentialError::Transient(TransientCredentialError::VaultLocked),
        CredentialError::Transient(TransientCredentialError::RefreshFailed),
    ] {
        assert_eq!(text(error), "credential could not be resolved");
    }
}
