//! A reviewed system manifest for a test fixture's app.
//!
//! Governance reads severity and target declarations from the reviewed system
//! manifest. Fixtures that seed catalog rows directly must also declare their
//! actions here.

use plexus_core::PlexusStore;
use serde_json::json;

/// Install a minimal reviewed manifest for `app_key` at `tier`. It needs a
/// credential (`api_key`), like the fixtures that bind one, so installing it
/// changes nothing about how a call is authenticated.
pub fn install_system_manifest(
    store: &PlexusStore,
    app_key: &str,
    tier: &str,
    actions: &[(&str, &str)],
) {
    let actions: Vec<_> = actions
        .iter()
        .map(|(name, risk)| json!({"name":name,"risk":risk}))
        .collect();
    let manifest = plexus_core::manifest::ingest_value(json!({
        "schema_version": 1,
        "key": app_key,
        "name": app_key,
        "description": "integration-test vendor",
        "reuse_path": "mcp_direct",
        "reuse_rationale": "integration fixture",
        "tier": tier,
        "transport": {"kind": "mcp_remote", "url": "https://example.invalid/mcp"},
        "auth": {"mode": "api_key"},
        "credential_bindings": [{
            "ref_role": "api_key", "placement": "header", "key": "Authorization",
            "prefix": "Bearer ", "required": true
        }],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": actions,
        "defaults": {"ask_first_risk": ["write", "destructive"], "rate_limit": {"calls_per_min": 30}},
        "availability": "ga"
    }))
    .expect("test manifest ingests");
    store
        .upsert_manifest("system", &manifest)
        .expect("store test manifest");
}
