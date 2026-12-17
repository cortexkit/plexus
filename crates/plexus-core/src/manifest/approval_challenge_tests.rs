use super::tests::rest_manifest_value;
use super::*;
use serde_json::json;

/// A valid MCP manifest: the REST fixture with every REST-only `http` block
/// removed, so a refusal below can only come from the member under test.
fn mcp_manifest_value() -> Value {
    let mut value = rest_manifest_value();
    value["transport"] = json!({"kind": "mcp_remote", "url": "https://example.invalid/mcp"});
    for action in value["actions_baseline"].as_array_mut().unwrap() {
        action.as_object_mut().unwrap().remove("http");
    }
    value
}

fn with_challenge(challenge: Value) -> Value {
    let mut value = mcp_manifest_value();
    value["transport"]["approval_challenge"] = challenge;
    value
}

#[test]
fn approval_challenge_is_optional_closed_and_mcp_only() {
    let declared = json!({"property": "approval_choice", "allow_once": "ALLOW_ONCE"});
    let manifest = ingest_value(with_challenge(declared.clone()))
        .expect("a declared approval challenge ingests")
        .manifest;
    assert_eq!(
        manifest.transport.approval_challenge,
        Some(ApprovalChallenge {
            property: "approval_choice".into(),
            allow_once: "ALLOW_ONCE".into(),
        })
    );

    // Absent stays absent and leaves the serialized manifest, and so its
    // content hash, exactly as it was before the member existed.
    let undeclared = ingest_value(mcp_manifest_value()).unwrap();
    assert_eq!(undeclared.manifest.transport.approval_challenge, None);
    assert!(
        serde_json::to_value(&undeclared.manifest).unwrap()["transport"]
            .get("approval_challenge")
            .is_none()
    );

    let mut extra = declared.clone();
    extra["deny_once"] = json!("DENY_ONCE");
    let error = ingest_value(with_challenge(extra)).unwrap_err().to_string();
    assert!(error.contains("unknown field"), "{error}");

    for missing in ["property", "allow_once"] {
        let mut partial = declared.clone();
        partial.as_object_mut().unwrap().remove(missing);
        assert!(
            ingest_value(with_challenge(partial)).is_err(),
            "{missing} is required"
        );
    }

    for (field, bad) in [
        ("property", ""),
        ("allow_once", ""),
        ("property", "approval choice"),
        ("allow_once", "ALLOW\nONCE"),
        ("allow_once", "ALLÖW_ONCE"),
    ] {
        let mut changed = declared.clone();
        changed[field] = json!(bad);
        let error = ingest_value(with_challenge(changed))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("approval_challenge"),
            "{field}={bad:?}: {error}"
        );
    }
    let mut long = declared.clone();
    long["property"] = json!("p".repeat(65));
    assert!(ingest_value(with_challenge(long)).is_err());

    let mut rest = rest_manifest_value();
    rest["transport"]["approval_challenge"] = declared;
    let error = ingest_value(rest).unwrap_err().to_string();
    assert!(error.contains("requires mcp_remote"), "{error}");
}
