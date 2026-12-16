use super::*;
use crate::connections_app::SIGN_IN_SCOPES;
use plexus_core::storage::catalog_plugins::ReviewedPlugin;

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";
const FILE: &str = "https://www.googleapis.com/auth/drive.file";
const DOCS: &str = "https://www.googleapis.com/auth/documents.readonly";
const DRIVE_PLUGIN: &str = "@cortexkit/plugin-google-drive";
const DOCS_PLUGIN: &str = "@cortexkit/plugin-google-docs";

fn plugin(package: &str, key: &str, provider: &str, scopes: &[&str]) -> ReviewedPlugin {
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":key, "name":key, "description":"Sign-in scopes fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":format!("https://example.test/{key}")},
        "auth":{"mode":"oauth","oauth":{"profile_id":provider}},
        "credential_bindings":[{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}],
        "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "tools":"from_server", "actions_baseline":[], "defaults":{"ask_first_risk":["write"]},
        "availability":"ga",
    })).unwrap();
    ReviewedPlugin {
        package: package.into(),
        version: "1.0.0".into(),
        manifest_sha256: format!("manifest-{key}"),
        archive_sha256: format!("archive-{key}"),
        key_provider: None,
        scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
        manifest,
    }
}

// The vault's provider id for Google's MCP servers. `google` is a different
// sign-in (Gemini CLI), so the samples must never name it for Workspace.
const WORKSPACE: &str = "google-workspace";

pub(super) async fn capture() -> [(&'static str, Value); 3] {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    let params = json!({"provider":WORKSPACE});
    let empty = rig.call(SIGN_IN_SCOPES, params.clone()).await;
    assert_eq!(empty.header.ty, FrameType::Response);
    assert_eq!(
        body(&empty),
        json!({"provider":WORKSPACE,"scopes":[],"packages":[]})
    );

    rig.state
        .store()
        .apply_catalog_plugins(
            "v1",
            &[
                plugin(
                    DRIVE_PLUGIN,
                    "cortexkit__google_drive",
                    WORKSPACE,
                    &[DRIVE, FILE],
                ),
                plugin(
                    DOCS_PLUGIN,
                    "cortexkit__google_docs",
                    WORKSPACE,
                    &[DRIVE, DOCS],
                ),
                plugin(
                    "@cortexkit/plugin-other",
                    "cortexkit__other",
                    "other",
                    &["other.read"],
                ),
            ],
            &Default::default(),
        )
        .unwrap();
    let union = rig.call(SIGN_IN_SCOPES, params.clone()).await;
    assert_eq!(union.header.ty, FrameType::Response);
    assert_eq!(
        body(&union),
        json!({
            "provider":WORKSPACE,
            "scopes":[DOCS, FILE, DRIVE],
            "packages":[
                {"package":DOCS_PLUGIN,"scopes":[DOCS, DRIVE]},
                {"package":DRIVE_PLUGIN,"scopes":[FILE, DRIVE]},
            ],
        })
    );

    // Both app routes that can read the overview also need to read these scopes.
    for bind in [
        paired_bind("fed-app", "app"),
        phone_bind(None),
        phone_bind(Some("production")),
    ] {
        assert_eq!(rig.bind_wire(bind).await.header.ty, FrameType::Response);
        let reply = rig.call(SIGN_IN_SCOPES, params.clone()).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(body(&reply), body(&union));
    }
    rig.bind(Some("alfonso-desktop")).await;
    let invalid = rig.call(SIGN_IN_SCOPES, json!({})).await;
    let not_string = rig.call(SIGN_IN_SCOPES, json!({"provider":7})).await;
    for reply in [&invalid, &not_string] {
        refused(reply, "invalid_request");
        assert_eq!(body(reply)["detail"]["field"], "provider");
    }

    let sample = |params, reply: &Frame| {
        json!({
            "request":{"method":SIGN_IN_SCOPES,"params":params},"reply":sample_frame(reply),
        })
    };
    [
        ("sign-in-scopes-union.json", sample(params.clone(), &union)),
        ("sign-in-scopes-empty.json", sample(params, &empty)),
        ("sign-in-scopes-invalid.json", sample(json!({}), &invalid)),
    ]
}
