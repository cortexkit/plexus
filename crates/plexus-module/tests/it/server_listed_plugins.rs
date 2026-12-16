use base64::{engine::general_purpose::STANDARD, Engine as _};
use cortexkit_role_tool_provider::plugin_capability_tag;
use plexus_core::{
    jcs::sha256_hex,
    storage::plexus_store_descriptor,
    test_scratch::{store_path, Scratch},
    PlexusStore,
};
use plexus_module::catalog_consumer_test_support;
use serde_json::{json, Value};
use std::{fs, ops::Range, path::PathBuf};

const SERVER_LISTED_CARD: &str = "Its tools are listed after you connect. Each one asks you first unless the service marks it read-only.";

fn plugin_dir(plugin: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins")
        .join(plugin)
}

#[tokio::test]
async fn notion_package_passes_catalog_consumer_check() {
    check_package("notion", "Notion", "https://mcp.notion.com/mcp").await;
}

#[tokio::test]
async fn linear_package_passes_catalog_consumer_check() {
    check_package("linear", "Linear", "https://mcp.linear.app/mcp").await;
}

#[tokio::test]
async fn slack_package_passes_catalog_consumer_check() {
    check_package_with_needs(
        "slack",
        "Slack",
        "https://mcp.slack.com/mcp",
        json!([{"provider": "slack"}]),
    )
    .await;
}

#[tokio::test]
async fn atlassian_package_passes_catalog_consumer_check() {
    check_package("atlassian", "Atlassian", "https://mcp.atlassian.com/v2/mcp").await;
}

#[tokio::test]
async fn figma_package_passes_catalog_consumer_check() {
    check_package("figma", "Figma", "https://mcp.figma.com/mcp").await;
}

#[tokio::test]
async fn canva_package_passes_catalog_consumer_check() {
    check_package("canva", "Canva", "https://mcp.canva.com/mcp").await;
}

#[tokio::test]
async fn stripe_package_passes_catalog_consumer_check() {
    check_package("stripe", "Stripe", "https://mcp.stripe.com/").await;
}

#[tokio::test]
async fn supabase_package_passes_catalog_consumer_check() {
    check_package("supabase", "Supabase", "https://mcp.supabase.com/mcp").await;
}

#[tokio::test]
async fn vercel_package_passes_catalog_consumer_check() {
    check_package("vercel", "Vercel", "https://mcp.vercel.com/").await;
}

#[test]
fn connector_manifests_pass_standalone_catalog_ingest() {
    for plugin in [
        "notion",
        "linear",
        "slack",
        "atlassian",
        "figma",
        "canva",
        "stripe",
        "supabase",
        "vercel",
    ] {
        let scratch = Scratch::directory("server-listed-plugin-connector");
        // The CLI selects .jsonc files; copy the package member without changing its bytes.
        fs::copy(
            plugin_dir(plugin).join("connector.json"),
            scratch.path().join("connector.jsonc"),
        )
        .unwrap();
        let output = super::check_catalog::check(scratch.path());
        assert!(output.status.success(), "{plugin}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout)
            .contains("catalog: 1 ok, 0 refused, 0 I/O errors"));
    }
}

async fn check_package(plugin: &str, title: &str, url: &str) {
    // The general MCP sign-in is bound by exact server address.
    check_package_with_needs(
        plugin,
        title,
        url,
        json!([{"provider": "mcp", "resource": url}]),
    )
    .await;
}

async fn check_package_with_needs(plugin: &str, title: &str, url: &str, needs: Value) {
    let dir = plugin_dir(plugin);
    let manifest = fs::read(dir.join("ck.json")).unwrap();
    let connector = fs::read(dir.join("connector.json")).unwrap();
    let guide = fs::read(dir.join("GUIDE.md")).unwrap();
    let members = [
        ("ck.json", manifest.as_slice()),
        ("connector.json", connector.as_slice()),
        ("GUIDE.md", guide.as_slice()),
    ];
    let (archive, ranges) = package_archive(members);
    let manifest_sha256 = sha256_hex(&manifest);
    let archive_sha256 = sha256_hex(&archive);
    let name = format!("@cortexkit/plugin-{plugin}");
    let params = json!({
        "plan_id": "server-listed-plugin-check",
        "packages": [{
            "name": name,
            "kind": "plugin",
            "manifest_sha256": manifest_sha256,
            "archive_sha256": archive_sha256,
        }],
    });
    let store = PlexusStore::open(&plexus_store_descriptor(store_path())).unwrap();
    let reply = catalog_consumer_test_support::check(&params, &store, |method, request| {
        let index = match method {
            "catalog.read_blob" => {
                assert_eq!(request["sha256"], manifest_sha256);
                0
            }
            "catalog.read_member" => {
                assert_eq!(request["archive_sha256"], archive_sha256);
                members
                    .iter()
                    .position(|(path, _)| request["path"].as_str() == Some(*path))
                    .expect("catalog requested an unlisted archive member")
            }
            method => panic!("unexpected catalog method {method}"),
        };
        let member = &archive[ranges[index].clone()];
        let offset = request["offset"].as_u64().unwrap_or(0) as usize;
        let length = request["length"].as_u64().unwrap_or(1024 * 1024) as usize;
        let end = (offset + length).min(member.len());
        json!({"bytes": STANDARD.encode(&member[offset..end]), "offset": offset, "total": member.len()})
    })
    .await;
    let result = &reply["result"];
    assert_eq!(result["ok"], true, "{plugin}: {reply}");
    assert!(
        result["card_section"]
            .as_str()
            .unwrap()
            .lines()
            .any(|line| line == SERVER_LISTED_CARD),
        "{plugin}: {reply}"
    );
    assert_eq!(result["needs"], needs);

    let manifest: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest["version"], "1.0.0");
    assert_eq!(manifest["files"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["body"]["connector"]["manifest"], "connector.json");
    let capability = &manifest["body"]["capability"];
    assert_eq!(capability["tag"], plugin_capability_tag(&name, 1).unwrap());
    assert_eq!(capability["title"], title);
    assert_eq!(capability["guide"], "GUIDE.md");
    assert!(guide.len() < 1_500);

    let connector: Value = serde_json::from_slice(&connector).unwrap();
    assert_eq!(
        connector["transport"],
        json!({"kind": "mcp_remote", "url": url})
    );
    assert_eq!(connector["tier"], "S2");
    assert_eq!(connector["actions_baseline"], json!([]));
}

// Match the catalog vectors' ustar layout: regular files, fixed metadata,
// ck.json first, and two zero blocks at the end. Retain the member ranges so
// the catalog peer returns the same bytes covered by the archive digest.
fn package_archive(members: [(&str, &[u8]); 3]) -> (Vec<u8>, [Range<usize>; 3]) {
    const BLOCK: usize = 512;
    let mut archive = Vec::new();
    let ranges = members.map(|(path, bytes)| {
        assert!(path.len() < 100);
        let mut header = [0; BLOCK];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        archive.extend_from_slice(&header);
        let start = archive.len();
        archive.extend_from_slice(bytes);
        let end = archive.len();
        archive.resize(end.next_multiple_of(BLOCK), 0);
        start..end
    });
    archive.resize(archive.len() + 2 * BLOCK, 0);
    (archive, ranges)
}
