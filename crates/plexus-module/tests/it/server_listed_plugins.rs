use base64::{engine::general_purpose::STANDARD, Engine as _};
use cortexkit_role_tool_provider::plugin_capability_tag;
use plexus_core::{
    jcs::sha256_hex, storage::plexus_store_descriptor, test_scratch::store_path, PlexusStore,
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

#[tokio::test]
async fn next_vendor_packages_pass_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("airtable", "Airtable", "https://mcp.airtable.com/mcp"),
        ("amplitude", "Amplitude", "https://mcp.amplitude.com/mcp"),
        ("attio", "Attio", "https://mcp.attio.com/mcp"),
        ("clickup", "ClickUp", "https://mcp.clickup.com/mcp"),
        ("cloudflare", "Cloudflare", "https://mcp.cloudflare.com/mcp"),
        (
            "datadog",
            "Datadog (US1)",
            "https://mcp.datadoghq.com/v1/mcp",
        ),
        ("gitlab", "GitLab", "https://gitlab.com/api/v4/mcp"),
        ("granola", "Granola", "https://mcp.granola.ai/mcp"),
        (
            "hugging-face",
            "Hugging Face",
            "https://huggingface.co/mcp?login",
        ),
        ("miro", "Miro", "https://mcp.miro.com/"),
        ("monday", "monday.com", "https://mcp.monday.com/mcp"),
        ("neon", "Neon", "https://mcp.neon.tech/mcp"),
        ("netlify", "Netlify", "https://mcp.netlify.com/mcp"),
        ("paypal", "PayPal", "https://mcp.paypal.com/mcp"),
        ("posthog", "PostHog", "https://mcp.posthog.com/mcp"),
        ("railway", "Railway", "https://mcp.railway.com"),
        ("sanity", "Sanity", "https://mcp.sanity.io"),
        ("sentry", "Sentry", "https://mcp.sentry.dev/mcp"),
        ("todoist", "Todoist", "https://ai.todoist.net/mcp"),
        ("webflow", "Webflow", "https://mcp.webflow.com/mcp"),
        ("wix", "Wix", "https://mcp.wix.com/mcp"),
    ] {
        check_package(plugin, title, url).await;
    }
}

#[tokio::test]
async fn google_workspace_packages_pass_catalog_consumer_check_with_scope_lines() {
    for (plugin, title, url, access) in [
        (
            "google-calendar", "Google Calendar", "https://calendarmcp.googleapis.com/mcp/v1self",
            "See your list of calendars; See and edit your calendar events",
        ),
        (
            "google-chat", "Google Chat", "https://chatmcp.googleapis.com/mcp/v1self",
            "See who is in your chats and groups; Read your chat messages and see reactions; See your chats and groups; See and change where you left off reading your chats; See and change your chat group settings",
        ),
        (
            "google-docs", "Google Docs", "https://docsmcp.googleapis.com/mcp/v1self",
            "Create, see, edit, and delete your documents",
        ),
        (
            "google-drive", "Google Drive", "https://drivemcp.googleapis.com/mcp/v1self",
            "Create, see, edit, and delete files you use with this app; See and download all your stored files",
        ),
        (
            "google-gmail", "Gmail", "https://gmailmcp.googleapis.com/mcp/v1self",
            "Read and change your email, and send email; See and change your email settings and filters",
        ),
        (
            "google-sheets", "Google Sheets", "https://sheetsmcp.googleapis.com/mcp/v1self",
            "Create, see, edit, and delete your spreadsheets",
        ),
        (
            "google-slides", "Google Slides", "https://slidesmcp.googleapis.com/mcp/v1self",
            "Create, see, edit, and delete your presentations",
        ),
        (
            "google-tasks", "Google Tasks", "https://tasksmcp.googleapis.com/mcp/v1self",
            "Create, edit, organize, and delete your tasks; See your tasks",
        ),
    ] {
        let (tools_line, actions_baseline) = if plugin == "google-gmail" {
            (
                "Its tools are listed after you connect. Writes ask you first, except for these tools when the service marks them as non-destructive writes: Create draft, Update draft.",
                json!({
                    "create_draft":{"risk":"write","ask_first":false},
                    "update_draft":{"risk":"write","ask_first":false}
                }),
            )
        } else {
            (SERVER_LISTED_CARD, json!({}))
        };
        let result = check_package_review(
            plugin,
            title,
            url,
            json!([{"provider":"google-workspace"}]),
            tools_line,
            actions_baseline,
        )
        .await;
        let card = result["card_section"].as_str().unwrap();
        assert!(card.lines().any(|line| line == format!("Sign-in access: {access}")), "{plugin}: {card}");
    }
}

#[test]
fn shipped_plugins_pin_their_agent_plugin_files() {
    let packages = fs::read_dir(plugin_dir("")).unwrap();
    let mut count = 0;
    for package in packages {
        let package = package.unwrap();
        if !package.file_type().unwrap().is_dir() {
            continue;
        }
        count += 1;
        let dir = package.path();
        let ck: Value = serde_json::from_slice(&fs::read(dir.join("ck.json")).unwrap()).unwrap();
        assert!(ck["body"].get("connector").is_none());
        assert!(!dir.join("connector.json").exists());
        assert!(!dir.join("GUIDE.md").exists());
        let guide = ck["body"]["capability"]["guide"].as_str().unwrap();
        let folder = guide
            .strip_prefix("skills/")
            .unwrap()
            .strip_suffix("/SKILL.md")
            .unwrap();
        assert!(fs::read_to_string(dir.join(guide))
            .unwrap()
            .starts_with(&format!("---\nname: {folder}\n")));
        let files = ck["files"].as_array().unwrap();
        assert_eq!(files.len(), 3);
        for path in ["plugin.json", "mcp.json", guide] {
            let file = files.iter().find(|f| f["path"] == path).unwrap();
            let data = fs::read(dir.join(path)).unwrap();
            assert_eq!(file["bytes"], data.len());
            assert_eq!(file["sha256"], sha256_hex(&data));
        }
    }
    assert_eq!(count, 38);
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
    check_package_review(plugin, title, url, needs, SERVER_LISTED_CARD, json!({})).await;
}

async fn check_package_review(
    plugin: &str,
    title: &str,
    url: &str,
    needs: Value,
    tools_line: &str,
    overrides: Value,
) -> Value {
    let dir = plugin_dir(plugin);
    let manifest = fs::read(dir.join("ck.json")).unwrap();
    let ck: Value = serde_json::from_slice(&manifest).unwrap();
    let guide_path = ck["body"]["capability"]["guide"].as_str().unwrap();
    let mcp = fs::read(dir.join("mcp.json")).unwrap();
    let portable = fs::read(dir.join("plugin.json")).unwrap();
    let guide = fs::read(dir.join(guide_path)).unwrap();
    let members = [
        ("ck.json", manifest.as_slice()),
        ("mcp.json", mcp.as_slice()),
        ("plugin.json", portable.as_slice()),
        (guide_path, guide.as_slice()),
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
            .any(|line| line == tools_line),
        "{plugin}: {reply}"
    );
    assert_eq!(result["needs"], needs);

    // Linear and Notion were republished in the Agent Plugins form as 1.0.1.
    let version = if matches!(plugin, "linear" | "notion") {
        "1.0.1"
    } else {
        "1.0.0"
    };
    assert_eq!(ck["version"], version, "{plugin}");
    let capability = &ck["body"]["capability"];
    assert_eq!(capability["tag"], plugin_capability_tag(&name, 1).unwrap());
    assert_eq!(ck["title"], title);
    let guide_text = std::str::from_utf8(&guide).unwrap();
    let (front_matter, prose) = guide_text
        .strip_prefix("---\n")
        .unwrap()
        .split_once("\n---\n")
        .unwrap();
    assert!(front_matter.len() <= 8_192);
    assert!(prose.len() < 1_500);
    assert!(guide.len() <= 16_384);

    let mcp: Value = serde_json::from_slice(&mcp).unwrap();
    let server = &mcp["mcpServers"][plugin];
    assert_eq!(server["type"], "streamable-http");
    assert_eq!(server["url"], url);
    assert_eq!(
        server["extensions"]["io.cortexkit"]
            .get("tools")
            .cloned()
            .unwrap_or_else(|| json!({})),
        overrides,
    );
    result.clone()
}

// Match the catalog vectors' ustar layout: regular files, fixed metadata,
// ck.json first, and two zero blocks at the end. Retain the member ranges so
// the catalog peer returns the same bytes covered by the archive digest.
fn package_archive<const N: usize>(members: [(&str, &[u8]); N]) -> (Vec<u8>, [Range<usize>; N]) {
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
