use base64::{engine::general_purpose::STANDARD, Engine as _};
use cortexkit_role_tool_provider::plugin_capability_tag;
use plexus_core::{jcs::sha256_hex, storage::plexus_store_descriptor, test_scratch::store_path};
use plexus_module::catalog_consumer_test_support;
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::PathBuf};

#[path = "../support/package_archive.rs"]
mod archive;
use archive::package_archive;

const SERVER_LISTED_CARD: &str = "Its tools are listed after you connect. Each one asks you first, unless the service says that it only reads.";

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
async fn pagerduty_package_passes_catalog_consumer_check() {
    // PagerDuty's OAuth accepts only clients on its own list, so this one uses an API key.
    check_package_with_needs(
        "pagerduty",
        "PagerDuty (US)",
        "https://mcp.pagerduty.com/mcp",
        json!([{"provider": "pagerduty"}]),
    )
    .await;
}

#[tokio::test]
async fn cloudflare_package_passes_catalog_consumer_check() {
    let url = "https://mcp.cloudflare.com/mcp";
    check_package_review(
        "cloudflare",
        "Cloudflare",
        url,
        json!([{"provider": "mcp", "resource": url}]),
        SERVER_LISTED_CARD,
        json!({"docs":{"risk":"read"}, "search":{"risk":"read"}}),
    )
    .await;
}

#[tokio::test]
async fn next_vendor_packages_pass_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("airtable", "Airtable", "https://mcp.airtable.com/mcp"),
        ("amplitude", "Amplitude", "https://mcp.amplitude.com/mcp"),
        ("attio", "Attio", "https://mcp.attio.com/mcp"),
        ("clickup", "ClickUp", "https://mcp.clickup.com/mcp"),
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
async fn everyday_oauth_packages_pass_catalog_consumer_check() {
    for (plugin, title, url) in [
        (
            "adobe-brand-intelligence",
            "Adobe Brand Intelligence",
            "https://abi-mcp.adobe.io/mcp",
        ),
        ("basecamp", "Basecamp", "https://mcp.basecamp.com/mcp"),
        ("cal-com", "Cal.com", "https://mcp.cal.com/mcp"),
        ("calendly", "Calendly", "https://mcp.calendly.com/"),
        (
            "constant-contact",
            "Constant Contact",
            "https://mcp.apps.constantcontact.com/cc_public_api/mcp",
        ),
        (
            "copilot-money",
            "Copilot Money",
            "https://mcp.copilot.money/mcp",
        ),
        ("evernote", "Evernote", "https://mcp.evernote.com/mcp"),
        ("fathom", "Fathom", "https://api.fathom.ai/mcp"),
        (
            "fathom-finance",
            "Fathom Reporting",
            "https://api.fathom.dev/mcp",
        ),
        ("fireflies", "Fireflies.ai", "https://api.fireflies.ai/mcp"),
        ("gorgias", "Gorgias", "https://mcp.gorgias.com/mcp"),
        ("intercom", "Intercom (US)", "https://mcp.intercom.com/mcp"),
        ("help-scout", "Help Scout", "https://mcp.helpscout.net/mcp"),
        ("jotform", "Jotform", "https://mcp.jotform.com/"),
        ("kit", "Kit", "https://app.kit.com/mcp"),
        ("klaviyo", "Klaviyo", "https://mcp.klaviyo.com/mcp"),
        ("mailchimp", "Mailchimp", "https://mcp.mailchimp.com/mcp"),
        ("mapbox", "Mapbox", "https://mcp.mapbox.com/mcp"),
        (
            "oreilly",
            "O’Reilly Learning",
            "https://api.oreilly.com/api/search/v1/mcp",
        ),
        ("otter", "Otter.ai", "https://mcp.otter.ai/mcp"),
        ("read-ai", "Read AI", "https://api.read.ai/mcp"),
        ("readwise", "Readwise", "https://mcp2.readwise.io/mcp"),
        (
            "robinhood",
            "Robinhood",
            "https://agent.robinhood.com/mcp/trading",
        ),
        (
            "superhuman-mail",
            "Superhuman Mail",
            "https://mcp.mail.superhuman.com/mcp",
        ),
        (
            "surveymonkey",
            "SurveyMonkey",
            "https://mcp.surveymonkey.com/mcp",
        ),
        ("tally", "Tally", "https://api.tally.so/mcp"),
        ("tidycal", "TidyCal", "https://tidycal.com/mcp"),
        ("tomtom", "TomTom Maps", "https://mcp.tomtom.com/maps"),
        ("typeform", "Typeform", "https://api.typeform.com/mcp"),
        (
            "udemy-business",
            "Udemy Business",
            "https://api.udemy.com/mcp",
        ),
    ] {
        check_package(plugin, title, url).await;
    }
}

#[tokio::test]
async fn everyday_anonymous_packages_pass_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("alltrails", "AllTrails", "https://www.alltrails.com/mcp"),
        (
            "coingecko",
            "CoinGecko",
            "https://mcp.api.coingecko.com/mcp",
        ),
        ("kiwi-com", "Kiwi.com", "https://mcp.kiwi.com/"),
        ("shop", "Shop", "https://mcp.shop.com/"),
        (
            "squarespace-domains",
            "Squarespace Domains",
            "https://mcp.squarespace.com/mcp",
        ),
        ("taskrabbit", "Taskrabbit", "https://mcp.taskrabbit.com/mcp"),
        (
            "tomorrow-weather",
            "Tomorrow.io Weather",
            "https://api.tomorrow.io/v4/weather-intelligence/mcp",
        ),
        (
            "tripadvisor",
            "Tripadvisor",
            "https://production.ai-mcp-extensibility-prd.tamg.cloud/ogMvjY4De1G7CiHanMOAgddl/mcp",
        ),
        (
            "viator",
            "Viator",
            "https://exp-app-mcp.prod.ep.viator.com/mcp",
        ),
    ] {
        check_package_with_needs(plugin, title, url, Value::Null).await;
    }
}

#[tokio::test]
async fn everyday_api_key_packages_pass_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("brevo", "Brevo", "https://mcp.brevo.com/v1/brevo/mcp"),
        (
            "google-maps",
            "Google Maps",
            "https://mapstools.googleapis.com/mcp",
        ),
        ("zapier", "Zapier", "https://mcp.zapier.com/api/v1/connect"),
    ] {
        check_package_with_needs(plugin, title, url, json!([{"provider": plugin}])).await;
    }
}

#[tokio::test]
async fn supplied_vendor_batch_1_passes_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("1inch", "1inch", "https://api.1inch.com/mcp/protocol"),
        ("21st", "21st", "https://21st.dev/api/mcp"),
        ("2chat", "2Chat", "https://mcp.2chat.io/mcp"),
        (
            "adobe-analytics",
            "Adobe Analytics",
            "https://aa-mcp.adobe.io/mcp",
        ),
        ("adspirer", "Adspirer", "https://mcp.adspirer.com/mcp"),
        ("affinity", "Affinity", "https://mcp.affinity.co/mcp"),
        ("agentmail", "AgentMail", "https://mcp.agentmail.to/mcp"),
        ("airwallex", "Airwallex", "https://mcp.airwallex.com/mcp"),
        ("akiflow", "Akiflow", "https://mcp.akiflow.com/mcp"),
        ("aleph", "Aleph", "https://mcp.getaleph.com/mcp"),
        ("algolia", "Algolia", "https://mcp.algolia.com/mcp"),
        ("allo", "Allo", "https://mcp.withallo.com/mcp"),
        (
            "alphavantage",
            "Alpha Vantage",
            "https://mcp.alphavantage.co/mcp",
        ),
        (
            "amplemarket",
            "Amplemarket",
            "https://mcp.amplemarket.com/mcp",
        ),
        ("ando", "Ando", "https://mcp.ando.so/mcp"),
        ("apify", "Apify", "https://mcp.apify.com/"),
        ("apollo", "Apollo", "https://mcp.apollo.io/mcp"),
        ("appsignal", "AppSignal", "https://appsignal.com/api/mcp"),
        ("artie", "Artie", "https://mcp.artie.com/mcp"),
        ("atlan", "Atlan", "https://mcp.atlan.com/mcp"),
        ("base44", "Base44", "https://app.base44.com/mcp"),
        ("beehiiv", "beehiiv", "https://mcp.beehiiv.com/mcp"),
        (
            "betterstack",
            "Better Stack",
            "https://mcp.betterstack.com/",
        ),
    ] {
        check_package(plugin, title, url).await;
    }
    for (plugin, title, url) in [
        ("aave", "Aave", "https://mcp.aave.com/"),
        (
            "aws-knowledge",
            "AWS Knowledge",
            "https://knowledge-mcp.global.api.aws/",
        ),
    ] {
        check_package_with_needs(plugin, title, url, Value::Null).await;
    }
}

#[tokio::test]
async fn supplied_vendor_batch_2_passes_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("bird", "Bird", "https://mcp.bird.com/"),
        ("blotato", "Blotato", "https://mcp.blotato.com/mcp"),
        ("brex", "Brex", "https://api.brex.com/mcp"),
        (
            "brightdata",
            "Bright Data",
            "https://mcp.brightdata.com/mcp",
        ),
        (
            "browserless",
            "Browserless",
            "https://mcp.browserless.io/mcp",
        ),
        ("buffer", "Buffer", "https://mcp.buffer.com/mcp"),
        ("buildkite", "Buildkite", "https://mcp.buildkite.com/mcp"),
        (
            "bulkpublish",
            "BulkPublish",
            "https://mcp.bulkpublish.com/mcp",
        ),
        ("cartesia", "Cartesia", "https://mcp.cartesia.ai/mcp"),
        ("circleback", "Circleback", "https://circleback.ai/api/mcp"),
        ("clarify", "Clarify", "https://api.clarify.ai/mcp"),
        ("clerk", "Clerk", "https://mcp.clerk.com/mcp"),
        (
            "clickhouse",
            "ClickHouse Cloud",
            "https://mcp.clickhouse.cloud/mcp",
        ),
        ("close", "Close", "https://mcp.close.com/mcp"),
        ("cloud66", "Cloud 66", "https://app.cloud66.com/mcp"),
        (
            "cloudinary",
            "Cloudinary",
            "https://asset-management.mcp.cloudinary.com/mcp",
        ),
        ("cobrain", "Cobrain", "https://cobrain.space/mcp"),
        ("coda", "Coda", "https://coda.io/apis/mcp"),
        ("context7", "Context7", "https://mcp.context7.com/mcp/oauth"),
        ("craft", "Craft", "https://mcp.craft.do/my/mcp"),
        ("crustdata", "Crustdata", "https://mcp.crustdata.com/mcp"),
        ("customerio", "Customer.io", "https://mcp.customer.io/mcp"),
        ("dart", "Dart", "https://mcp.dartai.com/mcp"),
    ] {
        check_package(plugin, title, url).await;
    }
    for (plugin, title, url) in [
        (
            "coinmarketcap",
            "CoinMarketCap",
            "https://mcp.coinmarketcap.com/mcp",
        ),
        ("composio", "Composio", "https://connect.composio.dev/mcp"),
    ] {
        check_package_with_needs(plugin, title, url, json!([{"provider": plugin}])).await;
    }
}

#[tokio::test]
async fn supplied_vendor_batch_3_passes_catalog_consumer_check() {
    for (plugin, title, url) in [
        (
            "dataforseo",
            "DataForSEO",
            "https://mcp.dataforseo.com/v3/mcp",
        ),
        ("dealroom", "Dealroom", "https://mcp.dealroom.co/mcp"),
        ("deepledger", "DeepLedger", "https://mcp.deepledger.ai/mcp"),
        ("dida365", "Dida365", "https://mcp.dida365.com/"),
        (
            "digitalocean",
            "DigitalOcean",
            "https://mcp.digitalocean.com/mcp",
        ),
        ("eden", "Eden", "https://mcp.eden.so/mcp"),
        (
            "elevenlabs",
            "ElevenLabs",
            "https://api.elevenlabs.io/v1/mcp",
        ),
        ("era", "Era Context", "https://context.era.app/mcp"),
        ("etoro", "eToro", "https://mcp.public-api.etoro.com/"),
        ("exa", "Exa", "https://mcp.exa.ai/mcp?login"),
        ("fal", "fal", "https://mcp.fal.ai/mcp-relay"),
        ("fastmail", "Fastmail", "https://api.fastmail.com/mcp"),
        ("feishu", "Feishu", "https://mcp.feishu.cn/mcp"),
        ("fellow", "Fellow", "https://fellow.app/mcp"),
        (
            "firecrawl",
            "Firecrawl",
            "https://mcp.firecrawl.dev/v2/mcp-oauth",
        ),
        ("floot", "Floot", "https://mcp.floot.com/mcp"),
        ("folk", "folk", "https://mcp.folk.app/mcp"),
        ("freee", "freee", "https://mcp.freee.co.jp/mcp"),
        ("futu", "Futu", "https://mcp.futunn.com/mcp"),
        ("gitbook", "GitBook", "https://mcp.gitbook.com/mcp"),
        ("gojiberry", "Gojiberry", "https://mcp.gojiberry.ai/mcp"),
        ("grafana", "Grafana Cloud", "https://mcp.grafana.com/mcp"),
        ("guru", "Guru", "https://mcp.api.getguru.com/mcp"),
        ("harmonic", "Harmonic", "https://mcp.api.harmonic.ai/"),
    ] {
        check_package(plugin, title, url).await;
    }
    for (plugin, title, url) in [("deepwiki", "DeepWiki", "https://mcp.deepwiki.com/mcp")] {
        check_package_with_needs(plugin, title, url, Value::Null).await;
    }
}

#[tokio::test]
async fn supplied_vendor_batch_4_passes_catalog_consumer_check() {
    for (plugin, title, url) in [
        ("hevy", "Hevy", "https://mcp.hevy.com/mcp"),
        ("hex", "Hex", "https://app.hex.tech/mcp"),
        ("higgsfield", "Higgsfield", "https://mcp.higgsfield.ai/mcp"),
        (
            "highlevel",
            "HighLevel",
            "https://services.leadconnectorhq.com/mcp/",
        ),
        ("hindsight", "Hindsight", "https://api.hindsight.ai/mcp"),
        ("hospitable", "Hospitable", "https://mcp.hospitable.com/mcp"),
        ("hostinger", "Hostinger", "https://mcp.hostinger.com/"),
        (
            "ibkr",
            "Interactive Brokers",
            "https://api.ibkr.com/v1/api/mcp-public",
        ),
        ("ifttt", "IFTTT", "https://ifttt.com/mcp"),
        ("incidentio", "incident.io", "https://mcp.incident.io/mcp"),
        ("instantly", "Instantly", "https://mcp.instantly.ai/"),
        ("invideo", "Invideo", "https://mcp.invideo.io/mcp"),
        ("jobtread", "JobTread", "https://api.jobtread.com/mcp"),
        ("kajabi", "Kajabi", "https://mcp.kajabi.com/mcp"),
        (
            "kensho",
            "Kensho",
            "https://kfinance.kensho.com/integrations/mcp",
        ),
        (
            "knowify",
            "Knowify",
            "https://assistant.knowify.com/api/v2/mcp",
        ),
        ("krisp", "Krisp", "https://mcp.krisp.ai/mcp"),
    ] {
        check_package(plugin, title, url).await;
    }
    for (plugin, title, url) in [("honcho", "Honcho", "https://mcp.honcho.dev/")] {
        check_package_with_needs(plugin, title, url, json!([{"provider": plugin}])).await;
    }
}

#[tokio::test]
async fn google_workspace_packages_pass_catalog_consumer_check_with_scope_lines() {
    for (plugin, title, url, access) in [
        (
            "google-calendar", "Google Calendar", "https://calendarmcp.googleapis.com/mcp/v1",
            "“See your list of calendars” and “See and edit your calendar events”",
        ),
        (
            "google-chat", "Google Chat", "https://chatmcp.googleapis.com/mcp/v1self",
            "“See who is in your chats and groups”, “Read your chat messages and see reactions”, “See your chats and groups”, “See and change where you left off reading your chats” and “See and change your chat group settings”",
        ),
        (
            "google-contacts", "Google Contacts", "https://people.googleapis.com/mcp/v1",
            "“See and download your contacts”, “See and download your organization's directory” and “See your personal and public profile information”",
        ),
        (
            "google-docs", "Google Docs", "https://docsmcp.googleapis.com/mcp/v1self",
            "“Create, see, edit, and delete your documents”",
        ),
        (
            "google-drive", "Google Drive", "https://drivemcp.googleapis.com/mcp/v1self",
            "“Create, see, edit, and delete files you use with this app” and “See and download all your Google Drive files”",
        ),
        (
            "google-gmail", "Gmail", "https://gmailmcp.googleapis.com/mcp/v1",
            "“Read and change your email, and send email” and “See and change your email settings and filters”",
        ),
        (
            "google-sheets", "Google Sheets", "https://sheetsmcp.googleapis.com/mcp/v1self",
            "“Create, see, edit, and delete your spreadsheets”",
        ),
        (
            "google-slides", "Google Slides", "https://slidesmcp.googleapis.com/mcp/v1self",
            "“Create, see, edit, and delete your presentations”",
        ),
        (
            "google-tasks", "Google Tasks", "https://tasksmcp.googleapis.com/mcp/v1self",
            "“Create, edit, organize, and delete your tasks” and “See your tasks”",
        ),
    ] {
        let (tools_line, overrides) = match plugin {
            "google-gmail" => (
                "Its tools are listed after you connect. Tools that change data ask you first. If the service says that they don't delete or overwrite anything, these don't ask: Create draft and Update draft.",
                json!({
                    "send_message":{
                        "risk":"write","ask_first":true,"transient_preview":true,"email_send":true,
                        "args_allowed":["to","cc","bcc","subject","body","includeSignature"],
                        "args_fixed":{"includeSignature":false},
                        "words":{"to":"send email to","does":"sends email"}
                    },
                    "reply":{
                        "risk":"write","unavailable":"email_route_unverified",
                        "words":{"to":"reply to","does":"replies to email"}
                    },
                    "forward":{
                        "risk":"write","unavailable":"email_route_unverified",
                        "words":{"to":"forward email to","does":"forwards email"}
                    },
                    "create_draft":{"risk":"write","ask_first":false},
                    "update_draft":{"risk":"write","ask_first":false}
                }),
            ),
            "google-calendar" => (
                SERVER_LISTED_CARD,
                json!({"delete_event":{
                    "ask_first":true,
                    "words":{"to":"delete calendar event","does":"deletes calendar events"}
                }}),
            ),
            _ => (SERVER_LISTED_CARD, json!({})),
        };
        let result = check_package_review(
            plugin,
            title,
            url,
            json!([{"provider":"google-workspace"}]),
            tools_line,
            overrides,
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
        let paths: BTreeSet<_> = files.iter().map(|f| f["path"].as_str().unwrap()).collect();
        let mut own = BTreeSet::from(["plugin.json", "mcp.json", guide]);
        if dir.join("assets/icon.png").exists() {
            own.insert("assets/icon.png");
        }
        assert!(paths.is_superset(&own), "{}: {paths:?}", dir.display());
        if !dir.join("upstream.json").exists() {
            assert_eq!(paths, own, "{}", dir.display());
        }
        for file in files {
            let data = fs::read(dir.join(file["path"].as_str().unwrap())).unwrap();
            assert_eq!(file["bytes"], data.len());
            assert_eq!(file["sha256"], sha256_hex(&data));
        }
    }
    assert_eq!(count, 175);
}

#[test]
fn vendored_packages_list_the_selected_vendor_skills() {
    for (plugin, expected_count) in [
        ("airtable", 8),
        ("amplitude", 38),
        ("atlassian", 15),
        ("canva", 13),
        ("clickup", 3),
        ("cloudflare", 25),
        ("datadog", 4),
        ("hugging-face", 18),
        ("linear", 1),
        ("miro", 3),
        ("monday", 6),
        ("neon", 7),
        ("netlify", 16),
        ("paypal", 2),
        ("posthog", 1),
        ("railway", 1),
        ("sanity", 12),
        ("sentry", 8),
        ("slack", 9),
        ("stripe", 11),
        ("supabase", 1),
        ("todoist", 0),
    ] {
        let dir = plugin_dir(plugin);
        let upstream: Value =
            serde_json::from_slice(&fs::read(dir.join("upstream.json")).unwrap()).unwrap();
        let ck: Value = serde_json::from_slice(&fs::read(dir.join("ck.json")).unwrap()).unwrap();
        let guide = ck["body"]["capability"]["guide"].as_str().unwrap();
        let vendor: BTreeSet<_> = ck["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|file| {
                let path = file["path"].as_str().unwrap();
                let folder = path.strip_prefix("skills/")?.strip_suffix("/SKILL.md")?;
                (path != guide && !folder.contains('/')).then_some(folder)
            })
            .collect();
        let expected: BTreeSet<_> = upstream["skills"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap().rsplit('/').next().unwrap())
            .collect();
        assert_eq!(expected.len(), expected_count, "{plugin}");
        assert_eq!(vendor, expected, "{plugin}");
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
    let inventory: Vec<_> = ck["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| {
            let path = file["path"].as_str().unwrap();
            (path, fs::read(dir.join(path)).unwrap())
        })
        .collect();
    let members: Vec<_> = std::iter::once(("ck.json", manifest.as_slice()))
        .chain(
            inventory
                .iter()
                .map(|(path, data)| (*path, data.as_slice())),
        )
        .collect();
    let (archive, ranges) = package_archive(members.iter().copied());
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
    let store =
        plexus_core::test_scratch::open_store(&plexus_store_descriptor(store_path())).unwrap();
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
    assert_eq!(result["needs"], needs, "{plugin}: {reply}");

    let member = |path| members.iter().find(|(name, _)| *name == path).unwrap().1;
    let portable: Value = serde_json::from_slice(member("plugin.json")).unwrap();
    assert_eq!(portable["version"], ck["version"], "{plugin}");
    let capability = &ck["body"]["capability"];
    assert_eq!(capability["tag"], plugin_capability_tag(&name, 1).unwrap());
    assert_eq!(ck["title"], title);
    let guide = member(guide_path);
    let guide_text = std::str::from_utf8(guide).unwrap();
    let (front_matter, prose) = guide_text
        .strip_prefix("---\n")
        .unwrap()
        .split_once("\n---\n")
        .unwrap();
    assert!(front_matter.len() <= 8_192);
    assert!(prose.len() < 1_500);
    assert!(guide.len() <= 16_384);

    let mcp: Value = serde_json::from_slice(member("mcp.json")).unwrap();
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
