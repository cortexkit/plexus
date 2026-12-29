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
async fn developer_packages_pass_catalog_consumer_check() {
    enum SignIn {
        Public,
        OAuth,
        Key(&'static str),
    }

    for (plugin, title, url, auth) in [
        (
            "airbyte",
            "Airbyte",
            "https://mcp.airbyte.com/mcp",
            SignIn::OAuth,
        ),
        (
            "aws-account",
            "AWS Account (US East)",
            "https://aws-mcp.us-east-1.api.aws/mcp?oauth=initialize",
            SignIn::OAuth,
        ),
        (
            "aws-knowledge",
            "AWS Knowledge",
            "https://knowledge-mcp.global.api.aws/",
            SignIn::Public,
        ),
        (
            "axiom",
            "Axiom (US)",
            "https://mcp.axiom.co/mcp",
            SignIn::OAuth,
        ),
        (
            "better-stack",
            "Better Stack",
            "https://mcp.betterstack.com/",
            SignIn::OAuth,
        ),
        (
            "buildkite",
            "Buildkite",
            "https://mcp.buildkite.com/mcp",
            SignIn::OAuth,
        ),
        (
            "checkly",
            "Checkly",
            "https://api.checklyhq.com/mcp",
            SignIn::OAuth,
        ),
        (
            "circleci",
            "CircleCI",
            "https://mcp.circleci.com/v1/mcp",
            SignIn::OAuth,
        ),
        (
            "claude-platform-docs",
            "Claude Platform Docs",
            "https://platform.claude.com/docs/mcp",
            SignIn::Public,
        ),
        ("clerk", "Clerk", "https://mcp.clerk.com/mcp", SignIn::OAuth),
        (
            "clickhouse",
            "ClickHouse Cloud",
            "https://mcp.clickhouse.cloud/mcp",
            SignIn::OAuth,
        ),
        (
            "cockroachdb",
            "CockroachDB Cloud",
            "https://cockroachlabs.cloud/mcp",
            SignIn::Key("cockroachdb"),
        ),
        (
            "coderabbit",
            "CodeRabbit (US)",
            "https://mcp.coderabbit.ai/",
            SignIn::OAuth,
        ),
        (
            "context7",
            "Context7",
            "https://mcp.context7.com/mcp",
            SignIn::Public,
        ),
        (
            "coralogix",
            "Coralogix (US1)",
            "https://api.us1.coralogix.com/mgmt/api/v1/mcp",
            SignIn::OAuth,
        ),
        (
            "deepwiki",
            "DeepWiki",
            "https://mcp.deepwiki.com/mcp",
            SignIn::Public,
        ),
        (
            "devin",
            "Devin",
            "https://mcp.devin.ai/mcp",
            SignIn::Key("devin"),
        ),
        (
            "digitalocean",
            "DigitalOcean",
            "https://mcp.digitalocean.com/mcp",
            SignIn::OAuth,
        ),
        (
            "elastic",
            "Elastic",
            "https://mcp.elastic.co/mcp",
            SignIn::OAuth,
        ),
        (
            "elevenlabs",
            "ElevenLabs (US)",
            "https://api.elevenlabs.io/v1/mcp",
            SignIn::OAuth,
        ),
        ("exa", "Exa", "https://mcp.exa.ai/mcp", SignIn::Public),
        ("fal", "fal", "https://mcp.fal.ai/mcp-relay", SignIn::OAuth),
        (
            "firecrawl",
            "Firecrawl",
            "https://mcp.firecrawl.dev/v2/mcp-oauth",
            SignIn::OAuth,
        ),
        (
            "fivetran",
            "Fivetran",
            "https://api.fivetran.com/mcp",
            SignIn::OAuth,
        ),
        ("fly-io", "Fly.io", "https://mcp.fly.io", SignIn::OAuth),
        (
            "github",
            "GitHub",
            "https://api.githubcopilot.com/mcp/",
            SignIn::Key("github-mcp"),
        ),
        (
            "grafana",
            "Grafana Cloud",
            "https://mcp.grafana.com/mcp",
            SignIn::OAuth,
        ),
        (
            "heroku",
            "Heroku",
            "https://mcp.heroku.com/mcp",
            SignIn::OAuth,
        ),
        ("hex", "Hex (US)", "https://app.hex.tech/mcp", SignIn::OAuth),
        (
            "honeycomb",
            "Honeycomb (US)",
            "https://mcp.honeycomb.io/mcp",
            SignIn::OAuth,
        ),
        (
            "incident-io",
            "incident.io",
            "https://mcp.incident.io/mcp",
            SignIn::OAuth,
        ),
        (
            "jina-ai",
            "Jina AI",
            "https://mcp.jina.ai/v1",
            SignIn::Public,
        ),
        (
            "launchdarkly",
            "LaunchDarkly",
            "https://mcp.launchdarkly.com/mcp",
            SignIn::OAuth,
        ),
        (
            "logfire",
            "Logfire (US)",
            "https://logfire-us.pydantic.dev/mcp",
            SignIn::OAuth,
        ),
        ("make", "Make", "https://mcp.make.com/", SignIn::OAuth),
        (
            "microsoft-learn",
            "Microsoft Learn",
            "https://learn.microsoft.com/api/mcp",
            SignIn::Public,
        ),
        (
            "mintlify",
            "Mintlify",
            "https://mcp.mintlify.com",
            SignIn::OAuth,
        ),
        (
            "mistral",
            "Mistral Studio",
            "https://api.mistral.ai/mcp",
            SignIn::Key("mistral"),
        ),
        (
            "motherduck",
            "MotherDuck",
            "https://api.motherduck.com/mcp",
            SignIn::OAuth,
        ),
        (
            "new-relic",
            "New Relic (US)",
            "https://mcp.newrelic.com/mcp/",
            SignIn::OAuth,
        ),
        ("ngrok", "ngrok", "https://mcp.ngrok.com/mcp", SignIn::OAuth),
        (
            "openai-docs",
            "OpenAI Developer Docs",
            "https://developers.openai.com/mcp",
            SignIn::Public,
        ),
        (
            "openalex",
            "OpenAlex",
            "https://mcp.openalex.org/mcp",
            SignIn::OAuth,
        ),
        (
            "perplexity",
            "Perplexity",
            "https://api.perplexity.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "pinecone-docs",
            "Pinecone Docs",
            "https://docs.pinecone.io/mcp",
            SignIn::Public,
        ),
        (
            "planetscale",
            "PlanetScale",
            "https://mcp.pscale.dev/mcp/planetscale",
            SignIn::OAuth,
        ),
        (
            "postman",
            "Postman (US)",
            "https://mcp.postman.com/minimal",
            SignIn::OAuth,
        ),
        (
            "pulumi",
            "Pulumi",
            "https://mcp.ai.pulumi.com/mcp",
            SignIn::OAuth,
        ),
        (
            "qdrant-cloud",
            "Qdrant Cloud",
            "https://api.cloud.qdrant.io/mcp",
            SignIn::Key("qdrant-cloud"),
        ),
        (
            "qdrant-docs",
            "Qdrant Docs",
            "https://search.qdrant.tech/mcp",
            SignIn::Public,
        ),
        (
            "readme",
            "ReadMe",
            "https://docs.readme.com/mcp",
            SignIn::OAuth,
        ),
        (
            "render",
            "Render",
            "https://mcp.render.com/mcp",
            SignIn::Key("render"),
        ),
        (
            "retool",
            "Retool",
            "https://mcp.retool.com/mcp",
            SignIn::OAuth,
        ),
        (
            "rootly",
            "Rootly",
            "https://mcp.rootly.com/mcp",
            SignIn::OAuth,
        ),
        (
            "semgrep",
            "Semgrep Read-only",
            "https://semgrep.dev/api/mcp/read-only",
            SignIn::Key("semgrep"),
        ),
        (
            "snyk-docs",
            "Snyk Docs",
            "https://docs.snyk.io/mcp",
            SignIn::Public,
        ),
        (
            "snyk-evo",
            "Snyk Evo (US1)",
            "https://evo.snyk.io/mcp",
            SignIn::OAuth,
        ),
        (
            "sonarqube-cloud",
            "SonarQube Cloud",
            "https://api.sonarcloud.io/mcp",
            SignIn::Key("sonarqube-cloud"),
        ),
        (
            "tavily",
            "Tavily",
            "https://mcp.tavily.com/mcp/",
            SignIn::OAuth,
        ),
        (
            "terraform",
            "HCP Terraform (US)",
            "https://mcp.terraform.io/mcp",
            SignIn::Key("terraform"),
        ),
        (
            "tinybird",
            "Tinybird",
            "https://mcp.tinybird.co/",
            SignIn::Key("tinybird"),
        ),
        ("turso", "Turso", "https://mcp.turso.ai/mcp", SignIn::OAuth),
        (
            "upstash",
            "Upstash",
            "https://mcp.upstash.com/mcp",
            SignIn::OAuth,
        ),
        (
            "workos",
            "WorkOS",
            "https://mcp.workos.com/mcp",
            SignIn::OAuth,
        ),
        (
            "zapier",
            "Zapier",
            "https://mcp.zapier.com/api/v1/connect",
            SignIn::Key("zapier"),
        ),
        (
            "lark",
            "Lark",
            "https://mcp.larksuite.com/mcp",
            SignIn::OAuth,
        ),
        (
            "lemlist",
            "lemlist",
            "https://app.lemlist.com/mcp",
            SignIn::OAuth,
        ),
        (
            "littlebird",
            "Littlebird",
            "https://mcp.littlebird.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "longbridge",
            "Longbridge (Global)",
            "https://mcp.longbridge.com",
            SignIn::OAuth,
        ),
        (
            "lovable",
            "Lovable",
            "https://mcp.lovable.dev",
            SignIn::OAuth,
        ),
        (
            "lusha",
            "Lusha",
            "https://mcp.lusha.com",
            SignIn::Key("lusha"),
        ),
        (
            "magicpatterns",
            "Magic Patterns",
            "https://mcp.magicpatterns.com/mcp",
            SignIn::OAuth,
        ),
        (
            "magnific",
            "Magnific",
            "https://mcp.magnific.com",
            SignIn::OAuth,
        ),
        (
            "mailerlite",
            "MailerLite",
            "https://mcp.mailerlite.com/mcp",
            SignIn::OAuth,
        ),
        (
            "massive",
            "Massive",
            "https://mcp.massive.com/",
            SignIn::OAuth,
        ),
        ("mem", "Mem", "https://mcp.mem.ai/mcp", SignIn::OAuth),
        ("mem0", "Mem0", "https://mcp.mem0.ai/mcp", SignIn::OAuth),
        (
            "mercury",
            "Mercury",
            "https://mcp.mercury.com/mcp",
            SignIn::OAuth,
        ),
        (
            "metricool",
            "Metricool",
            "https://ai.metricool.com/mcp",
            SignIn::OAuth,
        ),
        (
            "mixpanel",
            "Mixpanel (US)",
            "https://mcp.mixpanel.com/mcp",
            SignIn::OAuth,
        ),
        (
            "mobbin",
            "Mobbin",
            "https://api.mobbin.com/mcp",
            SignIn::OAuth,
        ),
        (
            "monarch",
            "Monarch Money",
            "https://api.monarch.com/mcp",
            SignIn::OAuth,
        ),
        ("monid", "Monid", "https://mcp.monid.ai/v1", SignIn::OAuth),
        (
            "moomoo",
            "moomoo",
            "https://mcp.moomoo.com/mcp",
            SignIn::OAuth,
        ),
        (
            "mural",
            "Mural",
            "https://mcp-canvas.mural.co/mcp",
            SignIn::OAuth,
        ),
        (
            "omneky",
            "Omneky",
            "https://mcp.omneky.com/mcp",
            SignIn::OAuth,
        ),
        (
            "openart",
            "OpenArt",
            "https://mcp.openart.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "parallel",
            "Parallel",
            "https://mcp.parallel.ai/mcp?login",
            SignIn::OAuth,
        ),
        ("navan", "Navan", "https://mcp.navan.com/mcp", SignIn::OAuth),
        (
            "northbeam",
            "Northbeam",
            "https://mcp.northbeam.io",
            SignIn::OAuth,
        ),
        (
            "omnisend",
            "Omnisend",
            "https://mcp.omnisend.com/mcp",
            SignIn::OAuth,
        ),
        (
            "opusclip",
            "OpusClip",
            "https://mcp.opus.pro/mcp",
            SignIn::OAuth,
        ),
        ("otter", "Otter", "https://mcp.otter.ai/mcp", SignIn::OAuth),
        ("outer", "Outer", "https://outer.now/mcp", SignIn::OAuth),
        (
            "pandadoc",
            "PandaDoc (US)",
            "https://mcp.pandadoc.com/v1/mcp",
            SignIn::OAuth,
        ),
        (
            "paper-cloud",
            "Paper",
            "https://mcp.paper.design",
            SignIn::OAuth,
        ),
        (
            "picsart",
            "Picsart",
            "https://api.picsart.com/gen-ai/mcp",
            SignIn::OAuth,
        ),
        (
            "pipedrive",
            "Pipedrive",
            "https://mcp.pipedrive.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "planningcenter",
            "Planning Center",
            "https://mcp.planningcenteronline.com/mcp",
            SignIn::OAuth,
        ),
        ("plaud", "Plaud", "https://mcp.plaud.ai/mcp", SignIn::OAuth),
        (
            "postiz",
            "Postiz",
            "https://mcp.postiz.com/mcp-oauth-dynamic",
            SignIn::OAuth,
        ),
        (
            "prisma",
            "Prisma",
            "https://mcp.prisma.io/mcp",
            SignIn::OAuth,
        ),
        (
            "profound",
            "Profound",
            "https://mcp.tryprofound.com/mcp",
            SignIn::OAuth,
        ),
        (
            "public",
            "Public",
            "https://mcp.public.com/mcp",
            SignIn::OAuth,
        ),
        (
            "pylon",
            "Pylon (US)",
            "https://mcp.usepylon.com",
            SignIn::OAuth,
        ),
        ("qonto", "Qonto", "https://mcp.qonto.com/mcp", SignIn::OAuth),
        ("quo", "Quo", "https://mcp.quo.com/mcp", SignIn::OAuth),
        (
            "raindrop",
            "Raindrop.io",
            "https://api.raindrop.io/rest/v2/ai/mcp",
            SignIn::OAuth,
        ),
        (
            "readai",
            "Read AI",
            "https://api.read.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "readwise",
            "Readwise",
            "https://mcp2.readwise.io/mcp",
            SignIn::OAuth,
        ),
        (
            "pennylane",
            "Pennylane",
            "https://mcp.pennylane.com/mcp",
            SignIn::OAuth,
        ),
        (
            "refero",
            "Refero",
            "https://api.refero.design/mcp",
            SignIn::OAuth,
        ),
        (
            "resend",
            "Resend",
            "https://mcp.resend.com/mcp",
            SignIn::OAuth,
        ),
        (
            "restream",
            "Restream",
            "https://mcp.restream.io/mcp",
            SignIn::OAuth,
        ),
        (
            "revenuecat",
            "RevenueCat",
            "https://mcp.revenuecat.ai/mcp",
            SignIn::Key("revenuecat"),
        ),
        (
            "robinhood",
            "Robinhood Trading",
            "https://agent.robinhood.com/mcp/trading",
            SignIn::OAuth,
        ),
        ("runpod", "Runpod", "https://mcp.runpod.io/", SignIn::OAuth),
        (
            "runway",
            "Runway",
            "https://mcp.runwayml.com/mcp",
            SignIn::OAuth,
        ),
        (
            "ryze",
            "Ryze AI",
            "https://connector.get-ryze.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "salesloft",
            "Salesloft",
            "https://mcp.salesloft.com/mcp",
            SignIn::OAuth,
        ),
        (
            "scrapecreators",
            "Scrape Creators",
            "https://api.scrapecreators.com/mcp",
            SignIn::Key("scrapecreators"),
        ),
        (
            "searchatlas",
            "Search Atlas",
            "https://mcp.searchatlas.com/mcp/",
            SignIn::OAuth,
        ),
        (
            "semrush",
            "Semrush",
            "https://mcp.semrush.com/v2/mcp",
            SignIn::OAuth,
        ),
        (
            "seranking",
            "SE Ranking",
            "https://api.seranking.com/mcp",
            SignIn::OAuth,
        ),
        (
            "servicem8",
            "ServiceM8",
            "https://api.servicem8.com/mcp",
            SignIn::OAuth,
        ),
        (
            "smartlead",
            "Smartlead",
            "https://mcp.smartlead.ai/mcp",
            SignIn::Key("smartlead"),
        ),
        (
            "snaptrade",
            "SnapTrade Portfolio",
            "https://agent.snaptrade.com/mcp/portfolio",
            SignIn::OAuth,
        ),
        (
            "spacefast",
            "Spacefast",
            "https://mcp.spacefast.com",
            SignIn::OAuth,
        ),
        ("speko", "Speko", "https://mcp.speko.ai/mcp", SignIn::OAuth),
        (
            "statsig",
            "Statsig",
            "https://api.statsig.com/v3/mcp",
            SignIn::OAuth,
        ),
        ("sunra", "Sunra", "https://mcp.sunra.ai", SignIn::OAuth),
        (
            "sunsama",
            "Sunsama",
            "https://api.sunsama.com/mcp",
            SignIn::OAuth,
        ),
        (
            "superhuman",
            "Superhuman Mail",
            "https://mcp.mail.superhuman.com/mcp",
            SignIn::OAuth,
        ),
        (
            "superme",
            "SuperMe",
            "https://mcp.superme.ai",
            SignIn::OAuth,
        ),
        (
            "supermemory",
            "Supermemory",
            "https://mcp.supermemory.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "svelte",
            "Svelte",
            "https://mcp.svelte.dev/mcp",
            SignIn::Public,
        ),
        (
            "syncro",
            "Syncro",
            "https://mcp.services.syncromsp.com/mcp/stream",
            SignIn::OAuth,
        ),
        (
            "tableau",
            "Tableau Cloud",
            "https://mcp.tableau.com",
            SignIn::OAuth,
        ),
        (
            "tessie",
            "Tessie",
            "https://mcp.tessie.com",
            SignIn::Key("tessie"),
        ),
        (
            "ticktick",
            "TickTick",
            "https://mcp.ticktick.com",
            SignIn::OAuth,
        ),
        (
            "tinyfish",
            "TinyFish",
            "https://agent.tinyfish.ai/mcp",
            SignIn::OAuth,
        ),
        (
            "tradingview",
            "TradingView",
            "https://mcp.tradingview.com/mcp",
            SignIn::OAuth,
        ),
        (
            "transcriptapi",
            "TranscriptAPI",
            "https://transcriptapi.com/mcp",
            SignIn::OAuth,
        ),
        (
            "trello",
            "Trello",
            "https://mcp.trello.com/v1",
            SignIn::OAuth,
        ),
        (
            "truthifi",
            "Truthifi",
            "https://api.truthifi.com/mcp",
            SignIn::OAuth,
        ),
        (
            "trypost",
            "TryPost",
            "https://app.trypost.it/mcp/trypost",
            SignIn::OAuth,
        ),
        (
            "twilio-docs",
            "Twilio Docs",
            "https://mcp.twilio.com/docs",
            SignIn::Public,
        ),
        (
            "typeform",
            "Typeform",
            "https://api.typeform.com/mcp",
            SignIn::OAuth,
        ),
        (
            "typefully",
            "Typefully",
            "https://mcp.typefully.com/mcp",
            SignIn::OAuth,
        ),
        (
            "ubersuggest",
            "Ubersuggest",
            "https://ubersuggest-mcp.neilpatelapi.com/mcp",
            SignIn::OAuth,
        ),
        (
            "upwork",
            "Upwork",
            "https://mcp.upwork.com/mcp",
            SignIn::OAuth,
        ),
        (
            "videogen",
            "VideoGen",
            "https://mcp.videogen.io/mcp",
            SignIn::OAuth,
        ),
        ("vidiq", "vidIQ", "https://mcp.vidiq.com/mcp", SignIn::OAuth),
        (
            "wellnessproject",
            "Wellness Project",
            "https://wellnessproject.ai/api/mcp",
            SignIn::OAuth,
        ),
        ("whop", "Whop", "https://mcp.whop.com/mcp", SignIn::OAuth),
        (
            "windsor",
            "Windsor.ai",
            "https://mcp.windsor.ai/",
            SignIn::OAuth,
        ),
        (
            "withings",
            "Withings",
            "https://mcp.withings.com/mcp",
            SignIn::OAuth,
        ),
        (
            "wordpress",
            "WordPress.com",
            "https://public-api.wordpress.com/wpcom/v2/mcp/v1",
            SignIn::OAuth,
        ),
        (
            "workable",
            "Workable",
            "https://mcp.workable.com/mcp",
            SignIn::OAuth,
        ),
        (
            "wpvibe",
            "WPVibe",
            "https://mcp.wpvibe.ai/mcp",
            SignIn::OAuth,
        ),
        ("you", "You.com", "https://api.you.com/mcp", SignIn::OAuth),
        (
            "zoominfo",
            "ZoomInfo",
            "https://mcp.zoominfo.com/mcp",
            SignIn::OAuth,
        ),
    ] {
        match auth {
            SignIn::Public => check_package_with_needs(plugin, title, url, Value::Null).await,
            SignIn::OAuth => check_package(plugin, title, url).await,
            SignIn::Key(provider) => {
                check_package_with_needs(plugin, title, url, json!([{"provider": provider}])).await
            }
        }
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
    assert_eq!(count, 202);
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
