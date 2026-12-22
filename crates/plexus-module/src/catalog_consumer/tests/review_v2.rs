use super::{
    json_text, linear, mcp_connector, review_json,
    signed_folder::{Folders, SignedFolder},
    EmptyFleet,
};
use crate::catalog_consumer::{blobs::CatalogPeer, connector_key, dispatch, picks, Refusal, CHECK};
use plexus_core::{
    jcs::{canonicalize, sha256_hex},
    manifest::AuthMode,
    PlexusStore,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};

struct SignedPackage {
    pin: Value,
    folder: SignedFolder,
    connector: Vec<u8>,
}

impl SignedPackage {
    fn shipped(slug: &str) -> Self {
        Self::from_dir(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../plugins")
                .join(slug),
        )
    }

    /// A package folder copied into the fixtures, for samples recorded from a
    /// shipped version that has since moved on.
    fn frozen(dir: &str) -> Self {
        Self::from_dir(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(dir),
        )
    }

    fn from_dir(path: &std::path::Path) -> Self {
        let folder = SignedFolder::from_dir(path);
        Self {
            pin: folder.pin.clone(),
            folder,
            connector: Vec::new(),
        }
    }

    fn new(name: &str, version: &str, connector: Value, mut auth: Value) -> Self {
        if auth["method"] == "api_key" {
            let binding = &connector["credential_bindings"][0];
            auth["header"] = binding["key"].clone();
            auth["prefix"] = binding["prefix"].clone();
        }
        let tools = super::signed_folder::overrides(&connector);
        let server = SignedFolder::server(&connector["transport"]["url"], auth, tools);
        let folder = SignedFolder::plugin(
            name,
            version,
            connector["name"].as_str().unwrap(),
            Some(server),
            |_| {},
        );
        Self {
            pin: folder.pin.clone(),
            folder,
            connector: serde_json::to_vec(&connector).unwrap(),
        }
    }
    fn linear(name: &str, version: &str, mode: AuthMode) -> Self {
        let key = connector_key(name).unwrap();
        let mut connector = json_text(&linear(&key));
        let auth = match mode {
            AuthMode::Oauth => json!({"method":"oauth","oauth_profile":"linear"}),
            AuthMode::None => {
                connector["auth"] = json!({"mode":"none"});
                connector["credential_bindings"] = json!([]);
                json!({"method":"none"})
            }
            _ => panic!("sample auth mode"),
        };
        Self::new(name, version, connector, auth)
    }

    fn mcp(name: &str, version: &str, url: &str) -> Self {
        let key = connector_key(name).unwrap();
        Self::new(
            name,
            version,
            mcp_connector(&key, url),
            json!({"method":"oauth","oauth_profile":"mcp"}),
        )
    }

    fn google_mail(version: &str, scopes: &[&str]) -> Self {
        let name = "@cortexkit/plugin-google-mail";
        let mut connector = mcp_connector(
            &connector_key(name).unwrap(),
            "https://gmailmcp.googleapis.com/mcp",
        );
        connector["name"] = json!("Google Mail");
        connector["auth"]["oauth"]["profile_id"] = json!("google-workspace");
        let mut auth = json!({"method":"oauth","oauth_profile":"google-workspace"});
        if !scopes.is_empty() {
            auth["scopes"] = json!(scopes);
        }
        Self::new(name, version, connector, auth)
    }

    fn without_connector(name: &str, version: &str) -> Self {
        let folder = SignedFolder::plugin(name, version, "Skills", None, |_| {});
        Self {
            pin: folder.pin.clone(),
            folder,
            connector: Vec::new(),
        }
    }

    fn with_files(mut self, paths: &[&str]) -> Self {
        let mut members = self.folder.members.clone();
        let ck: Value = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
        for path in paths {
            members.insert((*path).to_owned(), b"test file\n".to_vec());
        }
        self.folder = SignedFolder::assemble(ck, members);
        self.pin = self.folder.pin.clone();
        self
    }
}

struct PackagesPeer<'a>(&'a [&'a SignedPackage]);

impl CatalogPeer for PackagesPeer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        let folders: Vec<_> = self.0.iter().map(|package| &package.folder).collect();
        super::signed_folder::Folders(&folders)
            .call(method, params)
            .await
    }
}
fn memory_store() -> PlexusStore {
    crate::test_support::open_memory_store("catalog-consumer-review-v2")
}

async fn check(store: &PlexusStore, packages: &[&SignedPackage], review: Option<Value>) -> Value {
    check_with_fleet(store, packages, review, &EmptyFleet).await
}

async fn check_with_fleet(
    store: &PlexusStore,
    packages: &[&SignedPackage],
    review: Option<Value>,
    fleet: &impl picks::Fleet,
) -> Value {
    let params = review_params(packages, review);
    dispatch(CHECK, &params, &PackagesPeer(packages), store, fleet).await
}

fn review_params(packages: &[&SignedPackage], review: Option<Value>) -> Value {
    let mut params = json!({
        "plan_id":"plan-plugin-review-v2",
        "packages":packages.iter().map(|package| package.pin.clone()).collect::<Vec<_>>(),
    });
    if let Some(review) = review {
        params["review"] = review;
    }
    params
}

fn update_params(old: &SignedPackage, next: &SignedPackage) -> Value {
    let mut params = review_params(&[next], Some(json!("compact/v2")));
    params["packages"][0]["replaces"] = old.pin.clone();
    params
}

async fn install(store: &PlexusStore, package: &SignedPackage) {
    crate::catalog_consumer::activation::tests::apply_pins_for_test(
        store,
        &PackagesPeer(&[package]),
        vec![package.pin.clone()],
    )
    .await;
}
fn assert_sample(name: &str, actual: &Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-review-v2")
        .join(name);
    let bytes = review_json(actual.clone());
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_REVIEW_V2_REPLIES").as_deref() == Ok("1") {
        if !std::fs::read_to_string(&path).is_ok_and(|existing| existing == bytes) {
            std::fs::write(path, bytes).unwrap();
        }
    } else {
        assert_eq!(bytes, std::fs::read_to_string(path).unwrap(), "{name}");
    }
}

fn only_fact(reply: &Value) -> &Value {
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let facts = reply["result"]["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1, "{reply}");
    &facts[0]
}

fn assert_check_asks_sample(name: &str, reply: &Value, asks: Option<bool>) {
    assert_eq!(
        only_fact(reply).get("asks"),
        asks.map(Value::Bool).as_ref(),
        "{name}: {reply}"
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-check-asks-v1.1");
    let path = root.join(format!("{name}.json"));
    let raw = serde_json::to_string(reply).unwrap();
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_CHECK_ASKS_V1_1_REPLIES").as_deref() == Ok("1") {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(path, raw).unwrap();
    } else {
        assert_eq!(raw, std::fs::read_to_string(path).unwrap(), "{name}");
    }
}

#[tokio::test]
async fn check_asks_samples_match_the_real_handler() {
    const READ: &str = "https://www.googleapis.com/auth/gmail.readonly";
    const COMPOSE: &str = "https://www.googleapis.com/auth/gmail.compose";
    const METADATA: &str = "mail.example/metadata";
    let review = Some(json!("compact/v2"));
    let store = memory_store();
    let old = SignedPackage::google_mail("1.0.0", &[READ, METADATA]);
    let reply = check(&store, &[&old], review.clone()).await;
    assert_check_asks_sample("first-install", &reply, None);

    install(&store, &old).await;
    let name = old.pin["name"].as_str().unwrap();
    for (sample, next, asks) in [
        (
            "keeps-access",
            SignedPackage::google_mail("2.0.0", &[READ]),
            Some(false),
        ),
        (
            "widens-scopes",
            SignedPackage::google_mail("2.0.0", &[READ, METADATA, COMPOSE]),
            None,
        ),
        (
            "removes-connector",
            SignedPackage::without_connector(name, "2.0.0"),
            None,
        ),
    ] {
        let reply = check(&store, &[&next], review.clone()).await;
        assert_check_asks_sample(sample, &reply, asks);
    }

    let store = memory_store();
    let name = "@cortexkit/plugin-linear";
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    install(&store, &old).await;
    let mut connector: Value = serde_json::from_slice(&old.connector).unwrap();
    let action = &mut connector["actions_baseline"][0];
    assert_eq!(action["name"], "search_issues");
    action["ask_first"] = json!(true);
    let next = SignedPackage::new(name, "2.0.0", connector, json!({"method":"none"}));
    let reply = check(&store, &[&next], review).await;
    assert_check_asks_sample("changes-tool-exception", &reply, None);

    let reply = skills_only_update_reply().await;
    assert_check_asks_sample("skills-only-update", &reply, Some(false));
}

pub(super) async fn skills_only_update_reply() -> Value {
    let store = memory_store();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-plugins-v1/valid-skills-only");
    let old = SignedFolder::from_dir(&root);
    let mut members = old.members.clone();
    let mut ck: Value = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
    let mut portable: Value = serde_json::from_slice(&members["plugin.json"]).unwrap();
    ck["version"] = json!("2.0.0");
    portable["version"] = ck["version"].clone();
    members.insert("plugin.json".into(), serde_json::to_vec(&portable).unwrap());
    let next = SignedFolder::assemble(ck, members);
    let reply = dispatch(
        CHECK,
        &json!({"plan_id":"skills-update","review":"compact/v2","packages":[next.pin]}),
        &Folders(&[&next]),
        &store,
        &EmptyFleet,
    )
    .await;
    assert!(only_fact(&reply).get("asks").is_none());
    let check_replacement = async |pin: &Value| {
        let mut params = json!({"plan_id":"skills-update","review":"compact/v2","packages":[pin]});
        params["packages"][0]["replaces"] = old.pin.clone();
        dispatch(
            CHECK,
            &params,
            &Folders(&[&old, &next]),
            &store,
            &EmptyFleet,
        )
        .await
    };
    let same_pin = check_replacement(&old.pin).await;
    assert!(only_fact(&same_pin).get("asks").is_none(), "{same_pin}");
    check_replacement(&next.pin).await
}

pub(super) async fn scope_only_update_reply() -> Value {
    const READ: &str = "https://www.googleapis.com/auth/gmail.readonly";
    const COMPOSE: &str = "https://www.googleapis.com/auth/gmail.compose";
    const METADATA: &str = "mail.example/metadata";
    let store = memory_store();
    let old = SignedPackage::google_mail("1.0.0", &[READ, METADATA]);
    let next = SignedPackage::google_mail("2.0.0", &[READ, METADATA, COMPOSE]);
    install(&store, &old).await;
    check(&store, &[&next], Some(json!("compact/v2"))).await
}

#[tokio::test]
async fn oauth_scope_review_samples() {
    use crate::catalog_consumer::activation::tests::apply_pins_for_test;

    const READ: &str = "https://www.googleapis.com/auth/gmail.readonly";
    const COMPOSE: &str = "https://www.googleapis.com/auth/gmail.compose";
    const UNKNOWN: &str = "mail.example/metadata";
    let read = json!({"scope":READ,"label":"Read your email"});
    let compose = json!({"scope":COMPOSE,"label":"Manage your drafts and send email"});
    let unknown = json!({"scope":UNKNOWN,"label":null});

    let store = memory_store();
    let first = SignedPackage::google_mail("1.0.0", &[UNKNOWN, READ]);
    let reply = check(&store, &[&first], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["connector"]["scopes"],
        json!([read, unknown])
    );
    assert_eq!(only_fact(&reply)["update"], Value::Null);
    assert!(reply["result"]["card_section"]
        .as_str()
        .unwrap()
        .ends_with("Sign-in access: Read your email; mail.example/metadata"));
    assert_sample("scopes-first-install.json", &reply);
    apply_pins_for_test(&store, &PackagesPeer(&[&first]), vec![first.pin.clone()]).await;

    let widened = SignedPackage::google_mail("2.0.0", &[READ, UNKNOWN, COMPOSE]);
    let narrowed = SignedPackage::google_mail("2.0.0", &[READ]);
    let no_scopes = SignedPackage::google_mail("2.0.0", &[]);
    let no_connector =
        SignedPackage::without_connector(first.pin["name"].as_str().unwrap(), "2.0.0");
    for (sample, package, added, removed, keeps_access, scopes) in [
        (
            "scopes-widened.json",
            &widened,
            json!([compose]),
            json!([]),
            false,
            Some(json!([compose, read, unknown])),
        ),
        (
            "scopes-narrowed.json",
            &narrowed,
            json!([]),
            json!([unknown]),
            true,
            Some(json!([read])),
        ),
        (
            "scopes-dropped.json",
            &no_scopes,
            json!([]),
            json!([read, unknown]),
            true,
            None,
        ),
        (
            "scopes-connector-dropped.json",
            &no_connector,
            json!([]),
            json!([read, unknown]),
            false,
            None,
        ),
    ] {
        let reply = check(&store, &[package], Some(json!("compact/v2"))).await;
        let fact = only_fact(&reply);
        assert_eq!(fact["connector"].get("scopes"), scopes.as_ref(), "{sample}");
        assert_eq!(fact["connector"].is_null(), package.connector.is_empty());
        let update = &fact["update"];
        assert_eq!(update["added_scopes"], added, "{sample}");
        assert_eq!(update["removed_scopes"], removed, "{sample}");
        assert_eq!(update["keeps_access"], keeps_access, "{sample}");
        assert_sample(sample, &reply);
    }

    let reordered = SignedPackage::google_mail("2.0.0", &[READ, UNKNOWN]);
    let reply = check(&store, &[&reordered], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["update"],
        json!({"from_version":"1.0.0","keeps_access":true,"rows":[]})
    );
}

#[tokio::test]
async fn oauth_review_does_not_label_a_known_scope_for_an_unknown_profile() {
    let name = "@cortexkit/plugin-example";
    let scope = "https://www.googleapis.com/auth/gmail.readonly";
    let package = SignedPackage::new(
        name,
        "1.0.0",
        mcp_connector(&connector_key(name).unwrap(), "https://mcp.example.com/mcp"),
        json!({"method":"oauth","oauth_profile":"mcp","scopes":[scope]}),
    );
    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["connector"]["scopes"],
        json!([{"scope":scope,"label":null}])
    );
    assert!(reply["result"]["card_section"]
        .as_str()
        .unwrap()
        .ends_with(&format!("Sign-in access: {scope}")));
}

#[tokio::test]
async fn server_listed_connector_omits_counts_and_preserves_the_exact_resource_url() {
    let name = "@cortexkit/plugin-server-listed";
    let url = "https://Mcp.example.com/Team-A/mcp";
    let package = SignedPackage::mcp(name, "2.3.4", url);

    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply),
        &json!({
            "package":name,
            "version":"2.3.4",
            "connector":{"name":"Linear","url":url,"tools":"from_server"},
            "needs":[{"provider":"mcp","resource":url}],
            "update":null,
            "warnings":[],
            "choices":[],
        })
    );
    let connector = only_fact(&reply)["connector"].as_object().unwrap();
    assert!(!connector.contains_key("reads"));
    assert!(!connector.contains_key("writes"));
    assert_sample("from-server-resource.json", &reply);
}

#[tokio::test]
async fn facts_follow_request_order_and_keep_same_provider_needs_distinct() {
    let first = SignedPackage::mcp(
        "@cortexkit/plugin-zeta",
        "1.0.0",
        "https://zeta.example.com/mcp",
    );
    let second = SignedPackage::mcp(
        "@cortexkit/plugin-alpha",
        "2.0.0",
        "https://alpha.example.com/other",
    );

    let reply = check(
        &memory_store(),
        &[&first, &second],
        Some(json!("compact/v2")),
    )
    .await;
    let facts = reply["result"]["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 2, "{reply}");
    assert_eq!(facts[0]["package"], first.pin["name"]);
    assert_eq!(facts[1]["package"], second.pin["name"]);
    assert_eq!(facts[0]["needs"][0]["provider"], "mcp");
    assert_eq!(facts[1]["needs"][0]["provider"], "mcp");
    assert_eq!(
        facts[0]["needs"][0]["resource"],
        "https://zeta.example.com/mcp"
    );
    assert_eq!(
        facts[1]["needs"][0]["resource"],
        "https://alpha.example.com/other"
    );
    assert_eq!(reply["result"]["needs"].as_array().unwrap().len(), 2);
    assert_sample("same-provider-resources.json", &reply);
}

#[tokio::test]
async fn removing_an_override_requires_review_and_an_unchanged_update_has_no_rows() {
    let name = "@cortexkit/plugin-linear";
    let store = memory_store();
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    install(&store, &old).await;
    let mut connector: Value = serde_json::from_slice(&old.connector).unwrap();
    let removed = connector["actions_baseline"].as_array_mut().unwrap().pop();
    assert_eq!(removed.unwrap()["name"], "update_issue_status");
    let next = SignedPackage::new(name, "1.1.0", connector, json!({"method":"none"}));

    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    let update = &only_fact(&reply)["update"];
    assert_eq!(update["from_version"], "1.0.0");
    assert_eq!(update["keeps_access"], false);
    let rows = update["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{update}");
    assert_eq!(rows[0]["change"], "removed");
    assert_eq!(rows[0]["label"], "update_issue_status");
    assert_eq!(
        rows[0]["before"],
        json!({"risk":"write","ask_first":true,"targets":[]})
    );
    assert!(rows[0].get("after").is_none());

    let unchanged = check(&store, &[&old], Some(json!("compact/v2"))).await;
    assert!(only_fact(&unchanged).get("asks").is_none(), "{unchanged}");
    assert_eq!(
        only_fact(&unchanged)["update"],
        json!({"from_version":"1.0.0","keeps_access":true,"rows":[]})
    );
}

#[tokio::test]
async fn reviewed_action_update_samples_include_titles_and_preserved_access() {
    let name = "@cortexkit/plugin-linear";
    let base = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    let mut connector: Value = serde_json::from_slice(&base.connector).unwrap();
    connector["actions_baseline"][1]["words"] =
        json!({"to":"read an issue", "does":"reads an issue"});
    let old = SignedPackage::new(name, "1.0.0", connector.clone(), json!({"method":"none"}));
    let store = memory_store();
    install(&store, &old).await;

    let actions = connector["actions_baseline"].as_array_mut().unwrap();
    assert_eq!(actions[0]["name"], "search_issues");
    assert_eq!(actions[1]["name"], "get_issue");
    actions[0]["risk"] = json!("write");
    actions[0]["ask_first"] = json!(true);
    actions[0]["input_schema"] =
        json!({"type":"object", "properties":{"url":{"type":"string"}}, "required":["url"]});
    actions[0]["targets"] = json!([{"pointer":"/url", "kind":"web.host"}]);
    actions[0]["words"] = json!({"to":"send issue searches to", "does":"sends issue searches"});
    actions.remove(1);
    actions.push(json!({
        "name":"send_email",
        "risk":"destructive",
        "ask_first":true,
        "input_schema":{"type":"object","properties":{"to":{"type":"string"}},"required":["to"]},
        "targets":[{"pointer":"/to", "kind":"email"}],
        "words":{"to":"send mail to", "does":"sends mail"},
    }));
    let next = SignedPackage::new(name, "2.0.0", connector, json!({"method":"none"}));
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    assert_eq!(only_fact(&reply)["connector"]["tools"], "from_server");
    assert_eq!(
        only_fact(&reply)["update"],
        json!({
            "from_version":"1.0.0", "keeps_access":false, "rows":[
                {"change":"removed", "label":"get_issue", "before":{
                    "risk":"read", "ask_first":false, "targets":[], "title":"Read an issue"
                }},
                {"change":"changed", "label":"search_issues", "also_changed":["wording"], "before":{
                    "risk":"read", "ask_first":false, "targets":[]
                }, "after":{"risk":"write", "ask_first":true, "targets":["web.host"], "title":"Send issue searches"}},
                {"change":"added", "label":"send_email", "after":{
                    "risk":"destructive", "ask_first":true, "targets":["email"], "title":"Send mail"
                }},
            ]
        })
    );

    let mut narrower: Value = serde_json::from_slice(&old.connector).unwrap();
    narrower["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    let next = SignedPackage::new(name, "2.0.0", narrower, json!({"method":"none"}));
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["update"],
        json!({
            "from_version":"1.0.0", "keeps_access":false, "rows":[
                {"change":"removed", "label":"get_issue", "before":{
                    "risk":"read", "ask_first":false, "targets":[], "title":"Read an issue"
                }}
            ]
        })
    );
}

#[tokio::test]
async fn url_update_revokes_access_and_reports_both_exact_addresses() {
    let name = "@cortexkit/plugin-linear";
    let store = memory_store();
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    install(&store, &old).await;
    let mut connector: Value = serde_json::from_slice(&old.connector).unwrap();
    connector["transport"]["url"] = json!("https://New.example.com/Team/mcp");
    let next = SignedPackage::new(name, "2.0.0", connector, json!({"method":"none"}));

    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["update"],
        json!({
            "from_version":"1.0.0",
            "keeps_access":false,
            "rows":[{
                "change":"changed",
                "label":"url",
                "before":"https://mcp.linear.app/mcp",
                "after":"https://New.example.com/Team/mcp",
            }],
        })
    );
}

#[tokio::test]
async fn update_adding_first_connector_compares_against_replaced_package() {
    use crate::catalog_consumer::activation::tests::apply_pins_for_test;

    let name = "@cortexkit/plugin-linear";
    let url = "https://mcp.linear.app/mcp";
    let no_connector = SignedPackage::without_connector(name, "1.0.0");
    let store = memory_store();
    apply_pins_for_test(
        &store,
        &PackagesPeer(&[&no_connector]),
        vec![no_connector.pin.clone()],
    )
    .await;
    let next = SignedPackage::mcp(name, "2.0.0", url);
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    let mut params = update_params(&no_connector, &next);
    params["connect_ref"] = json!("11111111111111111111111111111111");
    let reply = dispatch(
        CHECK,
        &params,
        &PackagesPeer(&[&next, &no_connector]),
        &store,
        &OneFleet,
    )
    .await;
    assert_eq!(
        only_fact(&reply),
        &json!({"package":name,"version":"2.0.0",
            "connector":{"name":"Linear","url":url,"tools":"from_server"},
            "needs":[{"provider":"mcp","resource":url}],
            "update":{"from_version":"1.0.0","keeps_access":false,"rows":[
                {"change":"added","label":"connector","after":{"name":"Linear","url":url,"tools":"from_server"}},
                {"change":"added","label":"sign_in","after":{"provider":"mcp","resource":url}}
            ]},
            "warnings":[],"choices":[]})
    );
    assert_eq!(
        reply["result"]["card_picks"],
        json!({
            "sections":[{"key":"alfonsos","kind":"alfonso",
                "label":"Which Fonsos may use Linear?","min":0,"max":1,
                "options":[{"id":"agent_0000000000000001","label":"Ada"}]}]
        })
    );
}

#[tokio::test]
async fn replaces_uses_the_package_pin_and_ignores_extra_members() {
    let name = "@cortexkit/plugin-linear";
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    let next = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    let store = memory_store();
    install(&store, &old).await;
    let peer = PackagesPeer(&[&next]);
    let mut params = update_params(&old, &next);
    let extras = json!({
        "publisher_fingerprint":"a".repeat(64), "root":true, "range":null,
        "trust":"trusted", "capabilities":[], "has_scripts":false,
        "root_certified":false, "role":"memory"
    });
    params["packages"][0]["replaces"]
        .as_object_mut()
        .unwrap()
        .extend(extras.as_object().unwrap().clone());
    let reply = dispatch(CHECK, &params, &peer, &store, &EmptyFleet).await;
    assert_eq!(
        only_fact(&reply)["update"],
        json!({"from_version":"1.0.0","keeps_access":true,"rows":[]})
    );

    for (field, invalid) in [
        ("name", json!("@cortexkit/plugin-other")),
        ("kind", json!("flow")),
        ("version", json!(1)),
        ("manifest_sha256", json!("not-a-digest")),
        ("archive_sha256", Value::Null),
    ] {
        let mut malformed = params.clone();
        malformed["packages"][0]["replaces"][field] = invalid;
        let reply = dispatch(CHECK, &malformed, &peer, &store, &EmptyFleet).await;
        assert_eq!(reply["error"]["code"], "invalid_params", "{field}: {reply}");
    }
    params["packages"][0]["replaces"] = Value::Null;
    let reply = dispatch(CHECK, &params, &peer, &store, &EmptyFleet).await;
    assert_eq!(reply["error"]["code"], "invalid_params", "{reply}");
}

#[tokio::test]
async fn replaces_must_match_installed_version_and_both_digests() {
    let name = "@cortexkit/plugin-linear";
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    let next = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    let store = memory_store();
    install(&store, &old).await;
    for (field, wrong) in [
        ("version", json!("0.9.0")),
        ("manifest_sha256", json!("0".repeat(64))),
        ("archive_sha256", json!("0".repeat(64))),
    ] {
        let mut params = update_params(&old, &next);
        params["packages"][0]["replaces"][field] = wrong;
        let reply = dispatch(CHECK, &params, &PackagesPeer(&[&next]), &store, &EmptyFleet).await;
        super::assert_check_refusal(
            &reply,
            "replaces_mismatch",
            "the installed plugin does not match replaces by version and both digests",
        );
        assert_eq!(reply["result"]["refusals"][0]["package"], name);
        assert_sample("update-replaces-mismatch.json", &reply);
    }
}

#[tokio::test]
async fn unreadable_replaced_package_is_refused_retryably() {
    let name = "@cortexkit/plugin-linear";
    let mut old = SignedPackage::without_connector(name, "1.0.0");
    let next = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    let store = memory_store();
    let params = update_params(&old, &next);
    let reply = dispatch(CHECK, &params, &PackagesPeer(&[&next]), &store, &EmptyFleet).await;
    super::assert_check_refusal(
        &reply,
        "replaced_package_unavailable",
        "could not review the replaced package (catalog_read_failed",
    );
    assert_eq!(reply["result"]["refusals"][0]["package"], name);
    assert_sample("update-replaced-unreadable.json", &reply);

    old.folder.members.get_mut("ck.json").unwrap().push(b' ');
    let reply = dispatch(
        CHECK,
        &params,
        &PackagesPeer(&[&next, &old]),
        &store,
        &EmptyFleet,
    )
    .await;
    super::assert_check_refusal(
        &reply,
        "replaced_package_unavailable",
        "could not review the replaced package (sha_mismatch",
    );
}

struct OneFleet;

impl picks::Fleet for OneFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[{"agentId":"agent_0000000000000001","displayName":"Ada"}]}))
    }
}

#[tokio::test]
async fn compact_published_linear_install_pins_picks_and_mcp_resource() {
    // The frozen sample was recorded from Linear 1.0.0 in this form.
    let package = SignedPackage::frozen("plugin-review-v2-linear-1.0.0");
    struct TwoFleet;
    impl picks::Fleet for TwoFleet {
        async fn identity(&self) -> Result<Value, Refusal> {
            Ok(json!({"agents":[
                {"agentId":"agent_0000000000000002","displayName":"Ada",
                    "workspace":{"id":"planning","name":"Planning"}},
                {"agentId":"agent_0000000000000001","displayName":"Ada",
                    "workspace":{"id":"engineering","name":"Engineering"}},
            ]}))
        }
    }

    let mut params = review_params(&[&package], Some(json!("compact/v2")));
    params["connect_ref"] = json!("11111111111111111111111111111111");
    let reply = dispatch(
        CHECK,
        &params,
        &PackagesPeer(&[&package]),
        &memory_store(),
        &TwoFleet,
    )
    .await;
    let fact = only_fact(&reply);
    let options = json!([
        {"id":"agent_0000000000000001","label":"Ada (Engineering)"},
        {"id":"agent_0000000000000002","label":"Ada (Planning)"},
    ]);
    assert_eq!(
        reply["result"]["card_picks"],
        json!({"sections":[{"key":"alfonsos","kind":"alfonso",
            "label":"Which Fonsos may use Linear?","min":0,"max":2,"options":options}]})
    );
    assert_eq!(fact["choices"], json!([]));
    assert_eq!(fact["connector"]["tools"], "from_server");
    let needs = json!([{"provider":"mcp","resource":"https://mcp.linear.app/mcp"}]);
    assert_eq!(reply["result"]["needs"], needs);
    assert_eq!(fact["needs"], needs);
    assert_sample("published-linear-with-picks.json", &reply);
}

#[tokio::test]
async fn connectorless_plugin_discloses_script_skills_in_the_fact_and_card() {
    let name = "@cortexkit/plugin-skills-only";
    let package = SignedPackage::without_connector(name, "1.0.0")
        .with_files(&["skills/deploy/scripts/run.sh"]);
    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    let warning = "The skill \"deploy\" includes script files. Nothing runs them by itself.";
    let fact = only_fact(&reply);
    assert_eq!(fact["connector"], Value::Null);
    assert_eq!(fact["warnings"], json!([warning]));
    assert_eq!(fact["needs"], json!([]));
    assert_eq!(fact["update"], Value::Null);
    assert_eq!(fact["choices"], json!([]));
    assert_eq!(
        reply["result"]["card_section"],
        format!("Adds no service connection.\n{warning}")
    );
    let legacy = check(&memory_store(), &[&package], None).await;
    assert_eq!(
        legacy["result"]["card_section"],
        format!("Adds no service connection.\n{warning}")
    );
    assert!(legacy["result"].get("facts").is_none());
}

#[tokio::test]
async fn script_files_outside_skills_leave_the_review_bytes_unchanged() {
    let name = "@cortexkit/plugin-skills-only";
    let baseline = SignedPackage::without_connector(name, "1.0.0");
    let outside = SignedPackage::without_connector(name, "1.0.0").with_files(&[
        "scripts/run.py",
        "skills/deploy/readme.md",
        "assets/run.TS",
    ]);
    let expected = check(&memory_store(), &[&baseline], Some(json!("compact/v2"))).await;
    let actual = check(&memory_store(), &[&outside], Some(json!("compact/v2"))).await;
    assert_eq!(actual, expected);
    assert_eq!(only_fact(&actual)["warnings"], json!([]));
    assert_eq!(
        review_json(actual),
        include_str!("../../../tests/fixtures/plugin-review-v2/connectorless.json")
    );
}

#[tokio::test]
async fn update_names_all_script_skills_in_the_new_version_without_changing_access() {
    let name = "@cortexkit/plugin-skills-only";
    let old = SignedPackage::without_connector(name, "1.0.0").with_files(&["skills/deploy/run.sh"]);
    let next = SignedPackage::without_connector(name, "2.0.0")
        .with_files(&["skills/triage-issue/run.PY", "skills/deploy/run.sh"]);
    let plain_old = SignedPackage::without_connector(name, "1.0.0");
    let plain_next = SignedPackage::without_connector(name, "2.0.0");
    let reply = dispatch(
        CHECK,
        &update_params(&old, &next),
        &PackagesPeer(&[&next, &old]),
        &memory_store(),
        &EmptyFleet,
    )
    .await;
    let baseline = dispatch(
        CHECK,
        &update_params(&plain_old, &plain_next),
        &PackagesPeer(&[&plain_next, &plain_old]),
        &memory_store(),
        &EmptyFleet,
    )
    .await;
    let warning =
        "These skills include script files: deploy, triage-issue. Nothing runs them by itself.";
    let mut fact = only_fact(&reply).clone();
    assert_eq!(fact["warnings"], json!([warning]));
    assert_eq!(fact["asks"], false);
    assert_eq!(fact["update"]["from_version"], "1.0.0");
    assert_eq!(fact["update"]["keeps_access"], true);
    assert_eq!(fact["update"]["rows"], json!([]));
    assert!(reply["result"]["card_section"]
        .as_str()
        .unwrap()
        .ends_with(warning));
    fact["warnings"] = json!([]);
    assert_eq!(fact, *only_fact(&baseline));
    assert_eq!(reply["result"]["needs"], baseline["result"]["needs"]);
}

#[tokio::test]
async fn shipped_plugins_disclose_exactly_their_skills_with_scripts() {
    let cases = [
        (
            "atlassian",
            Some("These skills include script files: assess-release, atlassian-design, before-you-start, catch-up, decision-trace, dependency-map, generate-status-report, how-it-works. Nothing runs them by itself."),
        ),
        (
            "cloudflare",
            Some("The skill \"turnstile-spin\" includes script files. Nothing runs them by itself."),
        ),
        (
            "datadog",
            Some("The skill \"ddviz\" includes script files. Nothing runs them by itself."),
        ),
        (
            "hugging-face",
            Some("These skills include script files: hf-cloud-python-env-setup, hf-cloud-sagemaker-iam-preflight, hf-cloud-sagemaker-production-defaults, hf-cloud-serving-image-selection, huggingface-vision-trainer, train-sentence-transformers. Nothing runs them by itself."),
        ),
        ("linear", None),
        ("notion", None),
        (
            "railway",
            Some("The skill \"use-railway\" includes script files. Nothing runs them by itself."),
        ),
        (
            "slack",
            Some("The skill \"deploy-slack-app\" includes script files. Nothing runs them by itself."),
        ),
    ];
    for (slug, expected) in cases {
        let package = SignedPackage::shipped(slug);
        let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
        assert_eq!(reply["result"]["ok"], true, "{slug}: {reply}");
        let fact = only_fact(&reply);
        let warnings = fact["warnings"].as_array().unwrap();
        let card = reply["result"]["card_section"].as_str().unwrap();
        if let Some(expected) = expected {
            assert_eq!(
                warnings.last().and_then(Value::as_str),
                Some(expected),
                "{slug}"
            );
            assert!(card.ends_with(expected), "{slug}: {card}");
        } else {
            assert!(
                warnings.iter().all(|warning| {
                    !warning
                        .as_str()
                        .unwrap()
                        .contains("Nothing runs them by itself.")
                }),
                "{slug}: {warnings:?}"
            );
            assert!(!card.contains("Nothing runs them by itself."), "{slug}");
        }
    }
}

#[tokio::test]
async fn compact_shipped_slack_first_install_labels_each_scope() {
    let package = SignedPackage::shipped("slack");
    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    let fact = only_fact(&reply);
    assert_eq!(fact["update"], Value::Null);
    assert_eq!(fact["needs"], json!([{"provider":"slack"}]));
    assert_eq!(fact["connector"]["tools"], "from_server");
    assert_eq!(fact["connector"]["url"], "https://mcp.slack.com/mcp");
    let scopes = fact["connector"]["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 34);
    assert!(scopes.iter().all(|scope| scope["label"]
        .as_str()
        .is_some_and(|label| !label.is_empty())));
    assert!(scopes.contains(&json!({"scope":"chat:write","label":"Send messages as you"})));
    assert_sample("slack-first-install.json", &reply);
}

#[tokio::test]
async fn compact_shipped_gmail_first_install_discloses_draft_exemptions() {
    let package = SignedPackage::shipped("google-gmail");
    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    let fact = only_fact(&reply);
    assert_eq!(fact["needs"], json!([{"provider":"google-workspace"}]));
    assert_eq!(fact["connector"]["tools"], "from_server");
    assert_eq!(
        fact["connector"]["scopes"],
        json!([
            {"scope":"https://www.googleapis.com/auth/gmail.modify","label":"Read and change your email, and send email"},
            {"scope":"https://www.googleapis.com/auth/gmail.settings.basic","label":"See and change your email settings and filters"}
        ])
    );
    let card = reply["result"]["card_section"].as_str().unwrap();
    assert!(card.contains("non-destructive writes: Create draft, Update draft."));
    assert_eq!(fact["warnings"], json!(["Some tools run without asking you when the service marks them as ordinary changes: Create draft, Update draft."]));
}

#[tokio::test]
async fn compact_install_disambiguates_alfonso_labels_before_sorting_and_hashing() {
    struct CollisionFleet;

    impl picks::Fleet for CollisionFleet {
        async fn identity(&self) -> Result<Value, Refusal> {
            let long = "漢".repeat(80);
            Ok(json!({"agents":[
                {"agentId":"agent_05","displayName":"Sam","workspace":{"id":"sam-2","name":"Shared"}},
                {"agentId":"agent_01","displayName":"Ada","workspace":{"id":"z","name":"Zulu"},
                    "project":{"id":"p","name":"Ignored"}},
                {"agentId":"agent_02","displayName":"Ada","workspace":{"id":"a","name":"Alpha"}},
                {"agentId":"agent_03","displayName":"Ada","project":{"id":"p","name":"Planning","extra":true}},
                {"agentId":"agent_04","displayName":"Sam","workspace":{"id":"sam-1","name":"Shared"}},
                {"agentId":"agent_06","displayName":"Zoe","workspace":{"id":"z","name":"Zulu"}},
                {"agentId":"agent_07","displayName":long},
                {"agentId":"agent_08","displayName":long},
                {"agentId":"agent_09","displayName":"Sam (agent_04)"},
            ]}))
        }
    }

    let package = SignedPackage::linear("@cortexkit/plugin-linear", "1.0.0", AuthMode::Oauth);
    let reply = check_with_fleet(
        &memory_store(),
        &[&package],
        Some(json!("compact/v2")),
        &CollisionFleet,
    )
    .await;
    let card_picks = &reply["result"]["card_picks"];
    let long_prefix = "漢".repeat(63);
    assert_eq!(
        card_picks["sections"][0]["options"],
        json!([
            {"id":"agent_02","label":"Ada (Alpha)"},
            {"id":"agent_03","label":"Ada (Planning)"},
            {"id":"agent_01","label":"Ada (Zulu)"},
            {"id":"agent_04","label":"Sam (agent_04)"},
            {"id":"agent_09","label":"Sam (agent_04) (agent_09)"},
            {"id":"agent_05","label":"Sam (agent_05)"},
            {"id":"agent_06","label":"Zoe"},
            {"id":"agent_07","label":format!("{long_prefix} (agent_07)")},
            {"id":"agent_08","label":format!("{long_prefix} (agent_08)")},
        ])
    );
    assert_eq!(
        reply["result"]["picks_digest"],
        sha256_hex(&canonicalize(card_picks).unwrap())
    );
}

#[tokio::test]
async fn compact_install_refuses_more_than_500_alfonso_options() {
    struct FleetOfSize(usize);

    impl picks::Fleet for FleetOfSize {
        async fn identity(&self) -> Result<Value, Refusal> {
            let agents: Vec<_> = (0..self.0)
                .map(|i| json!({"agentId":format!("agent_{i:016x}"),"displayName":format!("Alfonso {i}")}))
                .collect();
            Ok(json!({"agents":agents}))
        }
    }

    let package = SignedPackage::linear("@cortexkit/plugin-linear", "1.0.0", AuthMode::Oauth);
    let store = memory_store();
    let accepted = check_with_fleet(
        &store,
        &[&package],
        Some(json!("compact/v2")),
        &FleetOfSize(500),
    )
    .await;
    assert_eq!(accepted["result"]["ok"], true, "{accepted}");
    let section = &accepted["result"]["card_picks"]["sections"][0];
    assert_eq!(section["max"], 500);
    assert_eq!(section["options"].as_array().unwrap().len(), 500);

    let refused = check_with_fleet(
        &store,
        &[&package],
        Some(json!("compact/v2")),
        &FleetOfSize(501),
    )
    .await;
    super::assert_check_refusal(&refused, "card_picks_too_many_options", "");
    assert_eq!(
        refused["result"]["refusals"][0]["package"],
        package.pin["name"]
    );
    assert_eq!(refused["result"].get("card_picks"), None);
    assert_eq!(refused["result"].get("picks_digest"), None);
}

#[tokio::test]
async fn absent_and_unknown_review_values_keep_legacy_reply_bytes() {
    let package = SignedPackage::linear("@cortexkit/plugin-linear", "1.0.0", AuthMode::Oauth);
    let store = memory_store();
    let baseline = check(&store, &[&package], None).await;
    for review in [json!("compact/v3"), json!(42), Value::Null] {
        assert_eq!(
            check(&store, &[&package], Some(review)).await,
            baseline,
            "unknown review must be ignored"
        );
    }
    assert_eq!(baseline["result"].get("facts"), None);
    assert_eq!(baseline["result"]["ok"], true);
}

#[tokio::test]
async fn no_plugin_packages_still_checks_and_returns_an_empty_facts_list() {
    let reply = check(&memory_store(), &[], Some(json!("compact/v2"))).await;
    assert_eq!(
        reply,
        json!({"result":{"card_section":"","facts":[],"ok":true}})
    );
}

#[tokio::test]
async fn present_plugin_does_not_change_added_plugin_review() {
    let store = memory_store();
    let mut present = SignedPackage::linear("@cortexkit/plugin-present", "1.0.0", AuthMode::Oauth);
    install(&store, &present).await;
    present.pin["status"] = json!("present");
    let added = SignedPackage::linear("@cortexkit/plugin-added", "2.0.0", AuthMode::Oauth);

    for mode in [None, Some(json!("compact/v2"))] {
        let baseline = check_with_fleet(&store, &[&added], mode.clone(), &OneFleet).await;
        assert_eq!(baseline["result"]["ok"], true, "{baseline}");
        assert!(baseline["result"]["needs"].is_array(), "{baseline}");
        assert!(
            baseline["result"]["card_picks"]["sections"].is_array(),
            "{baseline}"
        );

        let params = review_params(&[&present, &added], mode.clone());
        let mixed = dispatch(
            CHECK,
            &params,
            &PackagesPeer(&[&present, &added]),
            &store,
            &OneFleet,
        )
        .await;
        assert_eq!(mixed, baseline, "review mode: {mode:?}");
    }
}

async fn assert_present_plugin_unknown(
    store: &PlexusStore,
    package: &SignedPackage,
    peer: &impl CatalogPeer,
) {
    let params = review_params(&[package], Some(json!("compact/v2")));
    let reply = dispatch(CHECK, &params, peer, store, &EmptyFleet).await;
    super::assert_check_refusal(&reply, "present_package_unknown", "");
    assert_eq!(
        reply["result"]["refusals"][0]["package"],
        package.pin["name"]
    );
}

#[tokio::test]
async fn present_plugin_refuses_mismatched_pin() {
    let store = memory_store();
    let name = "@cortexkit/plugin-present";
    let mut old = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    install(&store, &old).await;
    let mut newer = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    newer.pin["status"] = json!("present");
    assert_ne!(old.pin["archive_sha256"], newer.pin["archive_sha256"]);
    assert_present_plugin_unknown(&store, &newer, &PackagesPeer(&[&newer])).await;

    old.pin["archive_sha256"] = json!("0".repeat(64));
    old.pin["status"] = json!("present");
    assert_present_plugin_unknown(&store, &old, &PackagesPeer(&[&old])).await;
}

#[tokio::test]
async fn present_plugin_refuses_unknown_install() {
    let mut package = SignedPackage::linear("@cortexkit/plugin-missing", "1.0.0", AuthMode::Oauth);
    package.pin["status"] = json!("present");

    let reads = AtomicUsize::new(0);
    let peer = |method: &'static str, params: Value| {
        reads.fetch_add(1, Ordering::Relaxed);
        package.folder.read(method, &params)
    };
    assert_present_plugin_unknown(&memory_store(), &package, &peer).await;
    assert_eq!(reads.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn present_connectorless_dependency_needs_no_install_record() {
    let store = memory_store();
    let mut dependency = SignedPackage::without_connector("@cortexkit/plugin-dep", "1.0.0");
    dependency.pin["status"] = json!("present");
    let added = SignedPackage::linear("@cortexkit/plugin-added", "2.0.0", AuthMode::Oauth);

    for mode in [None, Some(json!("compact/v2"))] {
        let baseline = check_with_fleet(&store, &[&added], mode.clone(), &OneFleet).await;
        assert_eq!(baseline["result"]["ok"], true, "{baseline}");
        let mixed = check_with_fleet(&store, &[&dependency, &added], mode, &OneFleet).await;
        assert_eq!(mixed, baseline);
    }
}

#[tokio::test]
async fn present_plugin_alone_produces_an_empty_review() {
    let store = memory_store();
    let mut package = SignedPackage::linear("@cortexkit/plugin-present", "1.0.0", AuthMode::Oauth);
    install(&store, &package).await;
    package.pin["status"] = json!("present");

    for mode in [None, Some(json!("compact/v2"))] {
        let mut expected = json!({"result":{"card_section":"","ok":true}});
        if mode.is_some() {
            expected["result"]["facts"] = json!([]);
        }
        let params = review_params(&[&package], mode);
        let reply = dispatch(
            CHECK,
            &params,
            &PackagesPeer(&[&package]),
            &store,
            &OneFleet,
        )
        .await;
        assert_eq!(reply, expected);
    }
}

#[test]
fn canonical_review_size_limit_is_inclusive() {
    let package = "@cortexkit/plugin-linear";
    let mut reply = json!({"result":{"ok":true,"facts":[],"padding":""}});
    let overhead = canonicalize(&reply).unwrap().len();
    reply["result"]["padding"] = json!("x".repeat(1024 * 1024 - overhead));
    assert_eq!(canonicalize(&reply).unwrap().len(), 1024 * 1024);
    assert_eq!(
        super::super::review::enforce_size_limit(reply.clone(), &[package]),
        reply
    );

    reply["result"]["padding"] = json!("x".repeat(1024 * 1024 - overhead + 1));
    assert_eq!(canonicalize(&reply).unwrap().len(), 1024 * 1024 + 1);
    assert_eq!(
        super::super::review::enforce_size_limit(reply, &[package]),
        json!({"error":{"code":"review_too_large","detail":{"packages":[package]}}})
    );
}

#[tokio::test]
async fn connectorless_plugin_has_a_null_connector_fact_and_connector_removal_row() {
    let name = "@cortexkit/plugin-skills-only";
    let package = SignedPackage::without_connector(name, "1.0.0");
    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    assert_eq!(
        reply["result"]["card_section"],
        "Adds no service connection."
    );
    assert_eq!(
        only_fact(&reply),
        &json!({
            "package":name,
            "version":"1.0.0",
            "connector":null,
            "needs":[],
            "update":null,
            "warnings":[],
            "choices":[],
        })
    );
    assert_sample("connectorless.json", &reply);

    let store = memory_store();
    let old = SignedPackage::linear(name, "0.9.0", AuthMode::None);
    install(&store, &old).await;
    let next = SignedPackage::without_connector(name, "1.0.0");
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    let update = &only_fact(&reply)["update"];
    assert_eq!(update["from_version"], "0.9.0");
    assert_eq!(update["keeps_access"], false);
    let rows = update["rows"].as_array().unwrap();
    let connector = rows.iter().find(|row| row["label"] == "connector").unwrap();
    assert_eq!(connector["change"], "removed");
    assert_eq!(connector["before"]["name"], "Linear");
    assert_eq!(connector["before"]["tools"], "from_server");
    assert!(connector.get("after").is_none());
}

#[tokio::test]
async fn top_level_forked_from_keeps_the_same_card_section() {
    // Amendment 14 adds an optional attribution-only `forked_from` member at
    // the top level of ck.json. The install check only reads `body`, so a
    // package carrying it must review exactly like the same package without it.
    let name = "@cortexkit/plugin-linear-fork";
    let baseline = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    let mut forked_manifest: Value =
        serde_json::from_slice(&baseline.folder.members["ck.json"]).unwrap();
    forked_manifest["forked_from"] =
        json!({"name": "@cortexkit/plugin-linear", "version": "1.0.0"});
    let forked_bytes = serde_json::to_vec(&forked_manifest).unwrap();
    // The pin digest is recomputed over the exact bytes the peer serves, so
    // the fixture stays internally consistent: the manifest digest matches the
    // served manifest while the file digests are untouched.
    let mut forked_pin = baseline.pin.clone();
    forked_pin["manifest_sha256"] = json!(sha256_hex(&forked_bytes));
    let mut folder = baseline.folder.clone();
    folder.pin = forked_pin.clone();
    folder.members.insert("ck.json".into(), forked_bytes);
    let forked = SignedPackage {
        pin: forked_pin,
        folder,
        connector: baseline.connector.clone(),
    };

    // Each check runs against a fresh store so the forked review cannot reuse
    // any state from the baseline review.
    let baseline_reply = check(&memory_store(), &[&baseline], None).await;
    assert_eq!(
        baseline_reply["result"]["ok"],
        json!(true),
        "{baseline_reply}"
    );
    assert!(
        !baseline_reply["result"]["card_section"]
            .as_str()
            .unwrap()
            .is_empty(),
        "{baseline_reply}"
    );
    let forked_reply = check(&memory_store(), &[&forked], None).await;
    assert_eq!(forked_reply["result"]["ok"], json!(true), "{forked_reply}");
    assert_eq!(
        forked_reply["result"]["card_section"], baseline_reply["result"]["card_section"],
        "{forked_reply}"
    );
}
