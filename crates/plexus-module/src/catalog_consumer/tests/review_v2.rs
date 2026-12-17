use super::{
    chunk, json_text, linear, mcp_connector, signed_manifest, with_plugin_fields, EmptyFleet,
    GUIDE, PLUGINS,
};
use crate::catalog_consumer::{
    blobs::CatalogPeer, connector_key, dispatch, parse_catalog_manifest, picks, Refusal, CHECK,
};
use plexus_core::{
    jcs::{canonicalize, sha256_hex},
    manifest::AuthMode,
    storage::catalog_plugins::ReviewedPlugin,
    PlexusStore,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicUsize, Ordering},
};

const REGENERATE: &str = "PLEXUS_REGENERATE_PLUGIN_REVIEW_V2_REPLIES";

struct SignedPackage {
    pin: Value,
    manifest: Vec<u8>,
    connector: Vec<u8>,
    guide: &'static [u8],
}

impl SignedPackage {
    fn shipped(name: &str, manifest: &[u8], connector: &[u8], guide: &'static [u8]) -> Self {
        Self {
            pin: json!({
                "name":name,
                "kind":"plugin",
                "version":"1.0.0",
                "archive_sha256":sha256_hex(connector),
                "manifest_sha256":sha256_hex(manifest),
            }),
            manifest: manifest.to_vec(),
            connector: connector.to_vec(),
            guide,
        }
    }

    fn new(name: &str, version: &str, connector: Value, auth: Value) -> Self {
        let parsed = parse_catalog_manifest(&connector.to_string()).unwrap();
        let connector = serde_json::to_vec(&connector).unwrap();
        let mut package = signed_manifest(&connector);
        package["name"] = json!(name);
        package["version"] = json!(version);
        package["body"]["connector"]["auth"] = auth;
        let body = package["body"]["connector"].as_object_mut().unwrap();
        if parsed.manifest.tools.is_some() {
            body.remove("actions");
            body.insert("tools".into(), json!("from_server"));
        } else {
            let (reads, writes) = super::super::action_counts(&parsed.manifest);
            body.insert("actions".into(), json!({"reads":reads,"writes":writes}));
        }
        let key = connector_key(name).unwrap();
        package["body"]["capability"]["tag"] =
            json!(format!("plugin:{}/v1", key.replace("__", ".")));
        let manifest = serde_json::to_vec(&package).unwrap();
        let pin = json!({
            "name":name,
            "kind":"plugin",
            "version":version,
            "archive_sha256":sha256_hex(&connector),
            "manifest_sha256":sha256_hex(&manifest),
        });
        Self {
            pin,
            manifest,
            connector,
            guide: GUIDE,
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
        let vectors = json_text(PLUGINS);
        let mut package = json_text(vectors["cases"][3]["manifest_text"].as_str().unwrap());
        package["name"] = json!(name);
        package["version"] = json!(version);
        let manifest = serde_json::to_vec(&package).unwrap();
        let pin = json!({
            "name":name,
            "kind":"plugin",
            "version":version,
            "archive_sha256":sha256_hex(name.as_bytes()),
            "manifest_sha256":sha256_hex(&manifest),
        });
        Self {
            pin,
            manifest,
            connector: Vec::new(),
            guide: GUIDE,
        }
    }
}

struct PackagesPeer<'a>(&'a [&'a SignedPackage]);

impl CatalogPeer for PackagesPeer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        let missing = || Refusal::new("catalog_read_failed", "test peer has no matching file");
        let package = match method {
            "catalog.read_blob" => self
                .0
                .iter()
                .find(|package| package.pin["manifest_sha256"] == params["sha256"]),
            "catalog.read_member" => self
                .0
                .iter()
                .find(|package| package.pin["archive_sha256"] == params["archive_sha256"]),
            method => panic!("unexpected method: {method}"),
        }
        .ok_or_else(missing)?;
        let bytes = match method {
            "catalog.read_blob" => &package.manifest,
            "catalog.read_member" => match params["path"].as_str().unwrap() {
                "ck.json" => &package.manifest,
                "connector.json" => &package.connector,
                "GUIDE.md" => package.guide,
                path => panic!("unexpected path: {path}"),
            },
            _ => unreachable!(),
        };
        Ok(chunk(
            bytes,
            params["offset"].as_u64().unwrap_or(0) as usize,
            params["length"].as_u64().unwrap_or(1024 * 1024) as usize,
        ))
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

fn install(store: &PlexusStore, package: &SignedPackage) {
    let manifest =
        parse_catalog_manifest(std::str::from_utf8(&package.connector).unwrap()).unwrap();
    let reviewed = ReviewedPlugin {
        package: package.pin["name"].as_str().unwrap().into(),
        version: package.pin["version"].as_str().unwrap().into(),
        manifest_sha256: package.pin["manifest_sha256"].as_str().unwrap().into(),
        archive_sha256: package.pin["archive_sha256"].as_str().unwrap().into(),
        key_provider: None,
        scopes: Default::default(),
        manifest,
    };
    store
        .apply_catalog_plugins("installed", &[reviewed], &BTreeSet::new())
        .unwrap();
}

fn assert_sample(name: &str, actual: &Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-review-v2")
        .join(name);
    let bytes = serde_json::to_string(actual).unwrap();
    if std::env::var(REGENERATE).as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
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
async fn new_reviewed_connector_has_explicit_counts_including_zero() {
    let name = "@cortexkit/plugin-reviewed-zero";
    let mut package = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    let mut connector: Value = serde_json::from_slice(&package.connector).unwrap();
    connector["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .retain(|action| action["risk"] == "read");
    connector["resource_filters"]["write_enabling"] = json!([]);
    package = SignedPackage::new(name, "1.0.0", connector, json!({"method":"none"}));

    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply),
        &json!({
            "package":name,
            "version":"1.0.0",
            "connector":{
                "name":"Linear",
                "url":"https://mcp.linear.app/mcp",
                "tools":"reviewed",
                "reads":2,
                "writes":0,
            },
            "needs":[],
            "update":null,
            "warnings":[],
            "choices":[],
        })
    );
    assert_eq!(reply["result"].get("needs"), None);
    assert_sample("reviewed-zero.json", &reply);
}

#[tokio::test]
async fn api_key_connector_pins_provider_need_with_explicit_counts() {
    let name = "@cortexkit/plugin-api-key";
    let mut connector = with_plugin_fields(
        &include_str!("../../../../../catalog/exa.jsonc")
            .replace("\"key\": \"exa\"", "\"key\": \"cortexkit__api_key\""),
    );
    // Exa has no writes, so it needs no write-enabling key. The shared helper
    // adds Linear's placeholder; clear it to match the real connector file.
    connector["resource_filters"]["write_enabling"] = json!([]);
    let package = SignedPackage::new(
        name,
        "1.0.0",
        connector,
        json!({"method":"api_key","key_provider":"exa"}),
    );

    let reply = check(&memory_store(), &[&package], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply),
        &json!({
            "package":name,
            "version":"1.0.0",
            "connector":{
                "name":"Exa",
                "url":"https://mcp.exa.ai/mcp",
                "tools":"reviewed",
                "reads":2,
                "writes":0,
            },
            "needs":[{"provider":"exa"}],
            "update":null,
            "warnings":[],
            "choices":[],
        })
    );
    assert_eq!(reply["result"]["needs"], json!([{"provider":"exa"}]));
    assert_sample("api-key.json", &reply);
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
async fn preserving_update_has_typed_action_removals_and_checked_no_difference_has_no_rows() {
    let name = "@cortexkit/plugin-linear";
    let store = memory_store();
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    install(&store, &old);
    let mut connector: Value = serde_json::from_slice(&old.connector).unwrap();
    let removed = connector["actions_baseline"].as_array_mut().unwrap().pop();
    assert_eq!(removed.unwrap()["name"], "update_issue_status");
    let next = SignedPackage::new(name, "1.1.0", connector, json!({"method":"none"}));

    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    let update = &only_fact(&reply)["update"];
    assert_eq!(update["from_version"], "1.0.0");
    assert_eq!(update["keeps_access"], true);
    let rows = update["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{update}");
    assert_eq!(rows[0]["change"], "removed");
    assert_eq!(rows[0]["label"], "update_issue_status");
    assert_eq!(
        rows[0]["before"],
        json!({"risk":"write","ask_first":false,"targets":[]})
    );
    assert!(rows[0].get("after").is_none());
    assert_sample("update-keeps-access.json", &reply);

    let unchanged = check(&store, &[&old], Some(json!("compact/v2"))).await;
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
    install(&store, &old);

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
    assert_eq!(only_fact(&reply)["connector"]["tools"], "reviewed");
    assert_eq!(
        only_fact(&reply)["update"],
        json!({
            "from_version":"1.0.0", "keeps_access":false, "rows":[
                {"change":"removed", "label":"get_issue", "before":{
                    "risk":"read", "ask_first":false, "targets":[], "title":"Read an issue"
                }},
                {"change":"changed", "label":"search_issues", "before":{
                    "risk":"read", "ask_first":false, "targets":[]
                }, "after":{"risk":"write", "ask_first":true, "targets":["web.host"], "title":"Send issue searches"}},
                {"change":"added", "label":"send_email", "after":{
                    "risk":"destructive", "ask_first":true, "targets":["email"], "title":"Send mail"
                }},
            ]
        })
    );
    assert_sample("update-action-rows.json", &reply);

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
            "from_version":"1.0.0", "keeps_access":true, "rows":[
                {"change":"removed", "label":"get_issue", "before":{
                    "risk":"read", "ask_first":false, "targets":[], "title":"Read an issue"
                }}
            ]
        })
    );
    assert_sample("update-action-rows-keeps-access.json", &reply);
}

#[tokio::test]
async fn url_update_revokes_access_and_reports_both_exact_addresses() {
    let name = "@cortexkit/plugin-linear";
    let store = memory_store();
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    install(&store, &old);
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
    assert_sample("update-url.json", &reply);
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
                "label":"Which Fonsos may use Linear issues?","min":0,"max":1,
                "options":[{"id":"agent_0000000000000001","label":"Ada"}]}]
        })
    );
    assert_sample("update-connector-added.json", &reply);
}

#[tokio::test]
async fn replaces_uses_the_package_pin_and_ignores_extra_members() {
    let name = "@cortexkit/plugin-linear";
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    let next = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    let store = memory_store();
    install(&store, &old);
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
    install(&store, &old);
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

    old.manifest.push(b' ');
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

#[tokio::test]
async fn fixed_subject_update_samples() {
    let name = "@cortexkit/plugin-linear";
    let url = "https://mcp.linear.app/mcp";
    let no_auth = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    let oauth = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    let store = memory_store();
    install(&store, &no_auth);
    let reply = check(&store, &[&oauth], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["update"],
        json!({
            "from_version":"1.0.0", "keeps_access":false, "rows":[
                {"change":"added", "label":"sign_in", "after":{"provider":"linear"}}
            ]
        })
    );
    assert_sample("update-sign-in-added.json", &reply);

    let old = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    let store = memory_store();
    install(&store, &old);
    let mut connector: Value = serde_json::from_slice(&old.connector).unwrap();
    connector["auth"]["oauth"]["profile_id"] = json!("mcp");
    let next = SignedPackage::new(
        name,
        "2.0.0",
        connector,
        json!({"method":"oauth","oauth_profile":"mcp"}),
    );
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    assert_eq!(
        only_fact(&reply)["update"],
        json!({
            "from_version":"1.0.0", "keeps_access":false, "rows":[
                {"change":"changed", "label":"sign_in", "before":{"provider":"linear"},
                 "after":{"provider":"mcp", "resource":url}}
            ]
        })
    );
    assert_sample("update-sign-in-changed.json", &reply);

    let mut connector = mcp_connector(&connector_key(name).unwrap(), url);
    connector["auth"]["oauth"]["profile_id"] = json!("linear");
    let next = SignedPackage::new(
        name,
        "2.0.0",
        connector,
        json!({"method":"oauth","oauth_profile":"linear"}),
    );
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    let update = &only_fact(&reply)["update"];
    assert_eq!(update["from_version"], "1.0.0");
    assert_eq!(update["keeps_access"], false);
    let rows = update["rows"].as_array().unwrap();
    assert_eq!(
        rows[0],
        json!({"change":"changed","label":"tools","before":"reviewed","after":"from_server"})
    );
    assert_eq!(rows.len(), 6);
    assert!(rows[1..].iter().all(|row| row["change"] == "removed"));
    assert_sample("update-tools-changed.json", &reply);
}

#[tokio::test]
async fn update_rows_cover_tool_mode_sign_in_and_every_action_change_kind() {
    let name = "@cortexkit/plugin-linear";
    let store = memory_store();
    let old = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    install(&store, &old);
    let next = SignedPackage::mcp(name, "2.0.0", "https://mcp.linear.app/mcp");
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    let update = &only_fact(&reply)["update"];
    assert_eq!(update["keeps_access"], false);
    let rows = update["rows"].as_array().unwrap();
    let tools = rows.iter().find(|row| row["label"] == "tools").unwrap();
    assert_eq!(
        tools,
        &json!({"change":"changed","label":"tools","before":"reviewed","after":"from_server"})
    );
    let sign_in = rows.iter().find(|row| row["label"] == "sign_in").unwrap();
    assert_eq!(
        sign_in,
        &json!({
            "change":"added",
            "label":"sign_in",
            "after":{"provider":"mcp","resource":"https://mcp.linear.app/mcp"},
        })
    );
    assert_eq!(
        rows.iter().filter(|row| row["change"] == "removed").count(),
        5
    );

    let action_store = memory_store();
    install(&action_store, &old);
    let mut connector: Value = serde_json::from_slice(&old.connector).unwrap();
    let actions = connector["actions_baseline"].as_array_mut().unwrap();
    actions[0]["risk"] = json!("write");
    actions.remove(1);
    actions.push(json!({
        "name":"archive_issue",
        "risk":"write",
        "input_schema":{"type":"object","properties":{"issue_id":{"type":"string"}}},
    }));
    let next = SignedPackage::new(name, "3.0.0", connector, json!({"method":"none"}));
    let reply = check(&action_store, &[&next], Some(json!("compact/v2"))).await;
    let rows = only_fact(&reply)["update"]["rows"].as_array().unwrap();
    for (label, change) in [
        ("archive_issue", "added"),
        ("get_issue", "removed"),
        ("search_issues", "changed"),
    ] {
        let row = rows.iter().find(|row| row["label"] == label).unwrap();
        assert_eq!(row["change"], change, "{row}");
        match change {
            "added" => assert_eq!(
                row["after"],
                json!({"risk":"write","ask_first":false,"targets":[]})
            ),
            "removed" => assert_eq!(
                row["before"],
                json!({"risk":"read","ask_first":false,"targets":[]})
            ),
            _ => {
                assert_eq!(
                    row["before"],
                    json!({"risk":"read","ask_first":false,"targets":[]})
                );
                assert_eq!(
                    row["after"],
                    json!({"risk":"write","ask_first":false,"targets":[]})
                );
            }
        }
    }
}

struct OneFleet;

impl picks::Fleet for OneFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[{"agentId":"agent_0000000000000001","displayName":"Ada"}]}))
    }
}

#[tokio::test]
async fn compact_linear_install_offers_alfonso_pick_sections() {
    let package = SignedPackage::linear("@cortexkit/plugin-linear", "1.0.0", AuthMode::Oauth);
    let mut params = review_params(&[&package], Some(json!("compact/v2")));
    params["connect_ref"] = json!("11111111111111111111111111111111");
    let reply = dispatch(
        CHECK,
        &params,
        &PackagesPeer(&[&package]),
        &memory_store(),
        &OneFleet,
    )
    .await;
    let card_picks = json!({"sections":[{
        "key":"alfonsos",
        "kind":"alfonso",
        "label":"Which Fonsos may use Linear issues?",
        "min":0,
        "max":1,
        "options":[{"id":"agent_0000000000000001","label":"Ada"}],
    }]});
    assert_eq!(reply["result"]["card_picks"], card_picks);
    assert_eq!(only_fact(&reply)["choices"], json!([]));
    assert_eq!(only_fact(&reply)["warnings"], json!([]));
    let digest = sha256_hex(&canonicalize(&card_picks).unwrap());
    assert_eq!(reply["result"]["picks_digest"], digest);
    assert_sample("linear-with-picks.json", &reply);
}

#[tokio::test]
async fn compact_published_linear_install_pins_picks_and_mcp_resource() {
    let package = SignedPackage::shipped(
        "@cortexkit/plugin-linear",
        include_bytes!("../../../../../plugins/linear/ck.json"),
        include_bytes!("../../../../../plugins/linear/connector.json"),
        include_bytes!("../../../../../plugins/linear/GUIDE.md"),
    );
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
async fn compact_shipped_slack_first_install_labels_each_scope() {
    let package = SignedPackage::shipped(
        "@cortexkit/plugin-slack",
        include_bytes!("../../../../../plugins/slack/ck.json"),
        include_bytes!("../../../../../plugins/slack/connector.json"),
        include_bytes!("../../../../../plugins/slack/GUIDE.md"),
    );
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
    let package = SignedPackage::shipped(
        "@cortexkit/plugin-google-gmail",
        include_bytes!("../../../../../plugins/google-gmail/ck.json"),
        include_bytes!("../../../../../plugins/google-gmail/connector.json"),
        include_bytes!("../../../../../plugins/google-gmail/GUIDE.md"),
    );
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
    assert!(card.contains("non-destructive writes: create_draft, update_draft."));
    assert_sample("google-gmail-first-install.json", &reply);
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
    let legacy = include_str!(
        "../../../tests/fixtures/catalog-consumer-plexus-check/plugin-check-linear.json"
    );
    assert_eq!(serde_json::to_string(&baseline).unwrap(), legacy);
    assert_sample("old-mode.json", &baseline);
}

#[tokio::test]
async fn compact_reply_over_one_mib_of_canonical_json_is_refused_by_package() {
    let name = "@cortexkit/plugin-large-review";
    let mut package = SignedPackage::linear(name, "1.0.0", AuthMode::None);
    let mut connector: Value = serde_json::from_slice(&package.connector).unwrap();
    connector["name"] = json!("x".repeat(600_000));
    package = SignedPackage::new(name, "1.0.0", connector, json!({"method":"none"}));
    let store = memory_store();

    let reply = check(&store, &[&package], Some(json!("compact/v2"))).await;
    assert_eq!(
        reply,
        json!({"error":{"code":"review_too_large","detail":{"packages":[name]}}})
    );
    assert!(canonicalize(&reply).unwrap().len() <= 1024 * 1024);
    assert_sample("review-too-large.json", &reply);

    let mut present = SignedPackage::linear("@cortexkit/plugin-present", "1.0.0", AuthMode::None);
    install(&store, &present);
    present.pin["status"] = json!("present");
    let params = review_params(&[&present, &package], Some(json!("compact/v2")));
    let mixed = dispatch(
        CHECK,
        &params,
        &PackagesPeer(&[&present, &package]),
        &store,
        &EmptyFleet,
    )
    .await;
    assert_eq!(mixed, reply);

    let legacy = check(&store, &[&package], Some(json!("future/review"))).await;
    assert_eq!(legacy["result"]["ok"], true);
    assert_eq!(legacy["result"].get("facts"), None);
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
    install(&store, &present);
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
    install(&store, &old);
    let mut newer = SignedPackage::linear(name, "2.0.0", AuthMode::Oauth);
    newer.pin["status"] = json!("present");
    assert_eq!(old.pin["archive_sha256"], newer.pin["archive_sha256"]);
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
        assert_eq!(method, "catalog.read_blob");
        assert_eq!(params["sha256"], package.pin["manifest_sha256"]);
        reads.fetch_add(1, Ordering::Relaxed);
        Ok(chunk(&package.manifest, 0, 64 * 1024))
    };
    assert_present_plugin_unknown(&memory_store(), &package, &peer).await;
    assert_eq!(reads.load(Ordering::Relaxed), 1);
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
    install(&store, &package);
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
    install(&store, &old);
    let next = SignedPackage::without_connector(name, "1.0.0");
    let reply = check(&store, &[&next], Some(json!("compact/v2"))).await;
    let update = &only_fact(&reply)["update"];
    assert_eq!(update["from_version"], "0.9.0");
    assert_eq!(update["keeps_access"], false);
    let rows = update["rows"].as_array().unwrap();
    let connector = rows.iter().find(|row| row["label"] == "connector").unwrap();
    assert_eq!(connector["change"], "removed");
    assert_eq!(connector["before"]["name"], "Linear");
    assert_eq!(connector["before"]["tools"], "reviewed");
    assert!(connector.get("after").is_none());
}

#[tokio::test]
async fn top_level_forked_from_keeps_the_same_card_section() {
    // Amendment 14 adds an optional attribution-only `forked_from` member at
    // the top level of ck.json. The install check only reads `body`, so a
    // package carrying it must review exactly like the same package without it.
    let name = "@cortexkit/plugin-linear-fork";
    let baseline = SignedPackage::linear(name, "1.0.0", AuthMode::Oauth);
    let mut forked_manifest: Value = serde_json::from_slice(&baseline.manifest).unwrap();
    forked_manifest["forked_from"] =
        json!({"name": "@cortexkit/plugin-linear", "version": "1.0.0"});
    let forked_bytes = serde_json::to_vec(&forked_manifest).unwrap();
    // The pin digest is recomputed over the exact bytes the peer serves, so
    // the fixture stays internally consistent: the manifest digest matches the
    // served manifest while the file digests are untouched.
    let mut forked_pin = baseline.pin.clone();
    forked_pin["manifest_sha256"] = json!(sha256_hex(&forked_bytes));
    let forked = SignedPackage {
        pin: forked_pin,
        manifest: forked_bytes,
        connector: baseline.connector.clone(),
        guide: baseline.guide,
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
