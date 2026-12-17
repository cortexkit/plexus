use super::*;
use crate::{handle_frame, health::HealthState, routes::RouteBindings, runtime_for_test};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use plexus_core::jcs::sha256_hex;
use std::sync::{Arc, Mutex};
use subc_protocol::{
    call_mode::CallMode,
    scope::{ScopeKind, ScopeStamp},
    session::ModuleControlRequest,
    BindIdentity, Flags, FrameType, Priority, RouteTarget,
};

const LINEAR: &str = include_str!("../../../../catalog/linear.jsonc");
const NOTION: &str = include_str!("../../../../catalog/notion.jsonc");
const PLUGINS: &str = include_str!("../../tests/fixtures/ck-catalog-v1-plugin/plugin.json");
const CHECK_SAMPLE: &str = include_str!("../../tests/fixtures/catalog-consumer-v1/check.json");
const PREFETCH_SAMPLE: &str =
    include_str!("../../tests/fixtures/catalog-consumer-v1/prefetch.json");
const BLOB_RECORDS: &str = include_str!("../../tests/fixtures/catalog-generation-v1/records.json");
mod replaces_v1;
mod review_v2;
pub(super) const GUIDE: &[u8] = b"# Linear\nReview issues.\n";
const LINEAR_CARD: &str = "Linear\nCalls: mcp_remote · mcp.linear.app\nSign-in: oauth (linear)\n\
    - search_issues (read)\n- get_issue (read)\n- create_issue (write; asks first)\n\
    - comment_issue (write; asks first)\n- update_issue_status (write; asks first)\n\
    Reads 2 · Changes 3";

fn json_text(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn published_plugin_cases_pass_through_check() {
    let vectors = json_text(PLUGINS);
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 62);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let text = case["manifest_text"].as_str().unwrap();
        let mut manifest = json_text(text);
        let expect = &case["expect"];
        // Publisher and derived-tag validation belong to the registry; Plexus
        // receives the signed package and uses its tag verbatim.
        let accepted = expect["ok"] == true
            || matches!(
                name,
                "plugin_third_party_connector" | "plugin_capability_wrong_name"
            );
        let mut connector = Vec::new();
        let mut guide = Vec::new();
        let package = manifest["name"].as_str().unwrap().to_owned();
        let mut bytes = text.as_bytes().to_vec();
        if accepted && manifest["body"].get("connector").is_some() {
            // The publish vectors have placeholder members. Supply a real
            // connector with the declared mode, auth, and counts for install check.
            let body = &manifest["body"]["connector"];
            let mut file = json_text(&linear(&connector_key(&package).unwrap()));
            file["auth"]["oauth"]["profile_id"] = body["auth"]["oauth_profile"].clone();
            match body["auth"]["method"].as_str().unwrap() {
                "oauth" => {}
                "api_key" => {
                    file["auth"] = json!({"mode":"api_key"});
                    file["credential_bindings"][0]["ref_role"] = json!("api_key");
                }
                "none" => {
                    file["auth"] = json!({"mode":"none"});
                    file["credential_bindings"] = json!([]);
                }
                method => panic!("unexpected auth {method}"),
            }
            if body["tools"] == "from_server" {
                file["tools"] = json!("from_server");
                file["actions_baseline"] = json!([{"name":"edit", "risk":"write"}]);
                file["resource_filters"]["write_enabling"] = json!([]);
            } else {
                let mut reads = body["actions"]["reads"].as_u64().unwrap();
                let mut writes = body["actions"]["writes"].as_u64().unwrap();
                if writes == 0 {
                    file["resource_filters"]["write_enabling"] = json!([]);
                }
                file["actions_baseline"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|action| {
                        let left = if action["risk"] == "read" {
                            &mut reads
                        } else {
                            &mut writes
                        };
                        let keep = *left > 0;
                        *left = left.saturating_sub(1);
                        keep
                    });
                assert_eq!((reads, writes), (0, 0), "{name}");
            }
            connector = serde_json::to_vec(&file).unwrap();
            guide.resize(
                manifest["files"][1]["bytes"].as_u64().unwrap() as usize,
                b'a',
            );
            for (file, member) in manifest["files"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .zip([&connector, &guide])
            {
                file["bytes"] = json!(member.len());
                file["sha256"] = json!(sha256_hex(member));
            }
            bytes = serde_json::to_vec(&manifest).unwrap();
        }
        let mut params = plan_params(&bytes);
        params["packages"][0]["name"] = json!(package);
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, params: Value| {
            let member = match method {
                "catalog.read_blob" => &bytes,
                "catalog.read_member" if accepted => match params["path"].as_str().unwrap() {
                    "connector.json" => &connector,
                    "GUIDE.md" => &guide,
                    path => panic!("{name}: unexpected member {path}"),
                },
                method => panic!("{name}: unexpected method {method}"),
            };
            Ok(chunk(member, 0, member.len()))
        })
        .await;
        assert_eq!(reply["result"]["ok"], accepted, "{name}: {reply}");
        if !accepted {
            assert_check_refusal(
                &reply,
                expect["code"].as_str().unwrap(),
                &format!("{}:", expect["field"].as_str().unwrap()),
            );
        } else if name == "plugin_tools_from_server" {
            assert_eq!(
                reply["result"]["needs"],
                json!([{"provider":"mcp","resource":"https://mcp.linear.app/mcp"}])
            );
            assert_eq!(reply["result"]["card_section"],
                "Linear\nCalls: mcp_remote · mcp.linear.app\nSign-in: oauth (mcp)\n\
                Its tools are listed after you connect. Each one asks you first unless the service marks it read-only.");
        }
    }
}

fn assert_check_refusal(reply: &Value, code: &str, detail_prefix: &str) {
    assert_eq!(reply["result"]["ok"], false, "{reply}");
    let refusals = reply["result"]["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 1, "{reply}");
    let (actual_code, detail) = refusals[0]["reason"]
        .as_str()
        .unwrap()
        .split_once(": ")
        .unwrap();
    assert_eq!(actual_code, code, "{reply}");
    assert!(detail.starts_with(detail_prefix), "{reply}");
}

#[tokio::test]
async fn catalog_check_refuses_local_scope_without_reading_blobs() {
    let mut params = plan_params(b"unused manifest");
    for kind in ["plugin", "skill"] {
        params["packages"][0]["name"] = json!("@local/plugin-team-docs");
        params["packages"][0]["kind"] = json!(kind);
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, _: Value| {
            panic!("a reserved package must not trigger {method}")
        })
        .await;
        assert_check_refusal(&reply, "reserved_scope", "@local is reserved");
    }
}

#[tokio::test]
async fn catalog_check_rejects_invalid_package_status() {
    let mut params = plan_params(b"unused manifest");
    params["packages"][0]["kind"] = json!("persona");
    for bad_status in [json!("added"), Value::Null, json!(true), json!({})] {
        params["packages"][0]["status"] = bad_status;
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, _: Value| {
            panic!("invalid status must not trigger {method}")
        })
        .await;
        assert_eq!(reply["error"]["code"], "invalid_params", "{reply}");
        assert!(reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("status"));
    }
}

#[tokio::test]
async fn entorhinal_persona_present_dependency_has_an_empty_review() {
    let exchanges = json_text(include_str!(
        "../../tests/fixtures/catalog-present-deps-v1/persona-present-base.json"
    ));
    let check = exchanges
        .as_array()
        .unwrap()
        .iter()
        .find(|exchange| exchange["case"] == "check-child")
        .unwrap();
    let request = json_text(check["request"].as_str().unwrap());
    assert_eq!(request["method"], CHECK);
    let reply = check_without_fleet(
        CHECK,
        &request["params"],
        &|method: &'static str, _: Value| panic!("a persona must not trigger {method}"),
    )
    .await;
    assert_eq!(
        reply,
        json!({"result":{"card_section":"","facts":[],"ok":true}})
    );
}

#[tokio::test]
async fn server_listed_check_refuses_mode_mismatch_and_invalid_manifest() {
    let legacy = json_text(&linear("cortexkit__linear"));
    let mut server = legacy.clone();
    server["tools"] = json!("from_server");
    server["actions_baseline"] = json!([]);
    server["resource_filters"]["write_enabling"] = json!([]);
    let mut high_tier = server.clone();
    high_tier["tier"] = json!("S3");
    let mut rest = server.clone();
    rest["transport"]["kind"] = json!("rest_api");
    rest["reuse_path"] = json!("openapi_shim");
    for (file, signed_from_server, code, detail) in [
        (
            &legacy,
            true,
            "connector_tools_mismatch",
            "package and connector",
        ),
        (
            &server,
            false,
            "connector_tools_mismatch",
            "package and connector",
        ),
        (
            &high_tier,
            true,
            "connector_manifest_invalid",
            "validate catalog manifest: invalid manifest field: tools: from_server requires",
        ),
        (
            &rest,
            true,
            "connector_manifest_invalid",
            "validate catalog manifest: invalid manifest field: tools: from_server requires",
        ),
    ] {
        let file = serde_json::to_vec(file).unwrap();
        let mut manifest = signed_manifest(&file);
        if signed_from_server {
            let body = manifest["body"]["connector"].as_object_mut().unwrap();
            body.remove("actions");
            body.insert("tools".into(), json!("from_server"));
        }
        let manifest = serde_json::to_vec(&manifest).unwrap();
        let params = plan_params(&manifest);
        let peer = MemberPeer {
            manifest: &manifest,
            connector: &file,
            expected_archive: params["packages"][0]["archive_sha256"].as_str().unwrap(),
            requested: Mutex::default(),
        };
        let reply = check_without_fleet(CHECK, &params, &peer).await;
        assert_check_refusal(&reply, code, detail);
    }
}

#[test]
fn plugin_tag_must_use_the_plugin_namespace() {
    let vectors = json_text(PLUGINS);
    let mut manifest = json_text(vectors["cases"][0]["manifest_text"].as_str().unwrap());
    for tag in [
        "cortexkit.linear_issues/v1",
        "other:cortexkit.linear_issues/v1",
    ] {
        manifest["body"]["capability"]["tag"] = json!(tag);
        assert_eq!(
            body::parse(&manifest).unwrap_err().code,
            "capability_tag_invalid"
        );
    }
}

#[test]
fn action_counts_require_plain_safe_integers() {
    let vectors = json_text(PLUGINS);
    let mut manifest = json_text(vectors["cases"][0]["manifest_text"].as_str().unwrap());
    for (number, valid) in [
        ("0", true),
        ("9007199254740991", true),
        ("0.5", false),
        ("1.0", false),
        ("1e0", false),
        ("9007199254740992", false),
    ] {
        manifest["body"]["connector"]["actions"]["writes"] = json_text(number);
        let parsed = body::parse(&manifest);
        if valid {
            assert_eq!(
                parsed.unwrap().unwrap().actions,
                body::Actions::Listed {
                    reads: 2,
                    writes: number.parse::<u64>().unwrap()
                }
            );
        } else {
            let refusal = parsed.unwrap_err();
            assert_eq!(refusal.code, "manifest_invalid", "{number}");
            assert_eq!(
                refusal.detail.split_once(": ").unwrap().0,
                "body.connector.actions.writes",
                "{number}"
            );
        }
    }
}

#[test]
fn key_provider_requires_one_to_sixty_four_allowed_bytes() {
    let mut manifest = signed_manifest(b"connector");
    let auth = &mut manifest["body"]["connector"]["auth"];
    let at_limit = format!("a9_-.{}", "z".repeat(59));
    *auth = json!({"method": "api_key", "key_provider": at_limit});
    assert_eq!(
        body::parse(&manifest).unwrap().unwrap().key_provider,
        Some(at_limit.as_str())
    );

    for provider in ["".to_owned(), "a".repeat(65), "Sentry".into(), "a/b".into()] {
        manifest["body"]["connector"]["auth"]["key_provider"] = json!(provider);
        let refusal = body::parse(&manifest).expect_err(&provider);
        assert_eq!(refusal.code, "manifest_invalid", "{provider:?}");
        assert_eq!(
            refusal.detail.split_once(": ").unwrap().0,
            "body.connector.auth.key_provider",
            "{provider:?}"
        );
    }
}

#[test]
fn key_provider_refuses_personal_server_key_namespaces() {
    // A catalog plugin must never declare the vault's personal server key
    // namespaces: `mcp-remote` names one remote server's header key, and
    // `mcp-env-*` names one local server environment value. Either would bind
    // the plugin connection to the person's own server keys.
    let mut manifest = signed_manifest(b"connector");
    for provider in ["mcp-remote", "mcp-env-foo", "mcp-env-"] {
        manifest["body"]["connector"]["auth"] =
            json!({"method": "api_key", "key_provider": provider});
        let refusal = body::parse(&manifest).expect_err(provider);
        assert_eq!(refusal.code, "manifest_invalid", "{provider}");
        assert_eq!(
            refusal.detail.split_once(": ").unwrap().0,
            "body.connector.auth.key_provider",
            "{provider}"
        );
    }
    // Near misses keep their existing meanings: only the exact `mcp-remote`
    // name and the `mcp-env-` prefix are reserved.
    for provider in ["mcp-remote-x", "mcp-env", "linear"] {
        manifest["body"]["connector"]["auth"] =
            json!({"method": "api_key", "key_provider": provider});
        assert!(
            body::parse(&manifest).unwrap().is_some(),
            "{provider} should still parse"
        );
    }
}

pub(super) fn linear(key: &str) -> String {
    with_plugin_fields(&LINEAR.replace("\"key\": \"linear\"", &format!("\"key\": \"{key}\"")))
        .to_string()
}

pub(super) fn mcp_connector(key: &str, url: &str) -> Value {
    let mut connector = json_text(&linear(key));
    connector["transport"]["url"] = json!(url);
    connector["auth"]["oauth"]["profile_id"] = json!("mcp");
    connector["actions_baseline"] = json!([]);
    connector["resource_filters"]["write_enabling"] = json!([]);
    connector["tools"] = json!("from_server");
    connector
}

fn with_plugin_fields(source: &str) -> Value {
    let mut manifest = parse_catalog_manifest(source).unwrap().json;
    // The built-in connector manifests do not scope writes, but plugin reviews require it.
    manifest["resource_filters"]["write_enabling"] = json!(["issue_id"]);
    for action in manifest["actions_baseline"].as_array_mut().unwrap() {
        action["input_schema"] = if action["risk"] == "read" {
            json!({"type":"object"})
        } else {
            json!({"type":"object", "properties":{"issue_id":{"type":"string"}}})
        };
    }
    manifest
}

pub(super) fn signed_manifest(connector: &[u8]) -> Value {
    let vectors = json_text(PLUGINS);
    let mut manifest = json_text(vectors["cases"][0]["manifest_text"].as_str().unwrap());
    manifest["name"] = json!("@cortexkit/plugin-linear");
    manifest["body"]["connector"]["auth"]["oauth_profile"] = json!("linear");
    manifest["body"]["connector"]["actions"]["writes"] = json!(3);
    manifest["body"]["capability"]["tag"] = json!("plugin:cortexkit.linear/v1");
    manifest["files"][0]["bytes"] = json!(connector.len());
    manifest["files"][0]["sha256"] = json!(sha256_hex(connector));
    manifest["files"][1]["bytes"] = json!(GUIDE.len());
    manifest["files"][1]["sha256"] = json!(sha256_hex(GUIDE));
    manifest
}

fn plan_params(manifest: &[u8]) -> Value {
    let mut params = json_text(CHECK_SAMPLE)[0]["requests"][1]["params"].clone();
    let package = &mut params["packages"][0];
    package["name"] = json!("@cortexkit/plugin-linear");
    package["kind"] = json!("plugin");
    package["manifest_sha256"] = json!(sha256_hex(manifest));
    params
}

pub(super) fn chunk(bytes: &[u8], offset: usize, length: usize) -> Value {
    let end = bytes.len().min(offset + length);
    json!({"bytes": STANDARD.encode(&bytes[offset..end]), "offset": offset, "total": bytes.len()})
}

struct EmptyFleet;

impl picks::Fleet for EmptyFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[]}))
    }
}

async fn check_without_fleet(
    method: &str,
    params: &Value,
    peer: &impl blobs::CatalogPeer,
) -> Value {
    let store = crate::test_support::open_memory_store("catalog-consumer-check");
    dispatch(method, params, peer, &store, &EmptyFleet).await
}

// Models the decoded catalog replies; tests/fixtures/catalog-member-v1 pins
// Entorhinal's wire shapes and the default range for catalog.read_member.
struct MemberPeer<'a> {
    manifest: &'a [u8],
    connector: &'a [u8],
    expected_archive: &'a str,
    requested: Mutex<Vec<(&'static str, Value)>>,
}

impl blobs::CatalogPeer for MemberPeer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        let (bytes, offset, length) = match method {
            "catalog.read_blob" => {
                assert_eq!(params.as_object().unwrap().len(), 3);
                assert_eq!(params["sha256"], sha256_hex(self.manifest));
                (
                    self.manifest,
                    params["offset"].as_u64().unwrap() as usize,
                    params["length"].as_u64().unwrap() as usize,
                )
            }
            "catalog.read_member" => {
                assert_eq!(params["archive_sha256"], self.expected_archive);
                let bytes = match params["path"].as_str().unwrap() {
                    "connector.json" => self.connector,
                    "GUIDE.md" => GUIDE,
                    path => panic!("unexpected path: {path}"),
                };
                (
                    bytes,
                    params["offset"].as_u64().unwrap_or(0) as usize,
                    params["length"].as_u64().unwrap_or(1024 * 1024) as usize,
                )
            }
            method => panic!("unexpected method: {method}"),
        };
        self.requested.lock().unwrap().push((method, params));
        Ok(chunk(bytes, offset, length))
    }
}

#[tokio::test]
async fn signed_linear_card_matches_exact_text() {
    let connector = linear("cortexkit__linear");
    let mut manifest = serde_json::to_vec(&signed_manifest(connector.as_bytes())).unwrap();
    // Two chunks exercise offset advancement while preserving the same JSON document.
    manifest.resize(70 * 1024, b' ');
    let params = plan_params(&manifest);
    let peer = MemberPeer {
        manifest: &manifest,
        connector: connector.as_bytes(),
        expected_archive: params["packages"][0]["archive_sha256"].as_str().unwrap(),
        requested: Mutex::default(),
    };
    let response = check_without_fleet(CHECK, &params, &peer).await;
    assert_eq!(
        response,
        json!({"result":{"ok":true,"card_section":LINEAR_CARD,"needs":[{"provider":"linear"}]}})
    );
    let requests = peer.requested.into_inner().unwrap();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].0, "catalog.read_blob");
    assert_eq!(requests[0].1["offset"], 0);
    assert_eq!(requests[1].0, "catalog.read_blob");
    assert_eq!(requests[1].1["offset"], 65_536);
    assert_eq!(requests[2].0, "catalog.read_member");
    assert_eq!(requests[2].1["path"], "connector.json");
    assert_eq!(requests[3].0, "catalog.read_member");
    assert_eq!(requests[3].1["path"], "GUIDE.md");
}

#[tokio::test]
async fn plugin_check_refuses_writes_without_write_enabling_keys() {
    let mut connector: Value = serde_json::from_str(&linear("cortexkit__linear")).unwrap();
    connector["resource_filters"]["write_enabling"] = json!([]);
    let connector = serde_json::to_vec(&connector).unwrap();
    let manifest = serde_json::to_vec(&signed_manifest(&connector)).unwrap();
    let params = plan_params(&manifest);
    let peer = MemberPeer {
        manifest: &manifest,
        connector: &connector,
        expected_archive: params["packages"][0]["archive_sha256"].as_str().unwrap(),
        requested: Mutex::default(),
    };

    let reply = check_without_fleet(CHECK, &params, &peer).await;
    assert_eq!(reply["result"]["ok"], false, "{reply}");
    let refusals = reply["result"]["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 1, "{reply}");
    assert_eq!(refusals[0]["package"], "@cortexkit/plugin-linear");
    assert!(
        refusals[0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("plugin_writes_unscoped: "),
        "{reply}"
    );
}

#[tokio::test]
async fn plugin_check_reply_fixtures_match_bytes() {
    let sentry = with_plugin_fields(
        &include_str!("../../../../catalog/sentry.jsonc")
            .replace("\"key\": \"sentry\"", "\"key\": \"cortexkit__sentry\""),
    )
    .to_string();
    let linear = linear("cortexkit__linear");
    let mut api_key = with_plugin_fields(
        &include_str!("../../../../catalog/exa.jsonc")
            .replace("\"key\": \"exa\"", "\"key\": \"cortexkit__api_key\""),
    );
    // Exa has no writes, so it needs no write-enabling key. The shared helper
    // adds Linear's placeholder; clear it to match the real connector file.
    api_key["resource_filters"]["write_enabling"] = json!([]);
    let api_key = api_key.to_string();
    let mcp = mcp_connector("cortexkit__mcp", "https://Mcp.example.com/team-a").to_string();
    let vectors = json_text(include_str!(
        "../../tests/fixtures/catalog-install-target-v1/connect-ref-resource.json"
    ));
    let review = json_text(vectors[0]["response_bytes"].as_str().unwrap());
    let mut mcp_need = review["result"]["needs"][0].as_object().unwrap().clone();
    mcp_need.remove("connect_ref");
    mcp_need.remove("consumer");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/catalog-consumer-plexus-check");
    let regenerate = std::env::var("PLEXUS_REGENERATE_PLUGIN_CHECK_REPLIES").as_deref() == Ok("1");
    for (name, source, auth, counts, needs) in [
        (
            "linear",
            &linear,
            json!({"method":"oauth","oauth_profile":"linear"}),
            Some((2, 3)),
            Some(json!([{"provider":"linear"}])),
        ),
        (
            "sentry",
            &sentry,
            json!({"method":"api_key","key_provider":"sentry-cloud"}),
            Some((3, 3)),
            Some(json!([{"provider":"sentry-cloud"}])),
        ),
        (
            "mcp",
            &mcp,
            json!({"method":"oauth","oauth_profile":"mcp"}),
            None,
            Some(json!([mcp_need])),
        ),
        (
            "api-key",
            &api_key,
            json!({"method":"api_key","key_provider":"exa"}),
            Some((2, 0)),
            Some(json!([{"provider":"exa"}])),
        ),
    ] {
        let package = format!("@cortexkit/plugin-{name}");
        let mut signed = signed_manifest(source.as_bytes());
        signed["name"] = json!(package);
        signed["body"]["connector"]["auth"] = auth;
        let body = signed["body"]["connector"].as_object_mut().unwrap();
        if let Some((reads, writes)) = counts {
            body.insert("actions".into(), json!({"reads":reads,"writes":writes}));
        } else {
            body.remove("actions");
            body.insert("tools".into(), json!("from_server"));
        }
        let tag_name = name.replace('-', "_");
        signed["body"]["capability"]["tag"] = json!(format!("plugin:cortexkit.{tag_name}/v1"));
        let manifest = serde_json::to_vec(&signed).unwrap();
        let mut params = plan_params(&manifest);
        params["packages"][0]["name"] = json!(package);
        let peer = MemberPeer {
            manifest: &manifest,
            connector: source.as_bytes(),
            expected_archive: params["packages"][0]["archive_sha256"].as_str().unwrap(),
            requested: Mutex::default(),
        };
        let response = check_without_fleet(CHECK, &params, &peer).await;
        assert_eq!(response["result"]["ok"], true, "{name}: {response}");
        assert_eq!(response["result"].get("needs"), needs.as_ref(), "{name}");
        let bytes = serde_json::to_string(&response).unwrap();
        let path = dir.join(format!("plugin-check-{name}.json"));
        if regenerate {
            std::fs::write(path, &bytes).unwrap();
        } else {
            assert_eq!(bytes, std::fs::read_to_string(path).unwrap(), "{name}");
        }
    }
}

#[tokio::test]
async fn plugin_check_ignores_optional_agent_id() {
    let vectors = json_text(include_str!(
        "../../tests/fixtures/catalog-consumer-v1.1/check-agent.json"
    ));
    let connector = linear("cortexkit__linear");
    let manifest = serde_json::to_vec(&signed_manifest(connector.as_bytes())).unwrap();
    let params = plan_params(&manifest);
    let peer = MemberPeer {
        manifest: &manifest,
        connector: connector.as_bytes(),
        expected_archive: params["packages"][0]["archive_sha256"].as_str().unwrap(),
        requested: Mutex::default(),
    };
    let baseline = check_without_fleet(CHECK, &params, &peer).await;
    let mut with_agent = params.clone();
    with_agent["agent_id"] = vectors[0]["requests"][0]["params"]["agent_id"].clone();
    assert!(with_agent["agent_id"].is_string());
    assert_eq!(
        check_without_fleet(CHECK, &with_agent, &peer).await,
        baseline
    );
    assert_eq!(baseline["result"]["ok"], true);
    // Unknown params do not affect prefetch either.
    let prefetch = json_text(include_str!(
        "../../tests/fixtures/catalog-consumer-v1.1/prefetch-agent.json"
    ));
    let prefetch_params = &prefetch[0]["requests"][0]["params"];
    assert!(prefetch_params["agent_id"].is_string());
    assert_eq!(
        check_without_fleet(PREFETCH, prefetch_params, &peer).await,
        json!({"result":{"ready":true}})
    );
}

#[tokio::test]
async fn skills_and_flows_only_never_fetch_members() {
    let vectors = json_text(PLUGINS);
    let mut manifest = json_text(vectors["cases"][3]["manifest_text"].as_str().unwrap());
    manifest["name"] = json!("@cortexkit/plugin-linear");
    let manifest = serde_json::to_vec(&manifest).unwrap();
    let params = plan_params(&manifest);
    let response = check_without_fleet(CHECK, &params, &|method: &'static str, params: Value| {
        assert_eq!(method, "catalog.read_blob");
        assert_eq!(params["sha256"], sha256_hex(&manifest));
        Ok(chunk(&manifest, 0, manifest.len()))
    })
    .await;
    assert_eq!(
        response.to_string(),
        r#"{"result":{"card_section":"Adds no service connection.","ok":true}}"#
    );
}

#[test]
fn connector_key_derivation_keeps_hyphens_distinct_from_the_joiner() {
    assert_eq!(
        connector_key("@cortexkit/plugin-notion").as_deref(),
        Some("cortexkit__notion")
    );
    assert_eq!(
        connector_key("@my-org/plugin-linear-issues").as_deref(),
        Some("my_org__linear_issues")
    );
    for name in [
        "@my_org/plugin-notion",
        "@my--org/plugin-notion",
        "@my-org/skill-notion",
    ] {
        assert_eq!(connector_key(name), None);
    }
}

#[test]
fn real_manifest_checks_refuse_key_auth_and_count_disagreement() {
    let store = crate::test_support::open_memory_store("plugin-key-conflicts");
    for source in [NOTION, &linear("cortexkit__linear")] {
        store
            .upsert_manifest("system", &parse_catalog_manifest(source).unwrap())
            .unwrap();
    }
    let valid = linear("cortexkit__linear");
    let signed = signed_manifest(valid.as_bytes());
    let (oauth, actions) = ("/body/connector/auth", "/body/connector/actions");
    let mut invalid_oauth_profile = signed.clone();
    invalid_oauth_profile.pointer_mut(oauth).unwrap()["oauth_profile"] = json!("another-profile");
    let mut invalid_auth_method = signed.clone();
    *invalid_auth_method.pointer_mut(oauth).unwrap() =
        json!({"method":"api_key", "key_provider":"linear"});
    let mut invalid_count = signed.clone();
    invalid_count.pointer_mut(actions).unwrap()["reads"] = json!(3);
    let mut invalid_writes = signed.clone();
    invalid_writes.pointer_mut(actions).unwrap()["writes"] = json!(2);
    for (source, document, check_store, expected) in [
        (linear("different"), &signed, true, "connector_key_mismatch"),
        (NOTION.into(), &signed, true, "connector_key_taken"),
        (valid.clone(), &signed, true, "connector_key_taken"),
        (
            valid.clone(),
            &invalid_oauth_profile,
            false,
            "connector_auth_mismatch",
        ),
        (
            valid.clone(),
            &invalid_auth_method,
            false,
            "connector_auth_mismatch",
        ),
        (
            valid.clone(),
            &invalid_count,
            false,
            "connector_action_counts_mismatch",
        ),
        (
            valid,
            &invalid_writes,
            false,
            "connector_action_counts_mismatch",
        ),
    ] {
        let body = body::parse(document).unwrap().unwrap();
        let error = review_connector(
            "@cortexkit/plugin-linear",
            &body,
            source.as_bytes(),
            |key| {
                if check_store {
                    key_is_loaded(&store, "@cortexkit/plugin-linear", key)
                } else {
                    Ok(false)
                }
            },
        )
        .expect_err(expected);
        assert_eq!(error.code, expected, "{error:?}");
    }
}

#[test]
fn card_orders_reads_before_changes_and_labels_only_declared_risks() {
    let mut manifest = parse_catalog_manifest(&linear("cortexkit__linear"))
        .unwrap()
        .manifest;
    manifest.actions_baseline.rotate_right(1);
    manifest.actions_baseline[0].risk = Risk::Destructive;
    manifest.defaults.ask_first_risk = vec![Risk::Destructive];
    let card = render_card(&manifest).unwrap();
    assert_eq!(
        card.lines().skip(3).collect::<Vec<_>>(),
        [
            "- search_issues (read)",
            "- get_issue (read)",
            "- update_issue_status (destructive; asks first)",
            "- create_issue (write)",
            "- comment_issue (write)",
            "Reads 2 · Changes 3",
        ]
    );
}

#[test]
fn plugin_uses_boot_manifest_validation() {
    let valid = LINEAR.replace("\"key\": \"linear\"", "\"key\": \"cortexkit__linear\"");
    let signed = signed_manifest(valid.as_bytes());
    let body = body::parse(&signed).unwrap().unwrap();
    for (source, reason) in [
        (
            valid.replace("\"availability\"", "\"unknown_field\""),
            "unknown_field",
        ),
        (valid.replace("mcp_remote", "mcp_stdio"), "mcp_stdio"),
        (
            valid.replace(
                "\"profile_digest\": \"\"",
                "\"token_endpoint\": \"https://example.invalid\"",
            ),
            "token_endpoint",
        ),
    ] {
        let refused =
            review_connector("@cortexkit/plugin-linear", &body, source.as_bytes(), |_| {
                Ok(false)
            })
            .unwrap_err();
        assert_eq!(refused.code, "connector_manifest_invalid");
        assert!(refused.detail.contains(reason), "{refused:?}");
    }
}

#[tokio::test]
async fn digest_mismatch_never_renders_a_section() {
    let valid = linear("cortexkit__linear");
    let manifest = serde_json::to_vec(&signed_manifest(valid.as_bytes())).unwrap();
    let params = plan_params(&manifest);
    for corrupt in ["ck.json", "connector.json", "GUIDE.md"] {
        let response =
            check_without_fleet(CHECK, &params, &|method: &'static str, params: Value| {
                let (file, mut bytes) = match method {
                    "catalog.read_blob" => ("ck.json", manifest.clone()),
                    "catalog.read_member"
                        if params["path"] == "connector.json" && corrupt != "ck.json" =>
                    {
                        ("connector.json", valid.as_bytes().to_vec())
                    }
                    "catalog.read_member"
                        if params["path"] == "GUIDE.md" && corrupt == "GUIDE.md" =>
                    {
                        ("GUIDE.md", GUIDE.to_vec())
                    }
                    _ => panic!("reads must stop at a failed digest"),
                };
                if file == corrupt {
                    bytes[0] ^= 1;
                }
                Ok(chunk(&bytes, 0, bytes.len()))
            })
            .await;
        let expected = json!({"result":{"ok":false,"refusals":[{
            "package":"@cortexkit/plugin-linear",
            "reason":"sha_mismatch: catalog file does not match its signed SHA-256 digest"
        }]}});
        assert_eq!(response, expected);
        // The published refusal envelope has only package and reason per entry.
        let sample = json_text(CHECK_SAMPLE);
        assert_eq!(
            response["result"]["refusals"][0]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            sample[0]["refusal_reply"]["refusals"][0]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn published_blob_bytes_fit_the_request_and_reply_contract() {
    let records = json_text(BLOB_RECORDS);
    let records = records.as_array().unwrap();
    let first = json_text(records[0]["request_bytes"].as_str().unwrap());
    let mut bytes = Vec::new();
    for sample in &records[..4] {
        let request = json_text(sample["request_bytes"].as_str().unwrap());
        let result =
            crate::connector_home::role_reply(json_text(sample["reply_bytes"].as_str().unwrap()))
                .unwrap();
        assert_eq!(request["method"], "catalog.read_blob");
        assert_eq!(request["params"]["sha256"], first["params"]["sha256"]);
        assert_eq!(result["offset"], request["params"]["offset"]);
        assert_eq!(result["offset"], bytes.len());
        bytes.extend(STANDARD.decode(result["bytes"].as_str().unwrap()).unwrap());
    }
    let params = plan_params(&bytes);
    assert_eq!(
        params["packages"][0]["manifest_sha256"],
        first["params"]["sha256"]
    );
    let package: Package = serde_json::from_value(params["packages"][0].clone()).unwrap();
    let read = blobs::manifest(&package, &|method: &'static str, params: Value| {
        assert_eq!(method, first["method"]);
        assert_eq!(params["sha256"], first["params"]["sha256"]);
        let offset = params["offset"].as_u64().unwrap() as usize;
        let length = params["length"].as_u64().unwrap() as usize;
        Ok(chunk(&bytes, offset, length))
    })
    .await
    .unwrap();
    assert_eq!(read, b"catalog package bytes");
}

fn reserved(module: &str) -> Principal {
    Principal::Reserved {
        module_id: module.into(),
    }
}

fn service() -> RouteTarget {
    RouteTarget::InternalService {
        module_id: "plexus".into(),
        service_id: "catalog-consumer".into(),
    }
}

struct Wire {
    state: Arc<ModuleState>,
    bindings: Arc<RouteBindings>,
}

impl Wire {
    fn new() -> Self {
        Self {
            state: Arc::new(ModuleState {
                health: Arc::new(HealthState::new()),
                runtime: runtime_for_test(Arc::new(crate::test_support::open_memory_store(
                    "plugin-wire",
                ))),
            }),
            bindings: Arc::new(RouteBindings::new()),
        }
    }

    async fn bind(
        &self,
        principal: Principal,
        target: RouteTarget,
        scope: Option<ScopeStamp>,
    ) -> (FrameType, Value) {
        let body = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: 42,
            epoch: 5,
            target,
            identity: BindIdentity::new("catalog-test", "module"),
            principal: Some(principal),
            scope,
            call_mode: Some(CallMode::Classic),
            role_versions: None,
            consumer_capabilities: None,
            admission_facts: None,
        })
        .unwrap();
        self.request(0, 0, body).await
    }

    async fn request(&self, channel: u16, epoch: u32, body: Value) -> (FrameType, Value) {
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (writer, mut reader) = mpsc::channel(2);
        assert!(handle_frame(frame, &writer, &self.state, &self.bindings)
            .await
            .unwrap());
        let frame = crate::bounded::recv_within(
            reader.recv(),
            Duration::from_secs(5),
            "plugin wire response",
        )
        .await;
        (
            frame.header.ty,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }
}

#[tokio::test]
async fn only_exact_unscoped_entorhinal_can_bind_the_catalog_service() {
    let caller = reserved("entorhinal");
    let scoped = ScopeStamp::new(caller.clone(), "agent:example", 1, ScopeKind::Head);
    let tool = RouteTarget::ToolProvider {
        module_id: "plexus".into(),
    };
    let management = RouteTarget::ManagementSurface {
        module_id: "plexus".into(),
    };
    for (principal, target, scope) in [
        (reserved("entorhinal-x"), service(), None),
        (reserved("entorhinalx"), service(), None),
        (reserved("prefrontal"), service(), None),
        (Principal::Direct, service(), None),
        (caller.clone(), service(), Some(scoped)),
        (caller.clone(), tool, None),
        (caller, management, None),
    ] {
        let wire = Wire::new();
        let (kind, body) = wire.bind(principal, target, scope).await;
        assert_eq!(kind, FrameType::Error, "{body}");
        assert_eq!(body["code"], "principal_denied");
        assert!(wire.bindings.binding(42, 5).unwrap().is_none());
    }
}

#[tokio::test]
async fn catalog_service_never_dispatches_tool_or_admin_operations() {
    let wire = Wire::new();
    let (kind, reply) = wire.bind(reserved("entorhinal"), service(), None).await;
    assert_eq!(kind, FrameType::Response, "{reply}");
    for request in [
        json!({"name":"catalog","arguments":{"op":"apps"}}),
        json!({"method":"grants.would_ask","params":{}}),
        json!({"method":crate::manifest::ADMIN_GRANT_OP,"params":{}}),
        json!({"method":"catalog_consumer.check_elsewhere","params":{}}),
    ] {
        let (_, reply) = wire.request(42, 5, request).await;
        assert_eq!(reply["error"]["code"], "unknown_method", "{reply}");
    }
    let prefetch = json_text(PREFETCH_SAMPLE);
    let request = &prefetch[0]["requests"][0];
    let (_, reply) = wire
        .request(
            42,
            5,
            json!({"method":request["method"],"params":request["params"]}),
        )
        .await;
    assert_eq!(reply["result"], prefetch[0]["accepted_reply"]);
    let check = json_text(CHECK_SAMPLE);
    let request = &check[0]["requests"][0];
    let (_, reply) = wire
        .request(
            42,
            5,
            json!({"method":request["method"],"params":request["params"]}),
        )
        .await;
    assert_eq!(
        reply["result"],
        json!({"ok":true,"card_section":""}),
        "ignore other package kinds"
    );
    let (_, reply) = wire
        .request(
            42,
            5,
            json!({"method":"catalog_consumer.check","params":plan_params(b"test input")}),
        )
        .await;
    assert_eq!(
        reply,
        json!({"result":{"ok":false,"refusals":[{
            "package":"@cortexkit/plugin-linear",
            "reason":"catalog_read_failed: Entorhinal route unavailable"
        }]}})
    );
}

#[tokio::test]
async fn bound_non_entorhinal_caller_cannot_call_catalog_methods() {
    let wire = Wire::new();
    let (kind, body) = wire
        .bind(
            Principal::Direct,
            RouteTarget::ManagementSurface {
                module_id: "plexus".into(),
            },
            None,
        )
        .await;
    assert_eq!(kind, FrameType::Response, "{body}");
    for method in ["catalog_consumer.check", "catalog_consumer.prefetch"] {
        let (_, reply) = wire
            .request(42, 5, json!({"method":method,"params":{}}))
            .await;
        assert_eq!(reply["error"]["code"], "unknown_method", "{reply}");
    }
}
