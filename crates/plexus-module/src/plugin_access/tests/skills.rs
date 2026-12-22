use super::*;
use crate::catalog_consumer::{
    activation::{apply_pins_for_test, reconcile_skills_for_test},
    tests::signed_folder::SignedFolder,
};
use crate::plugin_skills;
use std::sync::atomic::{AtomicUsize, Ordering};

const ONE: &str = "@example/plugin-alpha";
const TWO: &str = "@example/plugin-beta";
const GUIDE: &str = "skills/guide/SKILL.md";
const SHARED: &str = "skills/shared/SKILL.md";
const UNCACHED: &str = "skills/shared/references/about.txt";
const TAMPERED: &str = "skills/shared/tampered.txt";
const OUTAGE: &str = "skills/shared/outage.txt";

fn package(name: &str, title: &str, version: &str) -> SignedFolder {
    let server = SignedFolder::server(
        &json!("https://example.test/mcp"),
        json!({"method":"none"}),
        json!({"search":{"risk":"read"}}),
    );
    let folder = SignedFolder::plugin(name, version, title, Some(server), |_| {});
    let mut members = folder.members;
    let ck = serde_json::from_slice(&members.remove("ck.json").unwrap()).unwrap();
    members.insert(SHARED.into(), b"---\nname: shared\ndescription: >-\n  Search the example\n  workspace.\ntitle: Workspace search\n---\n\nExample instructions.\n".to_vec());
    if name == ONE {
        members.extend([
            (
                "skills/broken/SKILL.md".into(),
                b"---\nname: broken\ndescription: [not, a, string]\n---\n".to_vec(),
            ),
            (
                "skills/broken/secret.txt".into(),
                b"Outside the selected skill".to_vec(),
            ),
            (UNCACHED.into(), b"Sample reference.\n".to_vec()),
            (TAMPERED.into(), b"pinned".to_vec()),
            (OUTAGE.into(), b"pinned".to_vec()),
            ("skills/shared/binary.txt".into(), vec![0xff]),
            (
                "skills/shared/large.txt".into(),
                vec![b'x'; 1024 * 1024 + 1],
            ),
        ]);
    }
    SignedFolder::assemble(ck, members)
}

fn read_package(
    folders: &[SignedFolder],
    method: &str,
    params: &Value,
) -> Result<Value, catalog_consumer::Refusal> {
    let folder = folders
        .iter()
        .find(|folder| match method {
            "catalog.read_blob" => folder.pin["manifest_sha256"] == params["sha256"],
            "catalog.read_member" => folder.pin["archive_sha256"] == params["archive_sha256"],
            _ => panic!("unexpected catalog method {method}"),
        })
        .unwrap();
    folder.read(method, params)
}

struct Rig {
    state: Arc<ModuleState>,
    prefrontal: Arc<RouteBindings>,
    direct: Arc<RouteBindings>,
    notices: Notices,
    reads: Arc<AtomicUsize>,
}

impl Rig {
    async fn new() -> Self {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let store = Arc::new(test_support::open_memory_store("plugin-skills"));
        let folders = [
            package(ONE, "Alpha", "1.0.0"),
            package(TWO, "Beta", "1.0.0"),
        ];
        let indexed_guide = AtomicUsize::new(0);
        apply_pins_for_test(
            &store,
            &|method: &'static str, params: Value| {
                if params["path"] == GUIDE {
                    indexed_guide.fetch_add(1, Ordering::Relaxed);
                }
                assert_ne!(
                    params["path"], UNCACHED,
                    "activation must not download reference files"
                );
                read_package(&folders, method, &params)
            },
            folders.iter().map(|folder| folder.pin.clone()).collect(),
        )
        .await;
        assert_eq!(
            indexed_guide.into_inner(),
            2,
            "read each verified guide only once at activation"
        );
        let mut runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::new(MockTransport::default()),
        );
        runtime.plugin_access_fleet = Some(FixtureFleet::listing(fleet()));
        let notices = Notices::default();
        let deliver = notices.clone();
        assert!(runtime
            .catalog_plugin_wakes
            .skills_sink
            .set(Arc::new(move |notices| {
                deliver
                    .lock()
                    .unwrap()
                    .extend(notices.into_iter().map(|(agent, body)| {
                        assert_eq!(agent, body["agent_id"]);
                        body
                    }));
            }))
            .is_ok());
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        runtime.plugin_skill_peer = Some(catalog_consumer::skills::FixturePeer(Box::new(
            move |method, params| {
                counted.fetch_add(1, Ordering::Relaxed);
                if params["path"] == OUTAGE {
                    return Err(catalog_consumer::Refusal {
                        code: "catalog_read_failed",
                        detail: "Entorhinal route unavailable".into(),
                    });
                }
                let mut chunk = read_package(&folders, method, &params)?;
                if params["path"] == TAMPERED {
                    // Keep the correct length so only a digest check catches the swap.
                    chunk["bytes"] = json!(STANDARD.encode(b"forged"));
                }
                Ok(chunk)
            },
        )));
        let state = Arc::new(ModuleState {
            health: Arc::new(health::HealthState::new()),
            runtime,
        });
        let prefrontal = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        Self {
            state,
            prefrontal,
            direct,
            notices,
            reads,
        }
    }

    async fn request(&self, method: &str, params: Value) -> Value {
        Call::on_wire(
            &self.state,
            &self.prefrontal,
            json!({"method":method,"params":params}),
        )
        .reply()
        .await
    }

    async fn list(&self) -> Value {
        self.request(plugin_skills::LIST, json!({"agent_id":A}))
            .await
    }

    async fn grant(&self, package: &str, title: &str) {
        let mut call = Call::on_wire(&self.state, &self.direct, request_for(GRANT, A, package));
        let prompt = call.prompt(GRANT, &format!("Let Ada use {title}")).await;
        call.answer(prompt, None);
        assert_eq!(call.reply().await["result"]["state"], "granted");
    }

    async fn revoke(&self, package: &str) {
        let call = Call::on_wire(
            &self.state,
            &self.prefrontal,
            request_for(REVOKE, A, package),
        );
        assert_eq!(call.reply().await["result"]["state"], "none");
    }
}

fn capture(case: &str, method: &str, params: Value, reply: Value) -> Value {
    json!({"case":case, "request":{"method":method,"params":params},"reply":reply})
}

fn pin(name: &str, sample: Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-skills-v1")
        .join(name);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    if std::env::var_os("PLEXUS_REGENERATE_PLUGIN_SKILLS_FIXTURES").is_some() {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(bytes, std::fs::read_to_string(path).unwrap());
    }
}

#[tokio::test]
async fn records_bind_and_refused_caller() {
    let rig = Rig::new().await;
    let routes = Arc::new(RouteBindings::new());
    let bind = serde_json::to_value(ModuleControlRequest::RouteBind {
        route_channel: 17,
        epoch: 3,
        target: RouteTarget::ManagementSurface {
            module_id: DEFAULT_MODULE_ID.into(),
        },
        identity: BindIdentity::new("plugin-access-test", "session"),
        principal: Some(reserved("prefrontal")),
        scope: None,
        call_mode: Some(CallMode::Classic),
        role_versions: None,
        consumer_capabilities: None,
        admission_facts: None,
    })
    .unwrap();
    let response = bind_wire(&rig.state, &routes, serde_json::to_vec(&bind).unwrap()).await;
    assert_eq!(response.header.ty, FrameType::Response);
    let request = json!({"method":plugin_skills::LIST,"params":{"agent_id":A}});
    let reply = Call::on_wire(&rig.state, &routes, request.clone())
        .reply()
        .await;
    assert_eq!(reply["result"]["skills"], json!([]));
    pin(
        "bind.json",
        json!({"bind":bind,"request":request,"reply":reply}),
    );

    let reply = Call::on_wire(&rig.state, &rig.direct, request.clone())
        .reply()
        .await;
    assert_eq!(reply["error"]["code"], "plugin_access_service_required");
    pin(
        "refused-caller.json",
        json!({"principal":Principal::Direct,"request":request,"reply":reply}),
    );
}

#[tokio::test]
async fn lists_only_current_grants_without_fetching_files_and_wakes_on_changes() {
    let rig = Rig::new().await;
    let list_params = json!({"agent_id":A});
    let before = rig.list().await;
    assert_eq!(before["result"]["skills"], json!([]));
    for (package, title) in [(ONE, "Alpha"), (TWO, "Beta")] {
        rig.grant(package, title).await;
        assert_eq!(
            take(&rig.notices),
            [json!({"agent_id":A,"revision":rig.list().await["result"]["revision"]})]
        );
    }
    let listed = rig.list().await;
    let visible = listed["result"]["skills"].as_array().unwrap();
    assert_eq!(visible.len(), 4);
    let shared: Vec<_> = visible
        .iter()
        .filter(|row| row["name"] == "shared")
        .collect();
    assert_eq!(shared.len(), 2);
    assert_ne!(shared[0]["id"], shared[1]["id"]);
    assert_eq!(shared[0]["description"], "Search the example workspace.");
    assert_eq!(shared[0]["title"], "Workspace search");
    let guides: Vec<_> = visible.iter().filter(|row| row["guide"] == true).collect();
    assert_eq!(guides.len(), 2);
    assert_eq!(guides[0]["name"], "guide");
    assert!(guides[0].get("title").is_none());
    assert_eq!(
        listed["result"]["unavailable_sources"],
        json!([{"kind":"plugin_package","package":ONE,"reason_code":"skill_metadata_invalid"}])
    );
    assert_ne!(listed["result"]["revision"], before["result"]["revision"]);
    assert_eq!(listed, rig.list().await);
    let denied = Call::on_wire(
        &rig.state,
        &rig.direct,
        json!({"method":plugin_skills::LIST,"params":list_params}),
    )
    .reply()
    .await;
    assert_eq!(denied["error"]["code"], "plugin_access_service_required");
    rig.revoke(ONE).await;
    let remaining = rig.list().await;
    assert_eq!(remaining["result"]["skills"], json!([guides[1], shared[1]]));
    assert_eq!(remaining["result"]["unavailable_sources"], json!([]));
    let notices = take(&rig.notices);
    assert_eq!(
        notices,
        [json!({"agent_id":A,"revision":remaining["result"]["revision"]})]
    );
    assert_eq!(rig.reads.load(Ordering::Relaxed), 0);
    pin(
        "inventory.json",
        json!({"calls":[
        capture("before_grant", plugin_skills::LIST, list_params.clone(), before),
        capture("listed", plugin_skills::LIST, list_params.clone(), listed),
        capture("after_revoke", plugin_skills::LIST, list_params, remaining)
    ],"notice":{"subject":"plexus.plugin_skills_changed.v1","body":notices[0]}}),
    );
}

#[tokio::test]
async fn reads_only_pinned_text_at_the_current_revision() {
    let rig = Rig::new().await;
    rig.grant(ONE, "Alpha").await;
    let listed = rig.list().await;
    let listed = &listed["result"];
    let shared = listed["skills"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "shared")
        .unwrap();
    let read = json!({"agent_id":A,"id":shared["id"],"revision":listed["revision"]});

    let mut samples = Vec::new();
    let main = rig.request(plugin_skills::READ, read.clone()).await;
    let body = &main["result"];
    assert_eq!(body["text"], "---\nname: shared\ndescription: >-\n  Search the example\n  workspace.\ntitle: Workspace search\n---\n\nExample instructions.\n");
    assert_eq!(body["size"], body["text"].as_str().unwrap().len());
    assert_eq!(body["source"], shared["source"]);
    assert_eq!(
        body["digest"],
        plexus_core::jcs::sha256_hex(body["text"].as_str().unwrap().as_bytes())
    );
    samples.push(capture(
        "default_path",
        plugin_skills::READ,
        read.clone(),
        main,
    ));

    let mut reference = read.clone();
    reference["path"] = json!("references/about.txt");
    let reply = rig.request(plugin_skills::READ, reference.clone()).await;
    assert_eq!(reply["result"]["text"], "Sample reference.\n");
    samples.push(capture(
        "pinned_reference",
        plugin_skills::READ,
        reference,
        reply,
    ));

    for (case, path, code) in [
        (
            "traversal",
            "../broken/secret.txt",
            "skill_file_unsupported",
        ),
        ("unlisted", "missing.txt", "skill_file_unsupported"),
        ("binary", "binary.txt", "skill_file_unsupported"),
        ("too_large", "large.txt", "skill_file_unsupported"),
        ("digest_mismatch", "tampered.txt", "skill_file_unverified"),
        ("source_outage", "outage.txt", "skill_source_unavailable"),
    ] {
        let mut params = read.clone();
        params["path"] = json!(path);
        let reply = rig.request(plugin_skills::READ, params.clone()).await;
        assert_eq!(reply["error"]["code"], code, "{case}");
        assert!(reply.get("result").is_none());
        samples.push(capture(case, plugin_skills::READ, params, reply));
    }
    rig.grant(TWO, "Beta").await;
    let stale = rig.request(plugin_skills::READ, read.clone()).await;
    assert_eq!(stale["error"]["code"], "skill_inventory_stale");
    samples.push(capture(
        "stale_revision",
        plugin_skills::READ,
        read.clone(),
        stale,
    ));
    rig.revoke(ONE).await;
    let revoked = rig.request(plugin_skills::READ, read.clone()).await;
    assert_eq!(revoked["error"]["code"], "skill_not_available");
    samples.push(capture("revoked_grant", plugin_skills::READ, read, revoked));
    assert_eq!(
        rig.reads.load(Ordering::Relaxed),
        5,
        "traversal, unlisted, oversized, stale and revoked reads must not reach the peer"
    );
    pin("read.json", json!(samples));
}

#[tokio::test]
async fn retained_grants_wake_on_update_and_uninstall_without_changing_skill_identity() {
    let rig = Rig::new().await;
    rig.grant(ONE, "Alpha").await;
    take(&rig.notices);
    let before = rig.list().await;
    let updated = package(ONE, "Alpha", "1.1.0");
    reconcile_skills_for_test(&rig.state, vec![updated.pin.clone()], |method, params| {
        updated.read(method, &params)
    })
    .await;
    let after = rig.list().await;
    assert_eq!(
        before["result"]["skills"], after["result"]["skills"],
        "unchanged paths and metadata keep their identities across versions"
    );
    assert_ne!(before["result"]["revision"], after["result"]["revision"]);
    assert_eq!(
        take(&rig.notices),
        [json!({"agent_id":A,"revision":after["result"]["revision"]})]
    );

    reconcile_skills_for_test(&rig.state, vec![], |_, _| {
        panic!("no archive reads for removal")
    })
    .await;
    let removed = rig.list().await;
    assert_eq!(removed["result"]["skills"], json!([]));
    assert_eq!(
        take(&rig.notices),
        [json!({"agent_id":A,"revision":removed["result"]["revision"]})]
    );
}
