use super::*;
use plexus_core::{CatalogActionInput, GrantInput, MockResponse};

struct Fixture {
    cards: Option<Arc<plexus_core::ConsentCards>>,
    store: Arc<PlexusStore>,
    transport: Arc<MockTransport>,
    path: Scratch,
}

impl Fixture {
    fn new() -> Self {
        let path = Scratch::database("code-search-wire");
        let store = Arc::new(
            plexus_core::test_scratch::open_store(&StorageDescriptor {
                module_id: "plexus".into(),
                storage_namespace: "code-search-wire".into(),
                isolation: cortexkit_store_types::Isolation::Module,
                backend: cortexkit_store_types::StorageBackend::Sqlite {
                    path: path.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let source =
            subc_jsonc::jsonc_to_json(include_str!("../../../catalog/grep_app.jsonc")).unwrap();
        store
            .upsert_manifest(
                plexus_core::storage::CATALOG_PRINCIPAL,
                &plexus_core::ingest_value(serde_json::from_str(&source).unwrap()).unwrap(),
            )
            .unwrap();
        store
            .insert_connection(
                "direct",
                "grep",
                "grep_app",
                "pending",
                &json!({"required":[],"optional":[],"write_enabling":[]}),
            )
            .unwrap();
        let ticket = store
            .create_binding_ticket_with_role("direct", "grep", "none", b"")
            .unwrap();
        store
            .connect_with_ticket("direct", &ticket.ticket_id)
            .unwrap()
            .unwrap();
        let schema = json!({"type":"object"});
        store
            .upsert_catalog_action(&CatalogActionInput {
                principal: "direct".into(),
                connection_id: "grep".into(),
                name: "searchGitHub".into(),
                title: None,
                schema: schema.clone(),
                schema_hash: plexus_core::jcs_sha256(&schema).unwrap(),
                risk: "read".into(),
                severity: "S1".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        for caller in ["direct", "reserved:basal"] {
            store
                .insert_grant(&GrantInput {
                    principal: "direct".into(),
                    connection_id: "grep".into(),
                    grant_id: caller.into(),
                    grantee_principal: caller.into(),
                    risk_ceiling: "read".into(),
                    action_selectors: vec!["searchGitHub".into()],
                    authority_kind: "invoke".into(),
                    expires_at: None,
                })
                .unwrap();
        }
        let data = include_str!("../../plexus-core/tests/fixtures/grep_app/search.sse")
            .lines()
            .find_map(|l| l.strip_prefix("data: "))
            .unwrap();
        let transport = Arc::new(MockTransport::default());
        transport.set_response(MockResponse::Success(
            serde_json::from_str::<Value>(data).unwrap()["result"].clone(),
        ));
        Self {
            cards: None,
            store,
            transport,
            path,
        }
    }

    fn runtime(&self) -> ModuleRuntime {
        let mut runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
            self.store.clone(),
            Arc::new(StubCredentialSource::default()),
            self.transport.clone(),
        );
        if let Some(cards) = &self.cards {
            runtime.engine = runtime.engine.with_consent_cards(cards.clone());
        }
        runtime
    }

    /// The reply to a request, which need not be a tool call.
    async fn send(
        &self,
        runtime: ModuleRuntime,
        principal: Principal,
        scope: Option<subc_protocol::scope::ScopeStamp>,
        body: Value,
    ) -> Value {
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            41,
            1,
            7,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (writer, mut responses) = mpsc::channel(1);
        handle_scoped_tool_request_for_test(frame, &writer, runtime, principal, scope)
            .await
            .unwrap();
        serde_json::from_slice(
            &recv_within(
                responses.recv(),
                crate::bounded::HANG_GUARD,
                "code search reply",
            )
            .await
            .body,
        )
        .unwrap()
    }

    async fn send_body(
        &self,
        runtime: ModuleRuntime,
        principal: Principal,
        scope: Option<subc_protocol::scope::ScopeStamp>,
        body: Value,
    ) -> Value {
        let reply = self.send(runtime, principal, scope, body).await;
        let result: cortexkit_role_tool_provider::result::ToolResult =
            serde_json::from_value(reply.clone()).unwrap();
        cortexkit_role_tool_provider::result::validate(&result).unwrap();
        assert!(reply.get("result").is_none());
        assert!(reply.get("error").is_none());
        reply
    }

    async fn call(
        &self,
        principal: Principal,
        scope: Option<subc_protocol::scope::ScopeStamp>,
        args: Value,
    ) -> Value {
        self.send_body(
            self.runtime(),
            principal,
            scope,
            json!({"name":manifest::CODE_SEARCH_TOOL,"arguments":args}),
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn facade_maps_arguments_and_emits_readable_and_structured_matches() {
    let f = Fixture::new();
    let reply = f.call(Principal::Direct,None,json!({"query":"pub fn with_capacity", "regex":true, "match_case":true,"whole_words":true,"repo":"rust-lang/rust","path":"library/","language":["Rust"]})).await;
    assert_eq!(reply["isError"], false, "{reply}");
    let structured = &reply["structuredContent"];
    assert!(reply.get("result").is_none());
    assert!(reply.get("error").is_none());
    assert_eq!(structured["matches"].as_array().unwrap().len(), 10);
    let text = reply["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("rust-lang/rust library/std/src/collections/hash/set.rs"));
    assert!(text.contains("169:     pub fn with_capacity"));
    assert!(text.len() <= plexus_core::code_search::reply::MAX_TEXT_BYTES);
    assert_eq!(
        f.transport.requests()[0].args,
        json!({"query":"pub fn with_capacity","useRegexp":true,"matchCase":true,"matchWholeWords":true,"repo":"rust-lang/rust","path":"library/","language":["Rust"]})
    );
    let invalid = f
        .call(Principal::Direct, None, json!({"query":"x","unknown":true}))
        .await;
    assert_eq!(invalid["errorCode"], "invalid_query");
    assert_eq!(f.transport.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn repo_filtered_zero_matches_explain_that_the_filter_may_be_too_narrow() {
    let f = Fixture::new();
    let data = include_str!("../../plexus-core/tests/fixtures/grep_app/empty.sse")
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    f.transport.set_response(MockResponse::Success(
        serde_json::from_str::<Value>(data).unwrap()["result"].clone(),
    ));

    let filtered = f
        .call(
            Principal::Direct,
            None,
            json!({"query":"func NewReader(", "repo":"golang/go"}),
        )
        .await;
    assert_eq!(filtered["isError"], false);
    assert_eq!(
        filtered["structuredContent"]["matches"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let text = filtered["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("A repository filter may match no indexed repository."));
    assert!(text.contains("Check the owner/name or retry without the filter."));
    assert!(text.contains("Zero matches do not prove the code does not exist."));

    let unfiltered = f
        .call(Principal::Direct, None, json!({"query":"func NewReader("}))
        .await;
    assert_eq!(unfiltered["isError"], false);
    assert!(!unfiltered["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("A repository filter may match no indexed repository."));
}

#[tokio::test(flavor = "multi_thread")]
async fn basal_flow_is_admitted_and_unscoped_basal_is_refused() {
    let f = Fixture::new();
    let basal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let unscoped = f.call(basal.clone(), None, json!({"query":"x"})).await;
    assert_eq!(unscoped["errorCode"], "flow_scope_required");
    assert!(f.transport.requests().is_empty());
    let scope = subc_protocol::scope::ScopeStamp::new(
        basal.clone(),
        "flow-search",
        1,
        subc_protocol::scope::ScopeKind::Worker,
    )
    .with_attributes(
        subc_protocol::scope::ScopeAttributes::new()
            .with_agent_id(Some("reader-agent".into()))
            .with_flow_id(Some("flow-search".into()))
            .with_delegates(true),
    )
    .with_owner_authorized(true);
    let reply = f
        .call(basal, Some(scope), json!({"query":"pub fn with_capacity"}))
        .await;
    assert_eq!(reply["isError"], false, "{reply}");
    assert_eq!(f.transport.requests().len(), 1);
    let db = rusqlite::Connection::open(f.path.path()).unwrap();
    let rows:i64 = db.query_row("SELECT count(*) FROM audit_journal WHERE gate='code_search' AND agent_id='reader-agent' AND scope_flow_id='flow-search'",[],|r| r.get(0)).unwrap();
    assert_eq!(rows, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permissions_revoke_refuses_flow_code_search_with_module_grant_absent() {
    use plexus_core::permissions::{module_row_id, revoke, RevokeOutcome, SearchCapability};

    let f = Fixture::new();
    let basal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let scope = subc_protocol::scope::ScopeStamp::new(
        basal.clone(),
        "flow-search",
        1,
        subc_protocol::scope::ScopeKind::Worker,
    )
    .with_attributes(
        subc_protocol::scope::ScopeAttributes::new().with_flow_id(Some("flow-search".into())),
    )
    .with_owner_authorized(true);
    let before = f
        .call(
            basal.clone(),
            Some(scope.clone()),
            json!({"query":"before revoke"}),
        )
        .await;
    assert_eq!(before["isError"], false, "{before}");
    let outcome = revoke(
        &f.store,
        "reserved:cingulate",
        &module_row_id("basal", SearchCapability::Code),
        plexus_core::storage::now_ms(),
    )
    .unwrap();
    let RevokeOutcome::Revoked(grants) = outcome else {
        panic!("module code search row must be revocable")
    };
    assert_eq!(grants.len(), 1);
    let refused = f
        .call(basal, Some(scope), json!({"query":"after revoke"}))
        .await;
    assert_eq!(refused["errorCode"], "module_grant_absent", "{refused}");
    assert_eq!(
        f.transport.requests().len(),
        1,
        "no dispatch after revocation"
    );
}

/// Automations keeps the grant that a refusal names and asks with it whether the
/// flow can go on. A name that the question refuses would stop the flow for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_can_ask_about_the_grant_that_its_code_search_lacked() {
    use plexus_core::grant_refusal::GrantTarget;

    let f = Fixture::new();
    let basal = Principal::Reserved {
        module_id: "basal".into(),
    };
    let scope = subc_protocol::scope::ScopeStamp::new(
        basal.clone(),
        "flow-search",
        1,
        subc_protocol::scope::ScopeKind::Worker,
    )
    .with_attributes(
        subc_protocol::scope::ScopeAttributes::new()
            .with_agent_id(Some("reader-agent".into()))
            .with_flow_id(Some("flow-search".into()))
            .with_delegates(true),
    )
    .with_owner_authorized(true);
    let search = || {
        f.call(
            basal.clone(),
            Some(scope.clone()),
            json!({"query":"pub fn with_capacity"}),
        )
    };
    let ask = |items: Value| {
        f.send(
            f.runtime(),
            basal.clone(),
            Some(scope.clone()),
            json!({"method":"grants.would_ask", "params":{
                "agent_id":"reader-agent", "flow_id":"flow-search", "items":items}}),
        )
    };

    assert!(f.store.revoke_grant("direct", "reserved:basal").unwrap());
    let refused = search().await;
    assert_eq!(refused["errorCode"], "module_grant_absent", "{refused}");
    let text: Value =
        serde_json::from_str(refused["content"][0]["text"].as_str().unwrap()).unwrap();
    let detail = &text["error"]["detail"];
    let item = json!({"grant": detail["grant"]});

    let before = ask(json!([item])).await;
    let answer = &before["result"]["items"][0];
    assert_eq!(answer["verdict"], "no", "{before}");
    assert_eq!(answer["reason"], "module_grant_absent", "{before}");
    assert_eq!(&answer["detail"], detail, "{before}");

    f.store
        .insert_grant(&GrantInput {
            principal: "direct".into(),
            connection_id: "grep".into(),
            grant_id: "restored".into(),
            grantee_principal: "reserved:basal".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["searchGitHub".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    let after = ask(json!([item])).await;
    assert_eq!(after["result"]["items"][0]["verdict"], "yes", "{after}");
    assert_eq!(after["result"]["items"][0]["reason"], "allowed", "{after}");

    // Only this exact grant can be asked about, and only by its reference.
    let target = GrantTarget::decode(item["grant"].as_str().unwrap()).unwrap();
    let mut others = vec![json!({"tool":"code_search", "connection":"grep_app",
        "action":"searchGitHub"})];
    for change in [
        |target: &mut GrantTarget| target.grantee = "reserved:aft".into(),
        |target: &mut GrantTarget| target.action = "search".into(),
        |target: &mut GrantTarget| target.connection = None,
    ] {
        let mut target = target.clone();
        change(&mut target);
        others.push(json!({"grant": target.reference()}));
    }
    let count = others.len();
    let refused = ask(json!(others)).await;
    let answers = refused["result"]["items"].as_array().unwrap();
    assert_eq!(answers.len(), count);
    for answer in answers {
        assert_eq!(answer["verdict"], "no", "{refused}");
        assert_eq!(answer["reason"], "invalid_target", "{refused}");
    }

    assert!(f.transport.requests().is_empty(), "asking sends nothing");
    let found = search().await;
    assert_eq!(found["isError"], false, "{found}");
    assert_eq!(f.transport.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permissions_revoke_refuses_non_flow_code_search_with_legacy_not_granted() {
    use plexus_core::permissions::{module_row_id, revoke, RevokeOutcome, SearchCapability};

    let f = Fixture::new();
    let broca = Principal::Reserved {
        module_id: "broca".into(),
    };
    f.store
        .insert_grant(&GrantInput {
            principal: "direct".into(),
            connection_id: "grep".into(),
            grant_id: "broca".into(),
            grantee_principal: "reserved:broca".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["searchGitHub".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    let before = f
        .call(broca.clone(), None, json!({"query":"before revoke"}))
        .await;
    assert_eq!(before["isError"], false, "{before}");
    let outcome = revoke(
        &f.store,
        "reserved:cingulate",
        &module_row_id("broca", SearchCapability::Code),
        plexus_core::storage::now_ms(),
    )
    .unwrap();
    let RevokeOutcome::Revoked(grants) = outcome else {
        panic!("module code search row must be revocable")
    };
    assert_eq!(grants.len(), 1);
    let refused = f.call(broca, None, json!({"query":"after revoke"})).await;
    assert_eq!(refused["errorCode"], "code_search_not_granted", "{refused}");
    assert_eq!(
        f.transport.requests().len(),
        1,
        "no dispatch after revocation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_assertion_is_refused_without_dispatch() {
    let f = Fixture::new();
    let reply = f
        .call(
            Principal::Direct,
            None,
            json!({
                "query": "pub fn with_capacity", "agent_assertion": {}
            }),
        )
        .await;
    assert_eq!(
        reply["errorCode"], "argument_undeclared",
        "github_code_search must reject agent_assertion as an undeclared argument"
    );
    assert!(reply["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("field: agent_assertion"));
    assert_eq!(reply["isError"], true);
    assert!(
        f.transport.requests().is_empty(),
        "an assertion must never enable dispatch"
    );

    let secret = f
        .call(
            Principal::Direct,
            None,
            json!({
                "query": "pub fn with_capacity", "agent_assertion": {"token": "not-a-token"}
            }),
        )
        .await;
    assert_eq!(
        secret["errorCode"], "argument_undeclared",
        "retired identity fields are refused before the secret screen"
    );
    assert!(!secret.to_string().contains("not-a-token"));
    assert!(f.transport.requests().is_empty());

    let valid = f
        .call(
            Principal::Direct,
            None,
            json!({"query":"pub fn with_capacity"}),
        )
        .await;
    assert_eq!(valid["isError"], false);
    assert_eq!(f.transport.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_codemode_code_search_uses_only_module_rights() {
    let f = Fixture::new();
    let scope = subc_protocol::scope::ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "run-code",
        1,
        subc_protocol::scope::ScopeKind::Worker,
    )
    .with_attributes(
        subc_protocol::scope::ScopeAttributes::new()
            .with_run_id(Some("run-code".into()))
            .with_agent_id(Some("reader-agent".into()))
            .with_delegates(true),
    )
    .with_owner_authorized(true);
    let reply = f
        .call(
            Principal::Direct,
            Some(scope.clone()),
            json!({"query":"codemode code"}),
        )
        .await;
    assert!(
        reply.get("structuredContent").is_some(),
        "a run needs no agent grant for code search: {reply}"
    );
    assert_eq!(f.transport.requests().len(), 1);
    let denied = f
        .call(
            Principal::Reserved {
                module_id: "broca".into(),
            },
            Some(scope),
            json!({"query":"codemode code"}),
        )
        .await;
    assert_eq!(
        denied["errorCode"], "code_search_not_granted",
        "run delegation cannot replace module authority: {denied}"
    );
    assert_eq!(f.transport.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn basal_code_program_code_search_needs_a_run_stamp_and_a_live_module_grant() {
    use crate::call_mode_tests::{bound_call, code_program_stamp};
    use plexus_core::permissions::{module_row_id, revoke, RevokeOutcome, SearchCapability};

    let f = Fixture::new();
    let call = |scope, query| {
        bound_call(
            f.runtime(),
            Principal::Reserved {
                module_id: "basal".into(),
            },
            Some(scope),
            Some(CallMode::Codemode),
            manifest::CODE_SEARCH_TOOL,
            json!({"query":query}),
        )
    };
    let run = code_program_stamp("reader-agent");
    let query = "pub fn with_capacity";
    for run_id in [None, Some(String::new())] {
        let mut no_run = run.clone();
        no_run.attributes.run_id = run_id;
        let reply = call(no_run, query).await;
        assert_eq!(reply["errorCode"], "flow_scope_required", "{reply}");
    }
    let unapproved = call(run.clone().with_owner_authorized(false), query).await;
    assert_eq!(
        unapproved["errorCode"], "flow_scope_required",
        "{unapproved}"
    );
    assert!(f.transport.requests().is_empty());

    let reply = call(run.clone(), query).await;
    assert_eq!(reply["isError"], false, "{reply}");
    assert_eq!(f.transport.requests().len(), 1);
    let db = rusqlite::Connection::open(f.path.path()).unwrap();
    let audited: (String, String, String, Option<String>) = db
        .query_row(
            "SELECT actor, agent_id, query_text, scope_flow_id FROM audit_journal
             WHERE gate='code_search' AND decision='allow'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        audited,
        (
            "reserved:basal".into(),
            "reader-agent".into(),
            query.into(),
            None
        )
    );
    drop(db);

    let mut flow = run.clone();
    flow.attributes.flow_id = Some("flow-search".into());
    let mixed = call(flow.clone(), "pub fn new").await;
    assert_eq!(mixed["isError"], false, "{mixed}");
    assert_eq!(f.transport.requests().len(), 2);

    let outcome = revoke(
        &f.store,
        "reserved:cingulate",
        &module_row_id("basal", SearchCapability::Code),
        plexus_core::storage::now_ms(),
    )
    .unwrap();
    assert!(matches!(outcome, RevokeOutcome::Revoked(grants) if grants.len() == 1));
    let denied = call(run, query).await;
    assert_eq!(denied["errorCode"], "code_search_not_granted", "{denied}");
    let denied_flow = call(flow, query).await;
    assert_eq!(
        denied_flow["errorCode"], "module_grant_absent",
        "{denied_flow}"
    );
    assert_eq!(
        f.transport.requests().len(),
        2,
        "revoked grants cannot dispatch"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_first_search_refuses_without_card_or_vendor_contact() {
    let mut f = Fixture::new();
    let spy = Arc::new(crate::consent_test_support::SearchCardSpy::default());
    f.cards = Some(spy.cards());
    f.store
        .set_policy("direct", "grep", "searchGitHub", "ask_first", None)
        .unwrap();
    let reply = f
        .call(
            Principal::Direct,
            Some(crate::consent_test_support::worker_stamp(
                "search-worker",
                1,
            )),
            json!({"query":"scoped authorization"}),
        )
        .await;
    assert_eq!(spy.calls(), 0, "search must never contact Cingulate");
    assert!(
        f.store.list_action_requests("direct").unwrap().is_empty(),
        "search must never file an approval row"
    );
    assert!(f.transport.requests().is_empty());
    assert_eq!(reply["errorCode"], "policy_ask_first");
    let text = reply["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("cannot be approved per call"), "{reply}");
    assert!(text.contains("allow or block"), "{reply}");
}

fn tool_display_body_with_args(call_key: &str, arguments: Value) -> Value {
    json!({
        "name": manifest::CODE_SEARCH_TOOL,
        "arguments": arguments,
        "call_key": call_key,
        "schema_pin": crate::tool_display::CODE_SEARCH_PIN,
    })
}

fn tool_display_body(call_key: &str) -> Value {
    tool_display_body_with_args(call_key, json!({"query": "pub fn with_capacity"}))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_display_skips_the_record_when_no_display_module_exists() {
    use crate::tool_display::test_support::{stub, Event};

    let fixture = Fixture::new();
    let (peer, mut events) = stub(json!([]));
    let mut runtime = fixture.runtime();
    runtime.display_peer = Some(peer);
    let reply = fixture
        .send_body(
            runtime,
            Principal::Direct,
            None,
            tool_display_body("code-no-display"),
        )
        .await;
    assert_eq!(reply["isError"], false, "{reply}");
    assert!(matches!(
        recv_within(events.recv(), crate::bounded::HANG_GUARD, "catalog read").await,
        Event::Catalog
    ));
    assert!(
        events.try_recv().is_err(),
        "no display module means no display.write"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_display_slow_write_does_not_change_or_delay_code_search() {
    use crate::tool_display::test_support::{display_catalog, stub, Event};

    let fixture = Fixture::new();
    let baseline = fixture
        .call(
            Principal::Direct,
            None,
            json!({"query": "pub fn with_capacity"}),
        )
        .await;
    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    let release = peer.block_writes();
    let mut runtime = fixture.runtime();
    runtime.display_peer = Some(peer);
    let answer = tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        fixture.send_body(
            runtime,
            Principal::Direct,
            None,
            tool_display_body("code-slow-display"),
        ),
    )
    .await;
    let _ = release.send(());
    let reply = answer.expect("the search reply must not wait for display.write");
    assert_eq!(reply, baseline);

    assert!(matches!(
        recv_within(events.recv(), crate::bounded::HANG_GUARD, "catalog read").await,
        Event::Catalog
    ));
    let write = recv_within(events.recv(), crate::bounded::HANG_GUARD, "display write").await;
    let Event::Write {
        module_id,
        operation,
        params,
    } = write
    else {
        panic!("expected display.write, got {write:?}");
    };
    assert_eq!(module_id, "occipital");
    assert_eq!(operation, cortexkit_role_tool_display::DISPLAY_WRITE);
    assert_eq!(params["call_key"], "code-slow-display");
    assert_eq!(params["schema_pin"], crate::tool_display::CODE_SEARCH_PIN);
    assert_eq!(params["body"]["matches"], 10);
    assert!(matches!(
        recv_within(
            events.recv(),
            crate::bounded::HANG_GUARD,
            "write completion"
        )
        .await,
        Event::Finished
    ));
}

async fn capture_code_display_write(fixture: &Fixture, call_key: &str, arguments: Value) -> Value {
    use crate::tool_display::test_support::{display_catalog, stub, Event};

    let (peer, mut events) = stub(display_catalog(&["occipital"]));
    let mut runtime = fixture.runtime();
    runtime.display_peer = Some(peer);
    fixture
        .send_body(
            runtime,
            Principal::Direct,
            None,
            tool_display_body_with_args(call_key, arguments),
        )
        .await;
    assert!(matches!(
        recv_within(events.recv(), crate::bounded::HANG_GUARD, "catalog read").await,
        Event::Catalog
    ));
    let event = recv_within(events.recv(), crate::bounded::HANG_GUARD, "display write").await;
    let Event::Write {
        module_id,
        operation,
        params,
    } = event
    else {
        panic!("expected display.write, got {event:?}");
    };
    assert_eq!(module_id, "occipital");
    assert_eq!(operation, cortexkit_role_tool_display::DISPLAY_WRITE);
    assert!(matches!(
        recv_within(
            events.recv(),
            crate::bounded::HANG_GUARD,
            "write completion"
        )
        .await,
        Event::Finished
    ));
    params
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_display_code_search_samples_come_from_the_real_handler() {
    use crate::tool_display::test_support::check_sample;

    let fixture = Fixture::new();
    let results = capture_code_display_write(
        &fixture,
        "sample-code-results",
        json!({"query":"pub fn with_capacity"}),
    )
    .await;
    assert_eq!(results["body"]["matches"], 10);
    check_sample("code-search-results.json", &results);

    let empty = include_str!("../../plexus-core/tests/fixtures/grep_app/empty.sse")
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    fixture.transport.set_response(MockResponse::Success(
        serde_json::from_str::<Value>(empty).unwrap()["result"].clone(),
    ));
    let zero = capture_code_display_write(
        &fixture,
        "sample-code-zero",
        json!({"query":"func NewReader("}),
    )
    .await;
    assert_eq!(zero["body"]["matches"], 0);
    check_sample("code-search-zero.json", &zero);

    let refused =
        capture_code_display_write(&fixture, "sample-code-refused", json!({"query":""})).await;
    assert_eq!(refused["body"]["outcome"], "error");
    assert_eq!(refused["body"]["refusal"], "invalid_query");
    assert_eq!(refused["body"]["retryable"], false);
    check_sample("code-search-refused.json", &refused);
}

/// A caller's CANCEL ends the wait for a vendor rate limit. Until then the
/// waiting search holds no work slot, so other requests keep running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_ends_the_rate_limit_wait_which_holds_no_work_slot() {
    let f = Fixture::new();
    f.transport.set_response(MockResponse::Throttled {
        retry_after_ms: Some(30_000),
        message: "slow down".into(),
    });
    let mut runtime = f.runtime();
    runtime.engine = runtime
        .engine
        .with_consent_wait_hook(Arc::new(crate::request_execution::ConsentWaitCapacity));
    let state = Arc::new(ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    });
    let routes = Arc::new(RouteBindings::new());
    routes
        .insert_mode(41, 1, Principal::Direct, None, CallMode::Classic)
        .unwrap();
    let frame = |kind, body| {
        Frame::build_with_version(
            PROTOCOL_VERSION,
            kind,
            Flags::new(false, Priority::Interactive, false),
            41,
            1,
            7,
            body,
        )
        .unwrap()
    };
    let (writer, mut responses) = mpsc::channel(1);
    let request = json!({"name": manifest::CODE_SEARCH_TOOL, "arguments": {"query": "x"}});
    crate::tool_dispatch::handle_frame(
        frame(FrameType::Request, serde_json::to_vec(&request).unwrap()),
        &writer,
        &state,
        &routes,
    )
    .await
    .unwrap();
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while f.transport.requests().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the search reaches the vendor");
    let slots = tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        routes
            .blocking
            .clone()
            .acquire_many_owned(crate::routes::MAX_BLOCKING_REQUESTS as u32),
    )
    .await
    .expect("the waiting search gives its work slot back")
    .unwrap();
    assert!(
        responses.try_recv().is_err(),
        "the search must still be waiting"
    );
    drop(slots);
    crate::tool_dispatch::handle_frame(
        frame(FrameType::Cancel, Vec::new()),
        &writer,
        &state,
        &routes,
    )
    .await
    .unwrap();
    let reply: Value = serde_json::from_slice(
        &recv_within(
            responses.recv(),
            crate::bounded::HANG_GUARD,
            "cancelled code search reply",
        )
        .await
        .body,
    )
    .unwrap();
    assert_eq!(reply["errorCode"], "rate_limited", "{reply}");
    assert_eq!(
        reply["content"][0]["text"],
        "rate_limited: code search rate limit reached; try again in 30 seconds"
    );
    assert_eq!(
        f.transport.requests().len(),
        1,
        "a cancelled search is not sent again"
    );
}
