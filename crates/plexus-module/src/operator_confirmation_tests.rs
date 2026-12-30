use super::*;
use subc_protocol::session::{OperatorConfirmKind, OperatorConfirmReply, OperatorConfirmRequest};

#[path = "operator_confirmation_tests/bulk_invoke.rs"]
mod bulk_invoke;

const CONNECTION: &str = "conn-retire-rest";
const HANDLE: &str = "app-confirm";

struct Installation;
impl plexus_core::github::control::InstallationReader for Installation {
    fn repositories(
        &self,
        _: &str,
    ) -> Result<plexus_core::credentials::InstallationRepositories, String> {
        Ok(plexus_core::credentials::InstallationRepositories::selected(["org/one", "org/two"]))
    }
}

fn inventory() -> Value {
    json!({"version":"github-grant-import.v1","handles":[{
        "app_handle_id":HANDLE,"agent_id":"agent-confirm","app_id":42,
        "installation_id":null,"credential_id":"github_app:app-confirm","status":"enabled",
        "grants":[{"action":"create_issue","repository":"org/one","provenance":"operator","policy":"allow"}]
    }]})
}

struct Case {
    path: DiagnosticStorePath,
    state: Arc<ModuleState>,
    method: &'static str,
    params: Value,
    /// The MCP vendor discovery reaches, for the cases that connect to one.
    _vendor: Option<plexus_conformance::stub_server::StubMcpServer>,
}

fn install_catalog_manifest(store: &PlexusStore, source: &str) {
    let manifest = plexus_core::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
    )
    .unwrap();
    store.upsert_manifest("system", &manifest).unwrap();
}

impl Case {
    fn new(method: &'static str) -> Self {
        let (path, store, _) = two_connection_fixture("operator-confirm");
        store
            .seed_catalog_from_manifest("direct", CONNECTION, "exa_rest")
            .unwrap();
        let database = rusqlite::Connection::open(&path).unwrap();
        database
            .execute(
                "UPDATE connections SET ceiling_risk = 'read', ceiling_selectors = '[\"search\"]'",
                [],
            )
            .unwrap();
        let mut runtime = runtime_for_test(store.clone());
        runtime.github_control_reader = Some(Arc::new(Installation));
        let mut vendor = None;
        let params = match method {
            manifest::ADMIN_MAIL_CHECK_OP => json!({}),
            manifest::ADMIN_ISSUE_TICKET_OP => {
                json!({"app_key":"exa_rest","connection_id":"conn-new","credential_id":"apikey:exa"})
            }
            manifest::ADMIN_GRANT_OP => {
                json!({"connection_id":CONNECTION,"grantee_principal":"reserved:basal","action_selectors":["search"]})
            }
            manifest::ADMIN_LABEL_ADD_OP => {
                json!({"connection_id":CONNECTION,"label":"github","dry_run":false})
            }
            manifest::ADMIN_GRANT_LABEL_OP => {
                database
                    .execute("UPDATE connections SET ceiling_selectors = '[]'", [])
                    .unwrap();
                json!({"grantee_principal":"reserved:basal","kind":"poll","label":"github",
                    "actions":["search"],"label_connections":[CONNECTION],"widen":{(CONNECTION):["search"]},"dry_run":false})
            }
            manifest::ADMIN_WIDEN_CEILING_OP => {
                database
                    .execute("UPDATE connections SET ceiling_selectors = '[]'", [])
                    .unwrap();
                json!({"connection_id":CONNECTION,"actions":["search"],"dry_run":false})
            }
            manifest::ADMIN_SET_POLICY_OP => {
                json!({"connection_id":CONNECTION,"action_selector":"search","effect":"allow"})
            }
            manifest::ADMIN_REPIN_ACTION_OP => {
                let action = store
                    .catalog_action("direct", CONNECTION, "search")
                    .unwrap()
                    .unwrap();
                store
                    .quarantine_action("direct", CONNECTION, "search", "schema changed")
                    .unwrap();
                json!({"connection_id":CONNECTION,"action":"search","expected_schema_hash":action.schema_hash})
            }
            manifest::ADMIN_REBIND_CREDENTIAL_OP => {
                json!({"connection_id":CONNECTION,"credential_id":"apikey:exa","apply":true})
            }
            manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP => {
                let source = include_str!("../../../catalog/tavily_rest.jsonc");
                let manifest = plexus_core::ingest_value(
                    serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
                )
                .unwrap();
                store.upsert_manifest("system", &manifest).unwrap();
                json!({"provider":"tavily","grantees":["reserved:basal"],"dry_run":false})
            }
            manifest::ADMIN_ADD_WRITE_CONNECTION_OP => {
                store
                    .upsert_manifest(
                        "system",
                        &test_write_manifest("confirm_write", "https://confirm.invalid/mcp"),
                    )
                    .unwrap();
                let stub = plexus_conformance::stub_server::StubMcpServer::start(vec![
                    plexus_conformance::stub_server::StubTool::simple("held_write"),
                ])
                .unwrap();
                runtime.endpoint_override = Some(stub.endpoint().to_string());
                vendor = Some(stub);
                json!({"app_key":"confirm_write","connection_id":"conn-confirm-write",
                    "credential_id":"apikey:write","actions":["held_write"],
                    "grantees":["reserved:basal"],"dry_run":false})
            }
            manifest::ADMIN_ADD_POLL_CONNECTION_OP => {
                install_catalog_manifest(
                    &store,
                    include_str!("../../../catalog/github_actions.jsonc"),
                );
                json!({"app_key":"github_actions","connection_id":"conn-confirm-poll",
                    "credential_id":"apikey:github","actions":["list_workflow_runs"],
                    "dry_run":false})
            }
            manifest::ADMIN_WIDEN_AND_GRANT_OP => {
                database
                    .execute("UPDATE connections SET ceiling_selectors = '[]'", [])
                    .unwrap();
                json!({"connection_id":CONNECTION,"actions":["search"],
                    "grantees":["reserved:basal"],"dry_run":false})
            }
            manifest::ADMIN_ONBOARD_GITHUB_BOT_OP => {
                install_catalog_manifest(
                    &store,
                    include_str!("../../../catalog/github_rest.jsonc"),
                );
                json!({"inventory":inventory(),"actions":["add_issue_comment"],
                    "carrier":"reserved:basal","effect":"allow",
                     "shim_manifest_maps_repo":true,"dry_run":false})
            }
            manifest::ADMIN_GITHUB_WATCH_PROVISION_OP => {
                install_catalog_manifest(&store, include_str!("../../../catalog/github.jsonc"));
                install_catalog_manifest(
                    &store,
                    include_str!("../../../catalog/github_actions.jsonc"),
                );
                runtime.vault_peer = Some(Arc::new(
                    super::github_watch_admin_tests::MetadataVault(true),
                ));
                json!({"plan":super::github_watch_admin_tests::plan(),"dry_run":false})
            }
            manifest::ADMIN_REMOVE_POLICY_OP => {
                let policy = store
                    .set_policy("direct", CONNECTION, "search", "block", None)
                    .unwrap();
                json!({"policy_id":policy.policy_id})
            }
            manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP => {
                store.set_web_search_allowance("exa", 10).unwrap();
                json!({"provider":"exa","count":11,"dry_run":false})
            }
            manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP => {
                json!({"backend":"exa","per_caller_per_minute":31,"per_backend_per_minute":120,"dry_run":false})
            }
            manifest::GITHUB_IMPORT_OP | manifest::GITHUB_BIND_OP | manifest::GITHUB_GRANT_OP => {
                let source = include_str!("../../../catalog/github_rest.jsonc");
                let manifest = plexus_core::ingest_value(
                    serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
                )
                .unwrap();
                store.upsert_manifest("system", &manifest).unwrap();
                if method != manifest::GITHUB_IMPORT_OP {
                    plexus_core::github::control::import(
                        &store,
                        "direct",
                        &serde_json::from_value(inventory()).unwrap(),
                        &Installation,
                        false,
                    )
                    .unwrap();
                }
                match method {
                    manifest::GITHUB_IMPORT_OP => json!({"inventory":inventory(),"dry_run":false}),
                    manifest::GITHUB_BIND_OP => {
                        json!({"app_handle_id":HANDLE,"repositories":["org/two"],"dry_run":false})
                    }
                    _ => {
                        json!({"app_handle_id":HANDLE,"actions":["create_issue"],"module":"reserved:basal","effect":"allow","dry_run":false})
                    }
                }
            }
            _ => unreachable!(),
        };
        Self {
            path,
            state: Arc::new(ModuleState {
                health: Arc::new(health::HealthState::new()),
                runtime,
            }),
            method,
            params,
            _vendor: vendor,
        }
    }

    // Compare every durable table, not just the operation's expected row. Audit
    // entries are excluded only after a refusal, which must append its own row.
    fn snapshot(&self, include_audit: bool) -> Vec<(String, Vec<String>)> {
        let db = rusqlite::Connection::open(&self.path).unwrap();
        let tables: Vec<String> = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap()
            .query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
        tables
            .into_iter()
            .filter(|table| include_audit || table != "audit_journal")
            .map(|table| {
                let mut statement = db
                    .prepare(&format!("SELECT * FROM \"{}\"", table.replace('"', "\"\"")))
                    .unwrap();
                let count = statement.column_count();
                let mut rows: Vec<String> = statement
                    .query_map([], |row| {
                        Ok((0..count)
                            .map(|column| format!("{:?}", row.get_ref(column).unwrap()))
                            .collect::<Vec<_>>()
                            .join("|"))
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                rows.sort();
                (table, rows)
            })
            .collect()
    }

    async fn with_preview(mut self) -> Self {
        if matches!(
            self.method,
            manifest::ADMIN_LABEL_ADD_OP | manifest::ADMIN_GRANT_LABEL_OP
        ) {
            self.params["dry_run"] = json!(true);
            let preview = ceremony_with_peer(&self, Ok(()), false).await;
            assert!(preview["result"]["plan_digest"].is_string(), "{preview}");
            self.params["dry_run"] = json!(false);
            self.params["plan_digest"] = preview["result"]["plan_digest"].clone();
        }
        self
    }
}

const WIDENING: &[&str] = &[
    manifest::ADMIN_ISSUE_TICKET_OP,
    manifest::ADMIN_GRANT_OP,
    manifest::ADMIN_LABEL_ADD_OP,
    manifest::ADMIN_GRANT_LABEL_OP,
    manifest::ADMIN_WIDEN_CEILING_OP,
    manifest::ADMIN_SET_POLICY_OP,
    manifest::ADMIN_REPIN_ACTION_OP,
    manifest::ADMIN_REBIND_CREDENTIAL_OP,
    manifest::GITHUB_IMPORT_OP,
    manifest::GITHUB_BIND_OP,
    manifest::GITHUB_GRANT_OP,
    manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP,
    manifest::ADMIN_ADD_WRITE_CONNECTION_OP,
    manifest::ADMIN_ADD_POLL_CONNECTION_OP,
    manifest::ADMIN_WIDEN_AND_GRANT_OP,
    manifest::ADMIN_ONBOARD_GITHUB_BOT_OP,
    manifest::ADMIN_GITHUB_WATCH_PROVISION_OP,
    manifest::ADMIN_REMOVE_POLICY_OP,
    manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,
    manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP,
];

/// The only widening operation the trusted app may confirm without a prompt.
/// Everything else in `WIDENING` is dangerous by the prompts rule: it widens
/// what an agent, device or program can reach, or hands out keys.
const ROUTINE: &[&str] = &[manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP];
const REVOKES: &[&str] = &[
    manifest::ADMIN_REVOKE_GRANT_OP,
    plugin_access::REVOKE,
    plexus_core::permissions::REVOKE_METHOD,
    crate::app_ops::REMOVE_MCP,
];

/// What takes a permission away in a terminal. The daemon never confirms these
/// silently, unlike the revokes that the trusted app offers.
const TAKING_AWAY: &[&str] = &[
    manifest::ADMIN_LABEL_REMOVE_OP,
    manifest::ADMIN_DELETE_CONNECTION_OP,
    manifest::GITHUB_UNBIND_OP,
];

#[test]
fn only_removing_an_mcp_server_allows_silent_desktop_confirmation() {
    let manifest = manifest::build("plexus");
    let declared = manifest.confirm_operations.unwrap();
    assert!(declared.iter().any(|op| op == "connections.remove_mcp"));
    for op in ["connections.add_mcp", "connections.accept_mcp_change"] {
        assert!(!declared.iter().any(|declared| declared == op), "{op}");
    }
    for op in [
        "connections.add_mcp",
        "connections.remove_mcp",
        "connections.accept_mcp_change",
    ] {
        assert!(operator_confirmation::may_need_confirmation(op, &json!({})));
        assert_eq!(operator_confirmation::summary(op, &json!({})), None);
    }
}

#[test]
fn manifest_declares_routine_operations_and_revokes_and_all_widening_ones_confirm() {
    let manifest = manifest::build("plexus");
    manifest.validate_confirm_operations().unwrap();
    let declared: std::collections::BTreeSet<_> = manifest
        .confirm_operations
        .as_ref()
        .unwrap()
        .iter()
        .map(String::as_str)
        .collect();
    let routine: std::collections::BTreeSet<_> = ROUTINE.iter().copied().collect();
    let revokes: std::collections::BTreeSet<_> = REVOKES.iter().copied().collect();
    assert!(routine.is_disjoint(&revokes));
    assert_eq!(declared, routine.union(&revokes).copied().collect());
    for operation in declared {
        assert!(
            !operator_confirmation::verified_after_confirmation(operation),
            "{operation} can be acknowledged without asking the person"
        );
    }
    assert!(operator_confirmation::verified_after_confirmation(
        manifest::ADMIN_GRANT_OP
    ));
    let widening: std::collections::BTreeSet<_> = WIDENING.iter().copied().collect();
    assert!(routine.is_subset(&widening));

    // Exercise every confirmation condition, including the composites whose
    // handlers plan their own summaries, against all advertised management ops.
    let params = json!({"effect":"allow","apply":true,"dry_run":false});
    let confirming: std::collections::BTreeSet<_> = manifest
        .provides
        .iter()
        .filter_map(|role| match role {
            subc_protocol::manifest::ProviderRole::ManagementSurface { operations, .. } => {
                Some(operations)
            }
            _ => None,
        })
        .flatten()
        .map(|operation| operation.name.as_str())
        .filter(|method| operator_confirmation::may_need_confirmation(method, &params))
        .collect();
    assert_eq!(
        confirming,
        widening
            .union(&revokes)
            .copied()
            .chain(TAKING_AWAY.iter().copied())
            .chain([
                crate::app_ops::ADD_MCP,
                crate::app_ops::ACCEPT_MCP_CHANGE,
                manifest::ADMIN_MAIL_CHECK_OP
            ])
            .collect()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_check_requires_confirmation_and_has_no_sign_in_fallback() {
    let case = Case::new(manifest::ADMIN_MAIL_CHECK_OP);
    let declined = ceremony_with_peer_edit(
        &case,
        Err(subc_protocol::error_codes::OPERATOR_DECLINED),
        true,
        |request| assert_eq!(request.summary, "Read the newest 20 conversations in the inbox of the connected Gmail account and show only counts. Nothing is stored."),
    ).await;
    assert_eq!(
        declined,
        json!({"error":{"code":"operator_confirmation_declined"}})
    );
    let unavailable = ceremony_with_peer(&case, Err("operator_presence_unavailable"), true).await;
    assert_eq!(
        unavailable,
        json!({"error":{"code":"operator_confirmation_unavailable"}})
    );
    let confirmed = ceremony_with_peer(&case, Ok(()), true).await;
    assert_eq!(confirmed, json!({"error":{"code":"no_bound_sign_in"}}));
}

#[tokio::test]
async fn mail_check_does_not_prompt_or_read_for_supervised_modules() {
    let case = Case::new(manifest::ADMIN_MAIL_CHECK_OP);
    let (writer, mut frames) = mpsc::channel(4);
    let bindings = Arc::new(RouteBindings::new());
    bindings
        .insert(
            route().channel,
            route().epoch,
            Principal::Reserved {
                module_id: "basal".into(),
            },
        )
        .unwrap();
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        wire::control_flags(),
        route().channel,
        route().epoch,
        route().correlation,
        serde_json::to_vec(&json!({"method":case.method,"params":{}})).unwrap(),
    )
    .unwrap();
    let (result, frame) = tokio::join!(
        handle_tool_request(frame, &writer, &case.state, &bindings),
        async {
            let frame = recv_within(
                frames.recv(),
                crate::bounded::HANG_GUARD,
                "mail check refusal",
            )
            .await;
            assert_eq!(frame.header.ty, FrameType::Response);
            frame
        },
    );
    result.unwrap();
    let response: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(response["error"]["code"], "operator_authority_required");
}

fn route() -> RouteFrameContext {
    RouteFrameContext {
        version: PROTOCOL_VERSION,
        channel: 7,
        epoch: 3,
        correlation: 92,
    }
}

#[test]
fn summary_validator_matches_daemon_boundaries() {
    use operator_confirmation::valid_summary;
    assert!(valid_summary("a"));
    assert!(valid_summary(&"é".repeat(200)));
    assert!(!valid_summary(&"é".repeat(201)));
    for text in [
        "",
        " leading",
        "trailing ",
        "\u{a0}leading",
        "trailing\u{3000}",
    ] {
        assert!(!valid_summary(text), "accepted {text:?}");
    }
    for c in (0..=0x9f)
        .filter_map(char::from_u32)
        .filter(|c| c.is_control())
        .chain((0x200b..=0x200f).filter_map(char::from_u32))
        .chain((0x2028..=0x202e).filter_map(char::from_u32))
        .chain((0x2060..=0x206f).filter_map(char::from_u32))
        .chain((0xfff9..=0xfffb).filter_map(char::from_u32))
        .chain(['\u{061c}', '\u{180e}', '\u{feff}'])
    {
        assert!(!valid_summary(&format!("before{c}after")), "accepted {c:?}");
    }
    for c in [
        '\u{200a}', '\u{2010}', '\u{2027}', '\u{202f}', '\u{205f}', '\u{2070}', '\u{fefe}',
    ] {
        assert!(valid_summary(&format!("before{c}after")), "rejected {c:?}");
    }
}

#[tokio::test]
async fn oversized_summary_is_refused_locally_without_sending_or_applying() {
    use crate::composite_admin::{self, Caller, Composite};
    struct Oversized;
    impl Composite for Oversized {
        fn dry_run(&self) -> bool {
            false
        }
        fn preview(&self) -> Value {
            json!({})
        }
        fn summary(&self) -> String {
            "x".repeat(201)
        }
    }
    let case = Case::new(manifest::ADMIN_GRANT_OP);
    let before = case.snapshot(false);
    let (writer, mut frames) = mpsc::channel(4);
    let bindings = Arc::new(RouteBindings::new());
    bindings
        .insert(route().channel, route().epoch, Principal::Direct)
        .unwrap();
    let applied = std::sync::atomic::AtomicBool::new(false);
    let run = composite_admin::run(
        Caller {
            route: route(),
            writer: &writer,
            state: &case.state,
            route_bindings: &bindings,
            method: case.method,
        },
        || Ok(Oversized),
        |_, _| {
            applied.store(true, std::sync::atomic::Ordering::SeqCst);
            json!({"applied": true})
        },
    );
    // Even a peer willing to approve invalid text must never receive it.
    let peer = async {
        if let Ok(Some(frame)) =
            tokio::time::timeout(std::time::Duration::from_millis(100), frames.recv()).await
        {
            let reply = Frame::build_with_version(
                frame.header.ver,
                FrameType::Response,
                wire::control_flags(),
                0,
                0,
                frame.header.corr,
                serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
            )
            .unwrap();
            assert!(bindings.control_replies.complete(reply));
            true
        } else {
            false
        }
    };
    let (result, sent) = tokio::join!(run, peer);
    let response = result.unwrap();
    assert_eq!(
        response["error"]["code"], "operator_summary_invalid",
        "invalid summary must be refused locally"
    );
    assert!(!sent, "invalid summary must not be sent");
    assert!(!applied.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        case.snapshot(false),
        before,
        "invalid summary must write no authority rows"
    );
    let db = rusqlite::Connection::open(&case.path).unwrap();
    let audits: i64 = db.query_row("SELECT COUNT(*) FROM audit_journal WHERE gate = 'operator_confirmation' AND reason_code = 'operator_summary_invalid' AND decision = 'deny' AND outcome = 'refused'", [], |row| row.get(0)).unwrap();
    assert_eq!(audits, 1, "local summary refusal must be audited");
}

fn answer(frame: &Frame, response: Result<(), &str>) -> Frame {
    answer_with(
        frame,
        response.map_err(|code| subc_protocol::ErrorBody::new(code, "fake peer reason")),
    )
}

fn answer_with(frame: &Frame, response: Result<(), subc_protocol::ErrorBody>) -> Frame {
    let request: OperatorConfirmRequest = serde_json::from_slice(&frame.body).unwrap();
    assert!(
        operator_confirmation::valid_summary(&request.summary),
        "invalid operator summary: {}",
        request.summary
    );
    let (ty, body) = match response {
        Ok(()) => (
            FrameType::Response,
            serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
        ),
        Err(error) => (FrameType::Error, serde_json::to_vec(&error).unwrap()),
    };
    Frame::build_with_version(
        frame.header.ver,
        ty,
        wire::control_flags(),
        0,
        0,
        frame.header.corr,
        body,
    )
    .unwrap()
}

async fn ceremony_with_peer(case: &Case, decision: Result<(), &str>, expect_prompt: bool) -> Value {
    ceremony_with_peer_edit(case, decision, expect_prompt, |_| {}).await
}

async fn ceremony_with_peer_edit(
    case: &Case,
    decision: Result<(), &str>,
    expect_prompt: bool,
    while_confirming: impl FnOnce(&OperatorConfirmRequest),
) -> Value {
    let reply = |frame: &Frame| answer(frame, decision);
    ceremony_with_reply(case, reply, expect_prompt, while_confirming).await
}

async fn ceremony_with_reply(
    case: &Case,
    reply: impl Fn(&Frame) -> Frame,
    expect_prompt: bool,
    while_confirming: impl FnOnce(&OperatorConfirmRequest),
) -> Value {
    let (writer, mut frames) = mpsc::channel(4);
    let bindings = Arc::new(RouteBindings::new());
    crate::operator_question_tests::enable(&bindings);
    bindings
        .insert(route().channel, route().epoch, Principal::Direct)
        .unwrap();
    let before = case.snapshot(true);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        wire::control_flags(),
        route().channel,
        route().epoch,
        route().correlation,
        serde_json::to_vec(&json!({"method":case.method,"params":case.params})).unwrap(),
    )
    .unwrap();
    let handler = handle_tool_request(frame, &writer, &case.state, &bindings);
    let peer = async {
        let mut frame = recv_within(
            frames.recv(),
            crate::bounded::HANG_GUARD,
            "ceremony or confirmation",
        )
        .await;
        if expect_prompt {
            assert_eq!(
                frame.header.ty,
                FrameType::Request,
                "{} must ask before writing",
                case.method
            );
            assert_eq!((frame.header.channel, frame.header.epoch), (0, 0));
            let request: OperatorConfirmRequest = serde_json::from_slice(&frame.body).unwrap();
            assert!(operator_confirmation::valid_summary(&request.summary));
            assert_eq!(request.kind, Some(OperatorConfirmKind::Operation));
            assert_eq!(request.operation.as_deref(), Some(case.method));
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            assert!(
                body.get("words").is_none(),
                "admin questions stay plain English"
            );
            assert_eq!(body["kind"], "operation");
            assert_eq!(body["operation"], case.method);
            if case.params["all_handles"] == true && case.params["kind"] == "invoke" {
                assert!(request.summary.contains("7 writes"));
                assert!(request.summary.contains("10 expanded"));
                assert!(request
                    .summary
                    .contains("all enabled GitHub handles (26 planned)"));
                assert!(!request.summary.contains("edit_pull_request"));
            }
            assert_eq!(
                (request.route_channel, request.route_epoch),
                (route().channel, route().epoch)
            );
            assert!(
                !request.summary.contains("apikey:")
                    && !request.summary.contains("github_app:")
                    && !request.summary.contains('\n')
            );
            assert_eq!(
                case.snapshot(true),
                before,
                "{} wrote before confirmation",
                case.method
            );
            while_confirming(&request);
            assert!(bindings.control_replies.complete(reply(&frame)));
            frame = recv_within(frames.recv(), crate::bounded::HANG_GUARD, "ceremony result").await;
        }
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "{} must not ask",
            case.method
        );
        assert_eq!(frame.header.channel, route().channel);
        serde_json::from_slice(&frame.body).unwrap()
    };
    let (result, response) = tokio::join!(handler, peer);
    result.unwrap();
    response
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_confirmation_bytes_do_not_change_on_a_peer_that_accepts_words() {
    let options = [
        (manifest::ADMIN_GRANT_OP, format!("grant reserved:basal invoke on {CONNECTION}")),
        (manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP, "add web search provider tavily: connect conn-web-search-tavily, stored key; search only, for basal".into()),
        (manifest::ADMIN_MAIL_CHECK_OP, "Read the newest 20 conversations in the inbox of the connected Gmail account and show only counts. Nothing is stored.".into()),
    ];
    for (operation, summary) in options {
        let case = Case::new(operation);
        let expected = serde_json::to_vec(
            &OperatorConfirmRequest::new(summary, route().channel, route().epoch)
                .with_kind(Some(OperatorConfirmKind::Operation))
                .with_operation(Some(operation.into())),
        )
        .unwrap();
        ceremony_with_reply(
            &case,
            |frame| {
                assert_eq!(
                    std::str::from_utf8(&frame.body).unwrap(),
                    std::str::from_utf8(&expected).unwrap()
                );
                answer(frame, Err(subc_protocol::error_codes::OPERATOR_DECLINED))
            },
            true,
            |_| {},
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_widening_ceremonies_refuse_without_confirmation() {
    for method in WIDENING {
        for (reason, code) in [
            ("operator_declined", "operator_confirmation_declined"),
            (
                "operator_presence_unavailable",
                "operator_confirmation_unavailable",
            ),
            (
                "unsupported_control_frame",
                "operator_confirmation_unavailable",
            ),
        ] {
            let case = Case::new(method).with_preview().await;
            let before = case.snapshot(false);
            let response = ceremony_with_peer(&case, Err(reason), true).await;
            assert_eq!(response["error"]["code"], code, "{method}: {response}");
            assert!(response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("fake peer reason"));
            assert_eq!(
                case.snapshot(false),
                before,
                "{method} wrote after a refusal"
            );
            let db = rusqlite::Connection::open(&case.path).unwrap();
            let audit: (String, String) = db.query_row("SELECT decision, reason_code FROM audit_journal WHERE gate='operator_confirmation'", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
            assert_eq!(audit, ("deny".to_string(), code.to_string()));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_refusal_reason_becomes_the_sentence_of_the_core() {
    use subc_control::operator_prompt::{
        refusal_sentence, ACCOUNT_WITHOUT_PASSWORD, ROOT_USER, SETUP_REQUIRED_REFUSAL,
    };
    for reason in [
        "operator_prompt_setup_required",
        ROOT_USER,
        ACCOUNT_WITHOUT_PASSWORD,
        "no_presence",
    ] {
        // Otherwise the terminal shows the refusal's code before the sentence.
        assert!(
            crate::operator_confirmation::is_finished_sentence(refusal_sentence(reason).unwrap()),
            "{reason}"
        );
    }
    let unavailable = "operator_confirmation_unavailable";
    for (daemon_code, detail, code, message) in [
        (
            "operator_presence_unavailable",
            Some(json!({"reason":"operator_prompt_setup_required"})),
            unavailable,
            SETUP_REQUIRED_REFUSAL,
        ),
        (
            "operator_presence_unavailable",
            Some(json!({"reason":"queue_full"})),
            unavailable,
            "operator_presence_unavailable: fake peer reason",
        ),
        (
            "operator_presence_unavailable",
            None,
            unavailable,
            "operator_presence_unavailable: fake peer reason",
        ),
        (
            "operator_declined",
            Some(json!({"reason":"backoff","retry_after_ms":1000})),
            "operator_confirmation_declined",
            "operator_declined: fake peer reason",
        ),
    ] {
        let case = Case::new(manifest::ADMIN_GRANT_OP).with_preview().await;
        let before = case.snapshot(false);
        let mut error = subc_protocol::ErrorBody::new(daemon_code, "fake peer reason");
        error.detail = detail;
        let reply = |frame: &Frame| answer_with(frame, Err(error.clone()));
        let response = ceremony_with_reply(&case, reply, true, |_| {}).await;
        assert_eq!(
            response["error"],
            json!({"code":code,"message":message}),
            "{response}"
        );
        assert_eq!(case.snapshot(false), before);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_widening_ceremonies_write_only_after_confirmation() {
    for method in WIDENING {
        let case = Case::new(method).with_preview().await;
        let before = case.snapshot(false);
        let response = ceremony_with_peer(&case, Ok(()), true).await;
        assert!(response.get("result").is_some(), "{method}: {response}");
        assert_ne!(
            case.snapshot(false),
            before,
            "{method} must commit its authority change"
        );
    }
    let mut poll = Case::new(manifest::GITHUB_GRANT_OP);
    poll.params = json!({"app_handle_id":HANDLE,"kind":"poll","actions":["github.issue.get"],"dry_run":false});
    let before = poll.snapshot(false);
    assert!(ceremony_with_peer(&poll, Ok(()), true)
        .await
        .get("result")
        .is_some());
    assert_ne!(poll.snapshot(false), before);
    let before = poll.snapshot(false);
    assert_eq!(
        ceremony_with_peer(&poll, Err("operator_declined"), true).await["error"]["code"],
        "operator_confirmation_declined"
    );
    assert_eq!(poll.snapshot(false), before);
}

/// The operator's own store and sign-ins are on this computer, and so is the
/// Fonso whose bot is set up, so nothing here waits for a fleet role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_commands_work_on_a_computer_without_any_role() {
    for method in WIDENING {
        let mut case = Case::new(method);
        Arc::get_mut(&mut case.state)
            .unwrap()
            .runtime
            .without_a_role();
        let case = case.with_preview().await;
        let response = ceremony_with_peer(&case, Ok(()), true).await;
        assert!(response.get("result").is_some(), "{method}: {response}");
    }
}

fn place(case: &mut Case, residence: plexus_core::agent_registry::BotResidence) {
    let registry = plexus_core::agent_registry::StubAgentRegistry::default();
    registry.set_bot_residence("agent-confirm", residence);
    Arc::get_mut(&mut case.state)
        .unwrap()
        .runtime
        .agent_registry = Arc::new(registry);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_setup_is_refused_before_confirming_unless_the_fonso_lives_here() {
    use plexus_core::agent_registry::{AgentResidence, BotResidence};
    let elsewhere = BotResidence::Remote(Some(AgentResidence {
        holder_box: "other-box".into(),
        epoch: 2,
    }));
    for method in [
        manifest::GITHUB_IMPORT_OP,
        manifest::GITHUB_PROBE_OP,
        manifest::GITHUB_BIND_OP,
        manifest::ADMIN_ONBOARD_GITHUB_BOT_OP,
    ] {
        for (residence, code, retryable, says) in [
            (elsewhere.clone(), "agent_moved", false, "another computer"),
            (
                BotResidence::Archived(Some("archive-1".into())),
                "agent_moved",
                false,
                "archived",
            ),
            (BotResidence::Moving, "agent_moving", true, "moving"),
            (
                BotResidence::Unavailable,
                "stale_authority",
                true,
                "can't say where",
            ),
            (
                BotResidence::NotHere,
                "stale_authority",
                true,
                "doesn't list this Fonso",
            ),
        ] {
            // A probe runs on the handle the bind case imports.
            let mut case = if method == manifest::GITHUB_PROBE_OP {
                let mut case = Case::new(manifest::GITHUB_BIND_OP);
                case.method = method;
                case.params = json!({"app_handle_id":HANDLE});
                case
            } else {
                Case::new(method)
            };
            place(&mut case, residence);
            let before = case.snapshot(true);
            let reply = ceremony_with_peer(&case, Ok(()), false).await;
            let error = &reply["error"];
            assert_eq!(error["code"], code, "{method}: {reply}");
            assert_eq!(error["retryable"], retryable, "{method}: {reply}");
            assert_eq!(error["transmission"], "not_sent", "{method}: {reply}");
            assert!(
                error["message"].as_str().unwrap().contains(says),
                "{method}: {reply}"
            );
            assert_eq!(case.snapshot(true), before, "{method}");
        }
    }
}

/// While a bot moves away or arrives, Agents and Projects can place its Fonso
/// here. This store's own record of the move refuses the setup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_setup_is_refused_for_a_frozen_released_or_arriving_bot() {
    for method in [
        manifest::GITHUB_IMPORT_OP,
        manifest::GITHUB_BIND_OP,
        manifest::ADMIN_ONBOARD_GITHUB_BOT_OP,
    ] {
        for (side, step, handle, code) in [
            ("source", "freezing", None, "agent_moving"),
            ("source", "exported", None, "agent_moving"),
            ("source", "released", Some(HANDLE), "agent_moved"),
            ("receiver", "imported", None, "agent_moving"),
        ] {
            let case = Case::new(method);
            rusqlite::Connection::open(&case.path)
                .unwrap()
                .execute(
                    "INSERT INTO agent_moves(cut_id,agent_id,side,step,refs,app_handle_id)
                     VALUES ('cut-1','agent-confirm',?1,?2,'[]',?3)",
                    (side, step, handle),
                )
                .unwrap();
            let before = case.snapshot(true);
            let reply = ceremony_with_peer(&case, Ok(()), false).await;
            assert_eq!(reply["error"]["code"], code, "{method} {step}: {reply}");
            assert_eq!(case.snapshot(true), before, "{method} {step}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fonso_leaving_while_the_confirmation_is_open_stops_the_setup() {
    use plexus_core::agent_registry::{BotResidence, StubAgentRegistry};
    for method in [
        manifest::GITHUB_IMPORT_OP,
        manifest::GITHUB_BIND_OP,
        manifest::ADMIN_ONBOARD_GITHUB_BOT_OP,
    ] {
        let mut case = Case::new(method);
        let registry = Arc::new(StubAgentRegistry::default().with_local_bots());
        Arc::get_mut(&mut case.state)
            .unwrap()
            .runtime
            .agent_registry = registry.clone();
        let before = case.snapshot(false);
        let reply = ceremony_with_peer_edit(&case, Ok(()), true, |_| {
            registry.set_bot_residence("agent-confirm", BotResidence::Remote(None));
        })
        .await;
        assert_eq!(reply["error"]["code"], "agent_moved", "{method}: {reply}");
        assert_eq!(case.snapshot(false), before, "{method}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn safety_repeat_choices_skips_only_the_stored_search_key() {
    for (method, still_prompts) in [
        (manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP, false),
        (manifest::ADMIN_GRANT_OP, true),
    ] {
        let case = Case::new(method).with_preview().await;
        if !still_prompts {
            // The caller searches with another provider already, so only the
            // provider is new to it.
            case.state
                .store()
                .insert_grant(&plexus_core::storage::GrantInput {
                    grant_id: "searches-already".into(),
                    principal: "direct".into(),
                    connection_id: CONNECTION.into(),
                    grantee_principal: "reserved:basal".into(),
                    risk_ceiling: "read".into(),
                    action_selectors: vec!["search".into()],
                    authority_kind: "invoke".into(),
                    expires_at: Some(plexus_core::storage::now_ms() + 60 * 60 * 1000),
                })
                .unwrap();
        }
        let before = case.snapshot(false);
        case.state.runtime.engine.safety_settings().apply(
            plexus_core::safety_settings::SafetyChoices {
                skip_repeat_choices: true,
                ..Default::default()
            },
        );
        let response = ceremony_with_peer(&case, Ok(()), still_prompts).await;
        assert!(response.get("result").is_some(), "{method}: {response}");
        assert_ne!(case.snapshot(false), before, "{method}");
        let report = crate::history_reports::take_test_report(
            case.state.store(),
            plexus_core::storage::history_reports::ReportKind::Given,
        )
        .expect("the grant was reported");
        assert_eq!(report["pressed"], "command_line");
        assert_eq!(
            report["by"].get("verified"),
            still_prompts.then_some(&Value::Bool(true))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn safety_repeat_choices_still_confirms_when_search_key_is_missing() {
    let mut case = Case::new(manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP);
    let store = Arc::clone(case.state.store());
    Arc::get_mut(&mut case.state).unwrap().runtime =
        ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::new(MockTransport::default()),
        );
    case.state.runtime.engine.safety_settings().apply(
        plexus_core::safety_settings::SafetyChoices {
            skip_repeat_choices: true,
            ..Default::default()
        },
    );
    let before = case.snapshot(false);
    let response = ceremony_with_peer(&case, Err("operator_declined"), true).await;
    assert_eq!(response["error"]["code"], "operator_confirmation_declined");
    assert_eq!(case.snapshot(false), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_label_applies_labels_ceiling_and_grant_under_one_confirmation() {
    let case = Case::new(manifest::ADMIN_GRANT_LABEL_OP)
        .with_preview()
        .await;
    let reply = ceremony_with_peer_edit(&case, Ok(()), true, |prompt| {
        assert!(
            prompt.summary.contains("1 named actions"),
            "{}",
            prompt.summary
        );
        assert!(
            prompt.summary.contains("1 ceiling adds"),
            "{}",
            prompt.summary
        );
        assert!(prompt
            .summary
            .contains(case.params["plan_digest"].as_str().unwrap()));
    })
    .await;
    assert_eq!(reply["result"]["applied"], true, "{reply}");
    let store = case.state.store();
    assert_eq!(
        store.connection_labels("direct", CONNECTION).unwrap(),
        ["github".into()].into()
    );
    assert_eq!(
        store
            .connection_ceiling("direct", CONNECTION)
            .unwrap()
            .unwrap()
            .action_selectors,
        ["search"]
    );
    let grants = store.list_label_grants(Some("direct"), None).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(reply["result"]["grant_id"], grants[0].grant_id);
    assert_eq!(grants[0].grantee_principal, "reserved:basal");
    assert_eq!(grants[0].authority_kind, "poll");
    let report = crate::history_reports::take_test_report(
        store,
        plexus_core::storage::history_reports::ReportKind::Given,
    )
    .expect("the label grant was reported");
    assert_eq!(report["pressed"], "command_line");
    assert_eq!(report["by"]["verified"], true);

    let revoked = super::web_search_provider_admin_tests::request(
        &case.state,
        &case.path,
        json!({"method":manifest::ADMIN_REVOKE_GRANT_OP,"params":{"grant_id":grants[0].grant_id}}),
        Ok(()),
    )
    .await;
    assert_eq!(revoked.prompts.len(), 1, "{}", revoked.reply);
    assert_eq!(revoked.reply["result"]["revoked"], true);
    let report = crate::history_reports::take_test_report(
        store,
        plexus_core::storage::history_reports::ReportKind::Removed,
    )
    .expect("the label grant removal was reported");
    assert_eq!(report["pressed"], "command_line");
    assert!(report["by"].get("verified").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_label_refuses_stale_plan_before_and_after_the_prompt() {
    let case = Case::new(manifest::ADMIN_GRANT_LABEL_OP)
        .with_preview()
        .await;
    let reply = ceremony_with_peer_edit(&case, Ok(()), true, |_| {
        let db = rusqlite::Connection::open(&case.path).unwrap();
        db.execute("INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,action_selectors,created_at_ms)
                    VALUES ('lg_new','direct','reserved:broca','github','invoke','[\"search\"]',1)", []).unwrap();
    }).await;
    assert_eq!(reply["error"]["code"], "stale_plan");
    let store = case.state.store();
    assert!(store
        .connection_labels("direct", CONNECTION)
        .unwrap()
        .is_empty());
    assert!(store
        .connection_ceiling("direct", CONNECTION)
        .unwrap()
        .unwrap()
        .action_selectors
        .is_empty());
    let grants = store.list_label_grants(Some("direct"), None).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant_id, "lg_new");
    let after = case.snapshot(false);
    let reply = ceremony_with_peer(&case, Ok(()), false).await;
    assert_eq!(reply["error"]["code"], "stale_plan");
    assert_eq!(case.snapshot(false), after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_label_rejects_wildcards_before_prompting() {
    for (field, value) in [
        ("grantee_principal", json!("reserved:*")),
        ("actions", json!(["*"])),
    ] {
        let mut case = Case::new(manifest::ADMIN_GRANT_LABEL_OP);
        case.params[field] = value;
        let before = case.snapshot(false);
        let reply = ceremony_with_peer(&case, Ok(()), false).await;
        assert!(
            reply["error"].is_object() && reply["error"]["code"] != "stale_plan",
            "{reply}"
        );
        assert_eq!(case.snapshot(false), before);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn labeled_binding_ticket_names_holders_and_only_applies_its_preview() {
    let mut case = Case::new(manifest::ADMIN_ISSUE_TICKET_OP);
    install_catalog_manifest(
        case.state.store(),
        include_str!("../../../catalog/github_actions.jsonc"),
    );
    let db = rusqlite::Connection::open(&case.path).unwrap();
    db.execute("INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,action_selectors,created_at_ms)
                VALUES ('lg_existing','direct','reserved:basal','github','poll','[\"list_workflow_runs\"]',1)", []).unwrap();
    case.params = json!({"app_key":"github_actions","connection_id":"actions", "credential_id":"apikey:github",
        "action_selectors":["list_workflow_runs"],"dry_run":true});
    let preview = ceremony_with_peer(&case, Ok(()), false).await;
    assert_eq!(
        preview["result"]["binding_labels"]["labels"],
        json!(["github"])
    );
    assert_eq!(
        preview["result"]["binding_labels"]["grants"][0]["grantee_principal"],
        "reserved:basal"
    );
    case.params["dry_run"] = json!(false);
    case.params["plan_digest"] = preview["result"]["plan_digest"].clone();
    let result = ceremony_with_peer_edit(&case, Ok(()), true, |prompt| {
        assert!(
            prompt.summary.contains("github") && prompt.summary.contains("basal"),
            "{}",
            prompt.summary
        );
        assert!(prompt
            .summary
            .contains(case.params["plan_digest"].as_str().unwrap()));
    })
    .await;
    assert!(result["result"]["ticket_id"].is_string(), "{result}");
    assert_eq!(
        case.state
            .store()
            .connection_labels("direct", "actions")
            .unwrap(),
        ["github".into()].into()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn previews_never_request_confirmation() {
    for method in [
        manifest::ADMIN_WIDEN_CEILING_OP,
        manifest::ADMIN_REBIND_CREDENTIAL_OP,
        manifest::GITHUB_IMPORT_OP,
        manifest::GITHUB_BIND_OP,
        manifest::GITHUB_GRANT_OP,
        manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,
        manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP,
        manifest::ADMIN_ADD_WEB_SEARCH_PROVIDER_OP,
        manifest::ADMIN_ADD_WRITE_CONNECTION_OP,
        manifest::ADMIN_ADD_POLL_CONNECTION_OP,
        manifest::ADMIN_WIDEN_AND_GRANT_OP,
        manifest::ADMIN_LABEL_ADD_OP,
        manifest::ADMIN_GRANT_LABEL_OP,
        manifest::ADMIN_ONBOARD_GITHUB_BOT_OP,
    ] {
        for explicit_preview in [true, false] {
            let mut case = Case::new(method);
            let field = if method == manifest::ADMIN_REBIND_CREDENTIAL_OP {
                "apply"
            } else {
                "dry_run"
            };
            case.params.as_object_mut().unwrap().remove(field);
            if explicit_preview {
                case.params[field] = Value::Bool(field != "apply");
            }
            let before = case.snapshot(false);
            let response = ceremony_with_peer(&case, Err("operator_declined"), false).await;
            assert!(response.get("result").is_some(), "{method}: {response}");
            assert_eq!(
                case.snapshot(false),
                before,
                "{method} preview changed authority"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ungated_ceremonies_never_request_confirmation() {
    for effect in ["block", "ask_first"] {
        let mut case = Case::new(manifest::ADMIN_SET_POLICY_OP);
        case.params["effect"] = json!(effect);
        assert!(ceremony_with_peer(&case, Err("operator_declined"), false)
            .await
            .get("result")
            .is_some());
    }
    let mut case = Case::new(manifest::ADMIN_GRANT_OP);
    for (method, params) in [
        (
            manifest::ADMIN_LIST_GRANTS_OP,
            json!({"connection_id":CONNECTION}),
        ),
        (
            manifest::ADMIN_LIST_POLICIES_OP,
            json!({"connection_id":CONNECTION}),
        ),
        (
            manifest::ADMIN_REVIEW_ACTION_OP,
            json!({"connection_id":CONNECTION,"action":"search"}),
        ),
        // A first monthly limit, the same one again and a lower one.
        (
            manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,
            json!({"provider":"exa","count":100,"dry_run":false}),
        ),
        (
            manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,
            json!({"provider":"exa","count":100,"dry_run":false}),
        ),
        (
            manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,
            json!({"provider":"exa","count":99,"dry_run":false}),
        ),
        // With a monthly limit, calls per minute only protect the provider from
        // bursts.
        (
            manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP,
            json!({"backend":"exa","per_caller_per_minute":100,"per_backend_per_minute":200,"dry_run":false}),
        ),
        (relay::STATUS_OP, json!({})),
        (
            manifest::ADMIN_DELETE_CONNECTION_OP,
            json!({"connection_id":CONNECTION}),
        ),
    ] {
        case.method = method;
        case.params = params;
        let response = ceremony_with_peer(&case, Err("operator_declined"), false).await;
        assert!(response.get("result").is_some(), "{method}: {response}");
    }
    let mut case = Case::new(manifest::GITHUB_BIND_OP);
    for (method, params) in [
        (manifest::GITHUB_PROBE_OP, json!({"app_handle_id":HANDLE})),
        (
            manifest::GITHUB_UNBIND_OP,
            json!({"app_handle_id":HANDLE,"repository":"org/one"}),
        ),
    ] {
        case.method = method;
        case.params = params;
        let response = ceremony_with_peer(&case, Err("operator_declined"), false).await;
        assert!(response.get("result").is_some(), "{method}: {response}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_a_repository_from_a_bot_asks_and_names_both() {
    let mut case = Case::new(manifest::GITHUB_BIND_OP);
    case.method = manifest::GITHUB_UNBIND_OP;
    case.params = json!({"app_handle_id":HANDLE,"repository":"org/one","dry_run":false});
    let bound = || {
        let (_, repositories) = case
            .state
            .store()
            .github_handle_and_bindings(HANDLE)
            .unwrap()
            .unwrap();
        repositories
    };
    let asks = |request: &OperatorConfirmRequest| {
        assert_eq!(
            request.summary,
            "Stop the GitHub bot of agent-confirm from working in org/one"
        );
    };
    let before = case.snapshot(false);
    for (reason, code) in [
        ("operator_declined", "operator_confirmation_declined"),
        (
            "operator_presence_unavailable",
            "operator_confirmation_unavailable",
        ),
    ] {
        let refused = ceremony_with_peer_edit(&case, Err(reason), true, asks).await;
        assert_eq!(refused["error"]["code"], code, "{refused}");
        assert_eq!(case.snapshot(false), before);
    }
    // The bot's repositories change while the person answers.
    let late = ceremony_with_peer_edit(&case, Ok(()), true, |_| {
        let bind = plexus_core::github::control::bind(
            case.state.store(),
            "direct",
            HANDLE,
            &["org/two".to_owned()],
            &Installation,
            false,
        );
        bind.unwrap();
    })
    .await;
    assert_eq!(late["error"]["code"], "stale_plan", "{late}");
    assert_eq!(bound(), ["org/one", "org/two"]);

    let applied = ceremony_with_peer_edit(&case, Ok(()), true, asks).await;
    assert_eq!(applied["result"]["remove"], json!(["org/one"]), "{applied}");
    assert_eq!(bound(), ["org/two"]);
    let gone = ceremony_with_peer(&case, Err("operator_declined"), false).await;
    let code = gone["error"]["code"].as_str().unwrap();
    assert!(code.starts_with("repo_not_bound_to_handle"), "{gone}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmation_fails_closed_on_disconnect_malformed_reply_and_deadline() {
    let pending = Arc::new(PendingControlReplies::default());
    let question = operator_confirmation::Question::plain("mint one grant");
    let (writer, frames) = mpsc::channel(1);
    drop(frames);
    let refusal = operator_confirmation::confirm(
        manifest::ADMIN_GRANT_OP,
        &question,
        route(),
        &writer,
        &pending,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal.code, "operator_confirmation_unavailable");

    let (writer, mut frames) = mpsc::channel(1);
    let request = operator_confirmation::confirm(
        manifest::ADMIN_GRANT_OP,
        &question,
        route(),
        &writer,
        &pending,
    );
    let malformed_peer = async {
        let frame = recv_within(
            frames.recv(),
            crate::bounded::HANG_GUARD,
            "confirmation request",
        )
        .await;
        let reply = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Response,
            wire::control_flags(),
            0,
            0,
            frame.header.corr,
            br#"{"op":"operator.confirm","outcome":"maybe"}"#.to_vec(),
        )
        .unwrap();
        assert!(pending.complete(reply));
    };
    let (result, ()) = tokio::join!(request, malformed_peer);
    assert_eq!(
        result.unwrap_err().code,
        "operator_confirmation_unavailable"
    );

    let request = operator_confirmation::confirm_with_timeout(
        manifest::ADMIN_GRANT_OP,
        &question,
        route(),
        &writer,
        &pending,
        std::time::Duration::from_millis(20),
    );
    let silent_peer = async {
        let frame = recv_within(
            frames.recv(),
            crate::bounded::HANG_GUARD,
            "confirmation request",
        )
        .await;
        let cancel = recv_within(
            frames.recv(),
            crate::bounded::HANG_GUARD,
            "confirmation withdrawal",
        )
        .await;
        assert_eq!(
            (cancel.header.ty, cancel.header.corr),
            (FrameType::Cancel, frame.header.corr)
        );
        assert!(
            !pending.complete(answer(&frame, Ok(()))),
            "a late approval cannot authorize another write"
        );
    };
    let (result, ()) = tokio::join!(request, silent_peer);
    assert_eq!(
        result.unwrap_err().code,
        "operator_confirmation_unavailable"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_read_upgrade_confirmation_and_preview_are_fenced() {
    for all in [false, true] {
        let mut case = Case::new(manifest::GITHUB_GRANT_OP);
        case.params = json!({"kind":"read","module":"reserved:basal","actions":["github.repo.get"],"dry_run":true});
        if all {
            case.params["all_handles"] = json!(true);
        } else {
            case.params["app_handle_id"] = json!(HANDLE);
        }
        let db = rusqlite::Connection::open(&case.path).unwrap();
        db.execute(
            "DELETE FROM catalog_actions WHERE name='github.repo.get'",
            [],
        )
        .unwrap();
        let before = case.snapshot(true);
        let preview = ceremony_with_peer(&case, Err("operator_declined"), false).await;
        assert!(preview.get("result").is_some(), "{preview}");
        assert_eq!(
            case.snapshot(true),
            before,
            "read preview must write no audit or catalog rows"
        );
        case.params["dry_run"] = json!(false);
        for (reason, code) in [
            ("operator_declined", "operator_confirmation_declined"),
            (
                "unsupported_control_frame",
                "operator_confirmation_unavailable",
            ),
        ] {
            let before = case.snapshot(false);
            let reply = ceremony_with_peer(&case, Err(reason), true).await;
            assert_eq!(reply["error"]["code"], code, "{reply}");
            assert_eq!(case.snapshot(false), before);
            let count: i64 = db.query_row("SELECT count(*) FROM audit_journal WHERE gate='operator_confirmation' AND reason_code=?1", [code], |row| row.get(0)).unwrap();
            assert_eq!(count, 1);
        }
        let applied = ceremony_with_peer(&case, Ok(()), true).await;
        assert!(applied.get("result").is_some(), "{applied}");
        let before = case.snapshot(true);
        let no_op = ceremony_with_peer(&case, Ok(()), true).await;
        assert!(no_op.get("result").is_some(), "{no_op}");
        assert_eq!(
            case.snapshot(true),
            before,
            "read no-op must change nothing"
        );
    }
}
