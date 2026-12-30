use super::*;
use crate::credentials::{CkcredCredentialSource, CkcredRouteError, CkcredRoutePeer};
use crate::test_http::KeepAliveServer;
use crate::test_scratch::{open_store, Scratch};
use crate::{CatalogActionInput, McpRemoteConfig, McpRemoteTransport};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const CONNECTION: &str = "installed-gmail";
const ACTION: &str = "get_message";
const OWNER: &str = "direct";
const CREDENTIAL: &str = "oauth:checked-account";
const ACCOUNT: &str = "google-account-1";
const SUBJECT: &str = "Private invoice for example.org";
const SENDER: &str = "reader@example.org";
const BODY: &str = "Here is a private payment reminder";
const MESSAGE: &str = "message_911_made_up";
const DATE: &str = "Wed, 30 Dec 2026 10:11:12 GMT";

struct Vault {
    account: Option<&'static str>,
    reports: std::sync::mpsc::Sender<Value>,
    during_get: Box<dyn Fn() + Send + Sync>,
}

impl CkcredRoutePeer for Vault {
    fn call(&self, operation: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(params["credential_id"], CREDENTIAL);
        if operation == "credential.report_auth_failure" {
            let _ = self.reports.send(params);
            return Ok(json!({"result": {}}));
        }
        assert_eq!(operation, "credential.get_scoped");
        (self.during_get)();
        let mut result = json!({"credential_id": CREDENTIAL, "payload": [65], "record_version": 1});
        if let Some(account) = self.account {
            result["account_id"] = json!(account);
        }
        Ok(json!({"result": result}))
    }
}

type Engine = GovernanceEngine<CkcredCredentialSource<Vault>, McpRemoteTransport>;

struct Fixture {
    store: Arc<PlexusStore>,
    path: Scratch,
}

impl Fixture {
    fn new() -> Self {
        let path = Scratch::database("assigned-mail");
        let store = Arc::new(
            open_store(&crate::storage::plexus_store_descriptor(
                path.to_string_lossy(),
            ))
            .unwrap(),
        );
        store
            .insert_connection(OWNER, CONNECTION, "ck__google-gmail", "active", &json!({}))
            .unwrap();
        store
            .upsert_catalog_action(&CatalogActionInput {
                connection_id: CONNECTION.into(),
                principal: OWNER.into(),
                name: ACTION.into(),
                title: None,
                schema: json!({"type":"object"}),
                schema_hash: "read-pin".into(),
                risk: "read".into(),
                severity: "s1".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
        store.sql_for_test(|conn| {
            conn.execute(
                "INSERT INTO catalog_plugin_installs
                    (package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id)
                 VALUES (?1, '1.0.0', 'manifest', 'archive', 'ck__google-gmail', ?2, 'one')",
                (GMAIL_PACKAGE, CONNECTION),
            )?;
            let credential = [b"plexus:vault-reference:v1\0".as_slice(), CREDENTIAL.as_bytes()].concat();
            conn.execute("UPDATE connections SET credential_binding=?1 WHERE connection_id=?2", (credential, CONNECTION))?;
            conn.execute("UPDATE catalog_actions SET tool_annotations_hash='read' WHERE connection_id=?1", [CONNECTION])?;
            Ok(())
        });
        Self { store, path }
    }

    fn engine(
        &self,
        vendor: &KeepAliveServer,
        account: Option<&'static str>,
        during_get: impl Fn() + Send + Sync + 'static,
    ) -> Engine {
        self.reporting_engine(vendor, account, during_get, std::sync::mpsc::channel().0)
    }

    fn reporting_engine(
        &self,
        vendor: &KeepAliveServer,
        account: Option<&'static str>,
        during_get: impl Fn() + Send + Sync + 'static,
        reports: std::sync::mpsc::Sender<Value>,
    ) -> Engine {
        let config = McpRemoteConfig::new(format!("http://{}/mcp", vendor.address()));
        GovernanceEngine::new(
            self.store.clone(),
            Arc::new(CkcredCredentialSource::new(Arc::new(Vault {
                account,
                reports,
                during_get: Box::new(during_get),
            }))),
            Arc::new(McpRemoteTransport::for_test(CONNECTION, config)),
        )
    }
}

fn switch_off(store: &PlexusStore) {
    // Keep every pin unchanged so the test needs the live tool choice, not
    // just a generation comparison that would otherwise also reject the call.
    store.sql_for_test(|conn| {
        conn.execute(
        "INSERT INTO connection_tool_choices (principal,connection_id,action,off,set_at_ms,set_by)
         VALUES (?1,?2,?3,1,1,'operator')",
        (OWNER, CONNECTION, ACTION),
    )
    });
}

fn mail() -> AssignedMailCall<'static> {
    AssignedMailCall {
        assignment_id: "assigned-example",
        account_id: ACCOUNT,
        action: MailAction::GetMessage,
        arguments: json!({"messageId": MESSAGE, "messageFormat":"PLAIN_TEXT"}),
    }
}

fn http(status: u16, body: &str, extra: &str) -> String {
    format!("HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}", body.len())
}

fn server(
    reply: impl Fn(usize, &Value) -> String + Send + Sync + 'static,
    during_init: impl Fn() + Send + Sync + 'static,
) -> (KeepAliveServer, Arc<AtomicUsize>) {
    let tools = Arc::new(AtomicUsize::new(0));
    let observed = tools.clone();
    let server = KeepAliveServer::start(Duration::from_secs(3), move |wire| {
        let rpc: Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
        match rpc["method"].as_str().unwrap() {
            "server/discover" => http(400, "", ""),
            "initialize" => {
                during_init();
                http(
                    200,
                    &json!({"jsonrpc":"2.0","id":rpc["id"],"result":{}}).to_string(),
                    "",
                )
            }
            "notifications/initialized" => http(202, "", ""),
            "tools/call" => reply(observed.fetch_add(1, Ordering::SeqCst), &rpc),
            _ => panic!("unexpected method"),
        }
    });
    (server, tools)
}

fn successful_reply(_: usize, rpc: &Value) -> String {
    let body = json!({"id":rpc["id"], "result":{"structuredContent":{
        "id":MESSAGE, "subject":SUBJECT, "sender":SENDER, "plaintextBody":BODY,
    }}});
    http(200, &body.to_string(), &format!("Date: {DATE}\r\n"))
}

#[test]
fn assigned_mail_compares_the_account_on_the_actual_scoped_token() {
    let fixture = Fixture::new();
    let (vendor, tools) = server(successful_reply, || {});
    for account in [Some("different-account"), None, Some(ACCOUNT)] {
        let result = fixture
            .engine(&vendor, account, || {})
            .call_assigned_mail(mail());
        if account == Some(ACCOUNT) {
            let reply = result.expect("assigned read without any grants");
            assert_eq!(reply.body["id"], MESSAGE);
            assert_eq!(reply.http_date.as_deref(), Some(DATE));
        } else {
            assert_eq!(result.err(), Some(AccountGone));
            assert_eq!(tools.load(Ordering::SeqCst), 0);
        }
    }
    assert_eq!(tools.load(Ordering::SeqCst), 1);
}

#[test]
fn the_vault_hears_which_version_google_refused() {
    let fixture = Fixture::new();
    let (vendor, _) = server(|_, _| http(401, "{}", ""), || {});
    let (reports, heard) = std::sync::mpsc::channel();
    let engine = fixture.reporting_engine(&vendor, Some(ACCOUNT), || {}, reports);
    let refused = engine.call_assigned_mail(mail());
    assert_eq!(refused.err(), Some(SignInNeeded));
    let report = heard
        .recv_timeout(Duration::from_secs(30))
        .expect("the vault hears of the refusal");
    assert_eq!(report["record_version"], 1);
}

#[test]
fn assigned_mail_refuses_when_the_tool_is_switched_off_before_claim() {
    let fixture = Fixture::new();
    let store = fixture.store.clone();
    let (vendor, tools) = server(successful_reply, || {});
    let result = fixture
        .engine(&vendor, Some(ACCOUNT), move || switch_off(&store))
        .call_assigned_mail(mail());
    assert_eq!(result.err(), Some(PermissionMissing));
    assert_eq!(tools.load(Ordering::SeqCst), 0);
    fixture.store.sql_for_test(|conn| {
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM audit_journal WHERE actor='mail' AND decision='allow'",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            0
        );
        Ok(())
    });
}

#[test]
fn assigned_mail_refuses_when_the_tool_is_switched_off_during_transport_wait() {
    let fixture = Fixture::new();
    let store = fixture.store.clone();
    let (vendor, tools) = server(successful_reply, move || switch_off(&store));
    let result = fixture
        .engine(&vendor, Some(ACCOUNT), || {})
        .call_assigned_mail(mail());
    assert_eq!(result.err(), Some(PermissionMissing));
    assert_eq!(tools.load(Ordering::SeqCst), 0);
}

#[test]
fn assigned_mail_never_records_a_partial_reply_or_a_google_error_message() {
    const TEST: &str = "governance::assigned_mail::tests::assigned_mail_never_records_a_partial_reply_or_a_google_error_message";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = crate::test_http::bounded::child_test_output(
            TEST,
            &[("PLEXUS_LOG_STDERR_CHILD", "1")],
            "private Gmail replies",
        );
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_absent(&output.stderr);
        return;
    }
    crate::test_logging::init_child();
    let fixture = Fixture::new();
    let (vendor, tools) = server(
        |index, rpc| {
            let body = match index {
                0 => return successful_reply(index, rpc),
                1 => {
                    return http(
                        200,
                        &format!(
                            "{{\"id\":{},\"result\":{{\"subject\":\"{SUBJECT}",
                            rpc["id"]
                        ),
                        "",
                    )
                }
                2 => {
                    json!({"id":rpc["id"], "error":{"code":-32603, "message":format!("NOT_FOUND: {SUBJECT}")}})
                }
                3 => {
                    json!({"id":rpc["id"], "result":{"isError":true, "content":[{"type":"text","text":format!("RESOURCE_EXHAUSTED: {SUBJECT}")}]}})
                }
                4 => {
                    json!({"id":rpc["id"], "result":{"isError":true, "structuredContent":{"error":{"status":"NOT_FOUND","message":SUBJECT}}}})
                }
                5 => return http(404, SUBJECT, ""),
                _ => return http(429, SUBJECT, "Retry-After: 120\r\n"),
            };
            http(200, &body.to_string(), "")
        },
        || {},
    );
    let engine = fixture.engine(&vendor, Some(ACCOUNT), || {});
    assert!(engine.call_assigned_mail(mail()).is_ok());
    for expected in [
        AssignedMailRefusal::Unreadable,
        Temporary,
        Temporary,
        AssignedMailRefusal::NotFound,
        Temporary,
        AssignedMailRefusal::Quota,
    ] {
        assert_eq!(engine.call_assigned_mail(mail()).err(), Some(expected));
    }
    assert_eq!(tools.load(Ordering::SeqCst), 7);
    let ordinary = engine.transport().dispatch(
        TransportRequest {
            request_id: "regular-call".into(),
            connection_id: CONNECTION.into(),
            action: ACTION.into(),
            args: json!({}),
            input_schema: None,
            credential_fingerprint: String::new(),
            consent: DispatchConsent::None,
            vendor_approval: Default::default(),
        },
        &ResolvedCredential::anonymous(),
    );
    assert_eq!(ordinary.error_code.as_deref(), Some("throttled"));
    assert!(ordinary.retry_after_ms.is_some_and(|delay| delay > 60_000));
    assert_eq!(tools.load(Ordering::SeqCst), 7);

    let database = rusqlite::Connection::open(fixture.path.path()).unwrap();
    let matching: i64 = database.query_row(
        r#"SELECT count(*) FROM audit_journal a JOIN audit_journal b ON a.request_id=b.request_id
         WHERE a.actor='mail' AND a.decision='allow' AND b.gate='dispatch'
         AND a.action='get_message' AND a.args_redaction_summary='{"assignment_id":"assigned-example"}'
         AND b.result_count=1 AND b.query_text IS NULL"#, [], |row| row.get(0),
    ).unwrap();
    assert_eq!(matching, 1);
    assert_eq!(
        database
            .query_row("SELECT count(*) FROM reservations", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let backup = fixture.path.with_file_name("snapshot.db");
    database
        .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
        .unwrap();
    database
        .execute_batch("PRAGMA wal_checkpoint(FULL)")
        .unwrap();
    for path in [fixture.path.path(), backup.as_path()] {
        assert_absent(&std::fs::read(path).unwrap());
    }
}

fn assert_absent(bytes: &[u8]) {
    for marker in [SUBJECT, SENDER, BODY, MESSAGE] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "private marker escaped"
        );
    }
}
