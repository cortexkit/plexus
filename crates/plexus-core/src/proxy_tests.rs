//! Every connection that Plexus opens to a service takes the computer's proxy, and
//! a failure there says so without having sent anything.
//!
//! The service is one TLS server on loopback for a name that no name server knows.
//! Only a proxy that gets that name leads to it.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;

use crate::connect_problem::ConnectProblem;
use crate::mcp_remote::{McpConnection, McpRemoteConfig, McpRemoteError, McpRemoteTransport};
use crate::rest_api::{RestConfig, RestTransport};
use crate::test_http::FixedRequestServer;
use crate::transport::{
    DispatchConsent, Retryability, TransmissionState, Transport, TransportRequest,
    TransportResponse,
};
use crate::ResolvedCredential;

use proxies::{start_service, Answer, Kind, TestProxy, CA_PEM, SERVICE, SIGN_IN, SIGN_IN_BASE64};

#[path = "../tests/support/proxies.rs"]
mod proxies;

/// Run `test` again in a process of its own, where it may set the variables and
/// trusts the service's certificate. Returns whether this is that process.
fn in_child(test: &str) -> bool {
    const CHILD: &str = "PLEXUS_PROXY_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let pem = crate::test_scratch::Scratch::file("proxy-tls", "ca.pem");
    std::fs::write(pem.path(), CA_PEM).unwrap();
    crate::bounded::child_test_output(
        &format!("proxy_tests::{test}"),
        &[
            (CHILD, "1"),
            ("SSL_CERT_FILE", &pem.path().to_string_lossy()),
            ("SSL_CERT_DIR", ""),
        ],
        test,
    );
    false
}

fn request(action: &str) -> TransportRequest {
    TransportRequest {
        request_id: "request".into(),
        connection_id: "connection".into(),
        action: action.into(),
        args: json!({}),
        input_schema: None,
        credential_fingerprint: "fingerprint".into(),
        consent: DispatchConsent::None,
        vendor_approval: Default::default(),
    }
}

fn credential() -> ResolvedCredential {
    ResolvedCredential::new(b"service-key".to_vec(), None, 1)
}

fn rest(base_url: String) -> RestTransport {
    rest_with(base_url, Duration::from_secs(10))
}

fn rest_with(base_url: String, connect_timeout: Duration) -> RestTransport {
    let mut config = RestConfig::new(base_url).with_actions(
        [(
            "create".to_string(),
            serde_json::from_value(json!({"method":"POST","path":"/things","args_schema":{}}))
                .unwrap(),
        )]
        .into(),
    );
    config.connect_timeout = connect_timeout;
    RestTransport::new(config)
}

fn assert_no_sign_in(label: &str, text: &str) {
    for secret in [SIGN_IN.0, SIGN_IN.1, SIGN_IN_BASE64] {
        assert!(!text.contains(secret), "{label}: {text}");
    }
}

#[test]
fn rest_mcp_and_the_app_list_go_through_the_proxy() {
    if !in_child("rest_mcp_and_the_app_list_go_through_the_proxy") {
        return;
    }
    let (port, requests) = start_service(proxies::TRUSTED);
    let asked_for = format!("{SERVICE}:443");
    // The same clients go on when the setting changes, without a restart.
    let rest = rest(format!("https://{SERVICE}"));
    let mcp = McpRemoteTransport::for_test(
        "connection",
        McpRemoteConfig::new(format!("https://{SERVICE}/mcp")),
    );
    for (kind, sign_in) in [
        (Kind::Connect, format!("Basic {SIGN_IN_BASE64}")),
        (Kind::Socks5, format!("{}:{}", SIGN_IN.0, SIGN_IN.1)),
    ] {
        let proxy = TestProxy::start(kind, Answer::LeadTo(port));
        proxies::set_for_everything(&proxy.url());

        let created = rest.dispatch(request("create"), &credential());
        assert_eq!(
            created.response,
            Some(json!({"created":true})),
            "{created:?}"
        );
        assert_eq!(proxy.take_asked(), [asked_for.as_str()]);

        let called = mcp.dispatch(request("write_tool"), &credential());
        assert_eq!(called.response, Some(json!({"ok":true})), "{called:?}");
        let asked = proxy.take_asked();
        assert!(
            !asked.is_empty() && asked.iter().all(|name| *name == asked_for),
            "{asked:?}"
        );

        let listed = crate::github_app_list::read(
            &format!("https://{SERVICE}/repositories"),
            b"service-key",
        );
        assert_eq!(
            listed,
            Ok(crate::github_app_list::AppRepositoryList::default())
        );
        assert_eq!(proxy.take_asked(), [asked_for.as_str()]);

        let signed_in = proxy.take_signed_in();
        assert!(
            !signed_in.is_empty() && signed_in.iter().all(|got| *got == sign_in),
            "{signed_in:?}"
        );
    }
    assert!(requests.load(Ordering::SeqCst) > 0);
    assert_no_sign_in("transports", &format!("{rest:?} {mcp:?}"));
}

#[test]
fn a_service_on_this_computer_is_reached_directly() {
    if !in_child("a_service_on_this_computer_is_reached_directly") {
        return;
    }
    let proxy = TestProxy::start(Kind::Connect, Answer::Refuse(403));
    proxies::set_for_everything(&proxy.url());
    let (url, server) = FixedRequestServer::start(1, "loopback service", |_, _| {
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into()
    });
    let reply = rest(url).dispatch(request("create"), &credential());
    server.join().unwrap();
    assert_eq!(reply.response, Some(json!({})), "{reply:?}");
    assert_eq!(proxy.take_asked(), [""; 0]);
}

/// Each failure is a write that wasn't sent, says its cause, and leaves no trace of
/// the proxy's sign-in.
#[test]
fn a_failing_proxy_or_certificate_is_not_sent_and_says_why() {
    if !in_child("a_failing_proxy_or_certificate_is_not_sent_and_says_why") {
        return;
    }
    let (port, requests) = start_service(proxies::TRUSTED);
    let (untrusted, untrusted_requests) = start_service(proxies::UNTRUSTED);
    let proxy = |kind, answer| TestProxy::start(kind, answer).url();
    for (label, url, problem) in [
        (
            "407",
            proxy(Kind::Connect, Answer::Refuse(407)),
            ConnectProblem::ProxySignIn,
        ),
        (
            "403",
            proxy(Kind::Connect, Answer::Refuse(403)),
            ConnectProblem::ProxyRefused,
        ),
        (
            "SOCKS5 refusal",
            proxy(Kind::Socks5, Answer::Refuse(2)),
            ConnectProblem::ProxyRefused,
        ),
        (
            "not there",
            proxies::missing_proxy_url(),
            ConnectProblem::ProxyUnreachable,
        ),
        (
            "unusable setting",
            format!("socks4://{}:{}@127.0.0.1:{port}", SIGN_IN.0, SIGN_IN.1),
            ConnectProblem::ProxyUnreachable,
        ),
        (
            // Every program's address parser reads this as a broken IPv4 address.
            "address that reqwest can't read",
            format!("http://{}:{}@999.0.0.1:8080", SIGN_IN.0, SIGN_IN.1),
            ConnectProblem::ProxyUnreachable,
        ),
        (
            "untrusted certificate",
            proxy(Kind::Connect, Answer::LeadTo(untrusted)),
            ConnectProblem::CertificateUntrusted,
        ),
    ] {
        proxies::set_for_everything(&url);
        let logs = crate::test_log_capture::capture_logs(|| {
            let rest = rest(format!("https://{SERVICE}"));
            let not_sent = rest.dispatch(request("create"), &credential());
            assert_not_sent(label, &not_sent, problem);

            let config = McpRemoteConfig::new(format!("https://{SERVICE}/mcp"));
            let mcp = McpRemoteTransport::for_test("connection", config.clone());
            let not_sent = mcp.dispatch(request("write_tool"), &credential());
            assert_not_sent(label, &not_sent, problem);

            let connection = McpConnection {
                connection_id: "connection".into(),
                config,
            };
            let error = mcp.discover(&connection, &credential()).err().unwrap();
            assert_eq!(error, McpRemoteError::NoConnection(problem), "{label}");
            assert!(error.to_string().ends_with(problem.cause()), "{error}");

            let error = crate::github_app_list::read(
                &format!("https://{SERVICE}/repositories"),
                b"service-key",
            )
            .unwrap_err();
            assert_eq!(
                error,
                crate::github_app_list::AppListError::Failed(problem.code().into()),
                "{label}"
            );
            assert_no_sign_in(label, &format!("{rest:?} {mcp:?} {not_sent:?} {error:?}"));
        });
        assert!(logs.contains("REST transport failed"), "{label}: {logs}");
        assert!(
            logs.contains("MCP HTTP transport failed"),
            "{label}: {logs}"
        );
        assert_no_sign_in(label, &logs);
    }
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    assert_eq!(untrusted_requests.load(Ordering::SeqCst), 0);
}

/// The connection's own time limit ends this one, and an error for that names
/// nobody.
#[test]
fn a_proxy_that_never_answers_is_named_and_nothing_was_sent() {
    if !in_child("a_proxy_that_never_answers_is_named_and_nothing_was_sent") {
        return;
    }
    let silent = TestProxy::start(Kind::Connect, Answer::Silence);
    proxies::set_for_everything(&silent.url());
    let limit = Duration::from_secs(1);
    let problem = ConnectProblem::ProxyUnreachable;

    let rest = rest_with(format!("https://{SERVICE}"), limit);
    let not_sent = rest.dispatch(request("create"), &credential());
    assert_not_sent("REST", &not_sent, problem);

    let mut config = McpRemoteConfig::new(format!("https://{SERVICE}/mcp"));
    config.connect_timeout = limit;
    let not_sent = McpRemoteTransport::for_test("connection", config)
        .dispatch(request("write_tool"), &credential());
    assert_not_sent("MCP", &not_sent, problem);

    let list =
        crate::github_app_list::read(&format!("https://{SERVICE}/repositories"), b"service-key");
    assert_eq!(
        list,
        Err(crate::github_app_list::AppListError::Failed(
            problem.code().into()
        ))
    );
}

fn assert_not_sent(label: &str, response: &TransportResponse, problem: ConnectProblem) {
    assert_eq!(
        (
            response.transmission,
            response.retryability,
            response.error_code.as_deref(),
            response.error_message.as_deref(),
        ),
        (
            TransmissionState::NotSent,
            Retryability::AutoRetryable,
            Some("transport_transient"),
            Some(problem.text()),
        ),
        "{label}"
    );
}
