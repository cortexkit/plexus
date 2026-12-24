//! The relay's connection takes the computer's proxy, and a failure there names it.

use std::sync::Arc;

use super::tls_tests::{
    TlsWsServer, CA_PEM, UNKNOWN_CERT, UNKNOWN_KEY, WRONG_NAME_CERT, WRONG_NAME_KEY,
};
use super::{dial, run_connections, ConnectProblem, Failure, RoleLease, Source};
use plexus_core::StubCredentialSource;
use proxies::{Answer, Kind, TestProxy, SIGN_IN, SIGN_IN_BASE64};
use tokio::net::TcpListener;

#[path = "../../plexus-core/tests/support/proxies.rs"]
mod proxies;

/// The certificate behind it is for this name, and only a proxy leads there.
const RELAY: &str = "wss://wrong.example/v1/relay/github/ws";

fn in_child(test: &str) -> bool {
    const CHILD: &str = "PLEXUS_RELAY_PROXY_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let pem = plexus_core::test_scratch::Scratch::file("relay-proxy-tls", "ca.pem");
    std::fs::write(pem.path(), CA_PEM).unwrap();
    crate::bounded::child_test_output(
        &format!("relay::proxy_tests::{test}"),
        &[
            (CHILD, "1"),
            ("SSL_CERT_FILE", &pem.path().to_string_lossy()),
            ("SSL_CERT_DIR", ""),
        ],
        test,
    );
    false
}

fn port_of(server: &TlsWsServer) -> u16 {
    let port = server.url.split([':', '/']).nth(4).unwrap();
    port.parse().unwrap()
}

#[tokio::test]
async fn the_relay_goes_through_the_proxy() {
    if !in_child("the_relay_goes_through_the_proxy") {
        return;
    }
    let relay = TlsWsServer::start(WRONG_NAME_CERT, WRONG_NAME_KEY);
    let home = Arc::new(RoleLease::test_admitted());
    for (kind, sign_in) in [
        (Kind::Connect, format!("Basic {SIGN_IN_BASE64}")),
        (Kind::Socks5, format!("{}:{}", SIGN_IN.0, SIGN_IN.1)),
    ] {
        let proxy = TestProxy::start(kind, Answer::LeadTo(port_of(&relay)));
        proxies::set_for_everything(&proxy.url());
        let socket = dial(RELAY, b"opaque-token", &home).await;
        assert!(socket.is_ok(), "{:?}", socket.err());
        assert_eq!(proxy.take_asked(), ["wrong.example:443"]);
        assert_eq!(proxy.take_signed_in(), [sign_in]);
    }
}

#[tokio::test]
async fn a_relay_on_this_computer_is_reached_directly() {
    if !in_child("a_relay_on_this_computer_is_reached_directly") {
        return;
    }
    let proxy = TestProxy::start(Kind::Connect, Answer::Refuse(403));
    proxies::set_for_everything(&proxy.url());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let home = Arc::new(RoleLease::test_admitted());
    let (socket, accepted) = tokio::join!(dial(&url, b"opaque-token", &home), async {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio_tungstenite::accept_async(tcp).await
    });
    assert!(socket.is_ok() && accepted.is_ok(), "{:?}", socket.err());
    assert_eq!(proxy.take_asked(), [""; 0]);
}

#[tokio::test]
async fn a_failing_proxy_or_certificate_is_named() {
    if !in_child("a_failing_proxy_or_certificate_is_named") {
        return;
    }
    let untrusted = TlsWsServer::start(UNKNOWN_CERT, UNKNOWN_KEY);
    let home = Arc::new(RoleLease::test_admitted());
    let proxy = |kind, answer| TestProxy::start(kind, answer).url();
    for (url, problem) in [
        (
            proxy(Kind::Connect, Answer::Refuse(407)),
            ConnectProblem::ProxySignIn,
        ),
        (
            proxy(Kind::Connect, Answer::Refuse(403)),
            ConnectProblem::ProxyRefused,
        ),
        (
            proxy(Kind::Socks5, Answer::Refuse(2)),
            ConnectProblem::ProxyRefused,
        ),
        (
            proxies::missing_proxy_url(),
            ConnectProblem::ProxyUnreachable,
        ),
        (
            format!("socks4://{}:{}@127.0.0.1:1", SIGN_IN.0, SIGN_IN.1),
            ConnectProblem::ProxyUnreachable,
        ),
        (
            proxy(Kind::Connect, Answer::LeadTo(port_of(&untrusted))),
            ConnectProblem::CertificateUntrusted,
        ),
    ] {
        proxies::set_for_everything(&url);
        let failure = dial(RELAY, b"opaque-token", &home).await.err();
        assert_eq!(failure, Some(Failure::Unreachable(problem)));
    }
}

/// With a paused clock the wait for the answer passes at once. The outer limit must
/// not come first, because then nobody would be named.
#[tokio::test(start_paused = true)]
async fn a_proxy_that_never_answers_is_named() {
    if !in_child("a_proxy_that_never_answers_is_named") {
        return;
    }
    let silent = TestProxy::start(Kind::Connect, Answer::Silence);
    proxies::set_for_everything(&silent.url());
    let home = Arc::new(RoleLease::test_admitted());
    let failure = dial(RELAY, b"opaque-token", &home).await.err();
    assert_eq!(
        failure,
        Some(Failure::Unreachable(ConnectProblem::ProxyUnreachable))
    );
}

/// What the person reads while the relay's loop can't get through, and that it goes
/// once it does.
#[tokio::test]
async fn health_and_status_name_the_proxy_until_the_relay_answers() {
    if !in_child("health_and_status_name_the_proxy_until_the_relay_answers") {
        return;
    }
    let wants_sign_in = TestProxy::start(Kind::Connect, Answer::Refuse(407));
    proxies::set_for_everything(&wants_sign_in.url());
    let (_scratch, store) = crate::bus::tests::test_store("relay-proxy-health");
    let health = crate::health::HealthState::new();
    let relay = run_connections(
        Source::Github,
        RELAY,
        store,
        Arc::new(StubCredentialSource::with_default_success(
            b"opaque-token".to_vec(),
        )),
        Arc::new(RoleLease::test_admitted()),
        &health.relay,
        false,
    );
    let named = async {
        while health.relay.unreachable_note().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        () = relay => panic!("the relay's loop stopped"),
        named = tokio::time::timeout(crate::bounded::HANG_GUARD, named) => named.unwrap(),
    }
    let source = health.relay.status()["sources"][0].clone();
    assert_eq!(source["state"], "reconnecting");
    assert_eq!(
        source["message"],
        "Plexus lost its connection to the relay and is reconnecting. The proxy that this \
         computer is set to use wants a sign-in. Ask whoever runs your network to let CortexKit \
         through without one."
    );
    let report = health.report();
    let subc_protocol::session::ModuleControlResponse::HealthCheck { status, detail, .. } = report
    else {
        panic!("expected health check");
    };
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(
        detail.as_deref(),
        Some(
            "notices from GitHub can't come in through CortexKit's server: this computer's proxy \
             wants a sign-in"
        )
    );

    health.relay.connected("stream".into(), None);
    assert_eq!(health.relay.unreachable_note(), None);
    assert!(health.relay.status()["sources"][0]["message"].is_null());
}
