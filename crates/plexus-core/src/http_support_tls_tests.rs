use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::AsyncReadExt;

use super::{
    classify_reqwest_error, client_builder, reqwest_error_cause, ConnectProblem, HttpAttemptFailure,
};

const CA_PEM: &[u8] = include_bytes!("../tests/fixtures/computer-tls/ca.pem");
const LOCALHOST_CERT: &[u8] = include_bytes!("../tests/fixtures/computer-tls/localhost-cert.der");
const LOCALHOST_KEY: &[u8] = include_bytes!("../tests/fixtures/computer-tls/localhost-key.der");
const WRONG_NAME_CERT: &[u8] = include_bytes!("../tests/fixtures/computer-tls/wrong-name-cert.der");
const WRONG_NAME_KEY: &[u8] = include_bytes!("../tests/fixtures/computer-tls/wrong-name-key.der");
const UNKNOWN_CERT: &[u8] = include_bytes!("../tests/fixtures/computer-tls/unknown-cert.der");
const UNKNOWN_KEY: &[u8] = include_bytes!("../tests/fixtures/computer-tls/unknown-key.der");

/// Local HTTPS server on `localhost` that offers HTTP/2 first, then HTTP/1.1.
/// Handshake errors from clients that refuse its certificate end only that
/// connection, never the test process, and never fail a server thread.
struct TlsHttpServer {
    url: String,
    alpn: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl TlsHttpServer {
    fn start(cert_der: &[u8], key_der: &[u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!(
            "https://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )
        .unwrap();
        // Prefer HTTP/2 so selecting HTTP/1.1 proves the client did not offer `h2`.
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        let alpn = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&alpn);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => serve_tls_http(socket, &config, &observed),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::park_timeout(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            alpn,
            stop,
            worker: Some(worker),
        }
    }
}

fn serve_tls_http(
    socket: TcpStream,
    config: &Arc<rustls::ServerConfig>,
    observed: &Arc<Mutex<Vec<Option<Vec<u8>>>>>,
) {
    let _ = socket.set_nonblocking(false);
    let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = socket.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(connection) = rustls::ServerConnection::new(Arc::clone(config)) else {
        return;
    };
    let mut stream = rustls::StreamOwned::new(connection, socket);
    let mut request = Vec::new();
    let mut byte = [0_u8; 1];
    while !request.ends_with(b"\r\n\r\n") && request.len() < 16_384 {
        match stream.read(&mut byte) {
            Ok(1) => request.push(byte[0]),
            _ => return,
        }
    }
    let selected = stream.conn.alpn_protocol().map(<[u8]>::to_vec);
    observed.lock().unwrap().push(selected);
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    if stream.write_all(reply).is_ok() {
        let _ = stream.flush();
        stream.conn.send_close_notify();
        let _ = stream.flush();
    }
}

impl Drop for TlsHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Pin the exact ClientHello ALPN list, not just which protocol a server picks.
#[tokio::test]
async fn vendor_https_alpn_offers_only_http11() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("https://{}/", listener.local_addr().unwrap());
    let request = tokio::task::spawn_blocking(move || {
        let client = client_builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert!(client.get(endpoint).send().is_err());
    });
    let observe = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        let mut buffer = [0_u8; 4096];
        loop {
            let len = socket.read(&mut buffer).await.unwrap();
            assert_ne!(len, 0, "client closed before sending its ClientHello");
            let mut bytes = &buffer[..len];
            while !bytes.is_empty() {
                assert_ne!(acceptor.read_tls(&mut bytes).unwrap(), 0);
                if let Some(accepted) = acceptor.accept().unwrap() {
                    let alpn: Vec<Vec<u8>> = accepted
                        .client_hello()
                        .alpn()
                        .map(|protocols| protocols.map(<[u8]>::to_vec).collect())
                        .unwrap_or_default();
                    return alpn;
                }
            }
        }
    };
    let alpn = tokio::time::timeout(Duration::from_secs(15), observe)
        .await
        .expect("client sent a complete ClientHello on loopback");
    assert_eq!(alpn, vec![b"http/1.1".to_vec()]);
    request.await.unwrap();
}

/// `SSL_CERT_FILE` replaces the computer's list, and `cortexkit-tls` keeps its
/// computer list in a process-wide singleton. Each child therefore gets its own
/// process with `SSL_CERT_FILE` fixed before any TLS handshake runs.
#[test]
fn vendor_https_accepts_computer_root_and_refuses_unknown_and_wrong_name() {
    const TEST: &str = "http_support::tls_tests::vendor_https_accepts_computer_root_and_refuses_unknown_and_wrong_name";
    const CHILD: &str = "PLEXUS_HTTP_COMPUTER_TLS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let pem = crate::test_scratch::Scratch::file("http-computer-tls", "ca.pem");
        std::fs::write(pem.path(), CA_PEM).unwrap();
        let pem_path = pem.path().to_string_lossy().into_owned();
        crate::bounded::child_test_output(
            TEST,
            &[
                (CHILD, "1"),
                ("SSL_CERT_FILE", pem_path.as_str()),
                ("SSL_CERT_DIR", ""),
            ],
            "HTTP computer-list TLS child",
        );
        return;
    }

    // 1. An issuer neither in built-in roots nor on the computer's list is refused.
    let unknown = TlsHttpServer::start(UNKNOWN_CERT, UNKNOWN_KEY);
    let client = client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let unknown_err = client
        .get(&unknown.url)
        .send()
        .expect_err("an unknown issuer must be refused");
    let unknown_class = classify_reqwest_error(&unknown_err);
    let unknown_is_connect = unknown_err.is_connect();
    let unknown_cause = reqwest_error_cause(unknown_err);
    assert_eq!(
        (unknown_class, unknown_is_connect),
        (
            HttpAttemptFailure::NoConnection(ConnectProblem::CertificateUntrusted),
            true
        ),
        "unknown issuer classification: {unknown_cause}"
    );
    assert!(
        unknown_cause.contains("UnknownIssuer"),
        "operator-log cause must name the unknown issuer: {unknown_cause}"
    );
    assert!(
        !cortexkit_tls::used_computer_list(),
        "a refused certificate must not mark the computer list as used"
    );
    drop(unknown);

    // 2. An issuer only on the computer's list is accepted, with ALPN unchanged.
    let trusted = TlsHttpServer::start(LOCALHOST_CERT, LOCALHOST_KEY);
    let response = client
        .get(&trusted.url)
        .send()
        .expect("computer-list root must be accepted");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.version(), reqwest::Version::HTTP_11);
    assert_eq!(response.text().unwrap(), "ok");
    assert!(
        cortexkit_tls::used_computer_list(),
        "acceptance via the computer's list must be recorded"
    );
    let negotiated: Vec<_> = trusted.alpn.lock().unwrap().clone();
    assert_eq!(
        negotiated,
        vec![Some(b"http/1.1".to_vec())],
        "server prefers h2; client must still negotiate http/1.1"
    );
    drop(trusted);

    // 3. A wrong name signed by the computer-list authority is still refused:
    // falling back to another root list never relaxes hostname verification.
    let wrong_name = TlsHttpServer::start(WRONG_NAME_CERT, WRONG_NAME_KEY);
    let wrong_err = client
        .get(&wrong_name.url)
        .send()
        .expect_err("a certificate for another name must be refused");
    let wrong_class = classify_reqwest_error(&wrong_err);
    let wrong_cause = reqwest_error_cause(wrong_err);
    assert_eq!(
        wrong_class,
        HttpAttemptFailure::NoConnection(ConnectProblem::CertificateWrongHost),
        "wrong name classification: {wrong_cause}"
    );
    assert!(
        wrong_cause.contains("not valid for name"),
        "operator-log cause must name the hostname mismatch: {wrong_cause}"
    );
    drop(wrong_name);
}
