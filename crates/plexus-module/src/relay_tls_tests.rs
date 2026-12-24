use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_tungstenite::{tungstenite, MaybeTlsStream};
use tracing_subscriber::layer::SubscriberExt;

use super::{dial, ConnectProblem, Failure, RoleLease};

pub(super) const CA_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/ca.pem"
));
const LOCALHOST_CERT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/localhost-cert.der"
));
const LOCALHOST_KEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/localhost-key.der"
));
pub(super) const WRONG_NAME_CERT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/wrong-name-cert.der"
));
pub(super) const WRONG_NAME_KEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/wrong-name-key.der"
));
pub(super) const UNKNOWN_CERT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/unknown-cert.der"
));
pub(super) const UNKNOWN_KEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-core/tests/fixtures/computer-tls/unknown-key.der"
));

/// Local `wss://localhost` server speaking HTTP/1.1 WebSocket upgrades.
/// It offers `http/1.1` in ALPN so a client that wrongly offers ALPN would have
/// it negotiated. Client TLS refusals close only their own connection.
pub(super) struct TlsWsServer {
    pub(super) url: String,
    alpn_after_upgrade: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl TlsWsServer {
    pub(super) fn start(cert_der: &[u8], key_der: &[u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("wss://localhost:{port}/v1/relay/github/ws");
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
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        let alpn_after_upgrade = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&alpn_after_upgrade);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = socket.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(connection) = rustls::ServerConnection::new(Arc::clone(&config))
                        else {
                            continue;
                        };
                        let stream = rustls::StreamOwned::new(connection, socket);
                        if let Ok(mut ws) = tungstenite::accept(stream) {
                            let negotiated = ws.get_ref().conn.alpn_protocol().map(<[u8]>::to_vec);
                            observed.lock().unwrap().push(negotiated);
                            let _ = ws.close(None);
                            std::thread::sleep(Duration::from_millis(25));
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::park_timeout(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            alpn_after_upgrade,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for TlsWsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Same child-process reason as the HTTP tests: `SSL_CERT_FILE` must be set before
/// the process's first computer-list read, and that list is cached process-wide.
#[tokio::test]
async fn relay_wss_accepts_computer_root_and_refuses_unknown_and_wrong_name() {
    const TEST: &str =
        "relay::tls_tests::relay_wss_accepts_computer_root_and_refuses_unknown_and_wrong_name";
    const CHILD: &str = "PLEXUS_RELAY_COMPUTER_TLS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let pem = plexus_core::test_scratch::Scratch::file("relay-computer-tls", "ca.pem");
        std::fs::write(pem.path(), CA_PEM).unwrap();
        let pem_path = pem.path().to_string_lossy().into_owned();
        crate::bounded::child_test_output(
            TEST,
            &[
                (CHILD, "1"),
                ("SSL_CERT_FILE", pem_path.as_str()),
                ("SSL_CERT_DIR", ""),
            ],
            "relay computer-list TLS child",
        );
        return;
    }

    let home = Arc::new(RoleLease::test_admitted());

    let unknown = TlsWsServer::start(UNKNOWN_CERT, UNKNOWN_KEY);
    let refused = dial(&unknown.url, b"opaque-token", &home).await;
    assert!(
        matches!(
            refused,
            Err(Failure::Unreachable(ConnectProblem::CertificateUntrusted))
        ),
        "unknown relay issuer must fail and name the certificate: {:?}",
        refused.err()
    );
    assert!(!cortexkit_tls::used_computer_list());
    drop(unknown);

    let trusted = TlsWsServer::start(LOCALHOST_CERT, LOCALHOST_KEY);
    let socket = dial(&trusted.url, b"opaque-token", &home)
        .await
        .expect("relay must accept a certificate signed by the computer's list");
    assert!(cortexkit_tls::used_computer_list());
    assert!(
        matches!(socket.get_ref(), MaybeTlsStream::Rustls(tls) if tls.get_ref().1.alpn_protocol().is_none()),
        "relay WebSocket must negotiate no ALPN, as before"
    );
    drop(socket);

    let deadline = Instant::now() + Duration::from_secs(5);
    while trusted.alpn_after_upgrade.lock().unwrap().is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        *trusted.alpn_after_upgrade.lock().unwrap(),
        vec![None],
        "server must complete one WebSocket upgrade over TLS with no ALPN"
    );
    drop(trusted);

    let wrong_name = TlsWsServer::start(WRONG_NAME_CERT, WRONG_NAME_KEY);
    let wrong = dial(&wrong_name.url, b"opaque-token", &home).await;
    assert!(
        matches!(
            wrong,
            Err(Failure::Unreachable(ConnectProblem::CertificateWrongHost))
        ),
        "relay must refuse a computer-list certificate for another name: {:?}",
        wrong.err()
    );
    drop(wrong_name);
}

/// Both lines come from `cortexkit_tls` itself (not synthetic test events), on
/// whichever thread emits them, and must land in Plexus's segment file. Run each
/// in its own child because each touches the process-wide `ComputerList` once.
#[tokio::test]
async fn computer_list_tls_logs_reach_the_module_log_file() {
    const TEST: &str = "relay::tls_tests::computer_list_tls_logs_reach_the_module_log_file";
    const CHILD: &str = "PLEXUS_TLS_LOG_CHILD";
    let Ok(mode) = std::env::var(CHILD) else {
        let ca = plexus_core::test_scratch::Scratch::file("tls-log-roots", "ca.pem");
        std::fs::write(ca.path(), CA_PEM).unwrap();
        let empty = plexus_core::test_scratch::Scratch::file("tls-log-empty", "empty.pem");
        std::fs::write(empty.path(), b"").unwrap();

        for (mode, file, label) in [
            ("computer-root", ca.path(), "tls log computer-root child"),
            ("fail-read", empty.path(), "tls log fail-read child"),
        ] {
            let file = file.to_string_lossy().into_owned();
            crate::bounded::child_test_output(
                TEST,
                &[
                    (CHILD, mode),
                    ("SSL_CERT_FILE", file.as_str()),
                    ("SSL_CERT_DIR", ""),
                ],
                label,
            );
        }
        return;
    };

    let scratch = plexus_core::test_scratch::Scratch::database("tls-log-segments");
    let logs = scratch.path().with_extension("logs");
    let mut config = cortexkit_log::Config::in_dir("plexus", &logs);
    config.spec = Some("info".to_string());
    let (layer, handle) = crate::bus::safe_log_layer(config).unwrap();
    tracing::subscriber::set_global_default(tracing_subscriber::Registry::default().with(layer))
        .unwrap();

    let expected_level = match mode.as_str() {
        "computer-root" => {
            let server = TlsWsServer::start(LOCALHOST_CERT, LOCALHOST_KEY);
            let home = Arc::new(RoleLease::test_admitted());
            let socket = dial(&server.url, b"opaque-token", &home)
                .await
                .expect("computer-list certificate accepted");
            drop(socket);
            cortexkit_log::ParsedLevel::Info
        }
        "fail-read" => {
            // `all_roots` asks `ComputerList` for a first reading; the empty
            // `SSL_CERT_FILE` file is a failed (empty) reading and logs one WARN.
            let roots = cortexkit_tls::all_roots();
            assert!(!roots.is_empty(), "built-in roots remain the fallback");
            cortexkit_log::ParsedLevel::Warn
        }
        other => panic!("unexpected child mode {other}"),
    };

    assert_eq!(handle.swallowed_writes(), 0, "logger dropped no lines");
    assert!(!handle.fallback_active(), "logger wrote its segment file");
    let text = std::fs::read_to_string(handle.path()).unwrap();
    match mode.as_str() {
        "computer-root" => {
            let line = text
                .lines()
                .find(|line| {
                    line.contains(
                        "A certificate from this computer's own list was used: a program here or in the network inspects encrypted connections.",
                    )
                })
                .unwrap_or_else(|| panic!("first-use line missing from log file: {text}"));
            let parsed = cortexkit_log::parse_line(line).expect("fleet-formatted first-use line");
            assert_eq!(parsed.module_id, "plexus");
            assert_eq!(parsed.level, expected_level);
        }
        "fail-read" => {
            let line = text
                .lines()
                .find(|line| {
                    line.contains(
                        "This computer's certificate list couldn't be read completely: it came back empty",
                    )
                })
                .unwrap_or_else(|| panic!("failed-read warning missing from log file: {text}"));
            let parsed =
                cortexkit_log::parse_line(line).expect("fleet-formatted read-failure line");
            assert_eq!(parsed.module_id, "plexus");
            assert_eq!(parsed.level, expected_level);
        }
        _ => unreachable!(),
    }
}
