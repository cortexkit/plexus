use super::*;
use crate::manifest::CredentiallessTail;
use serde_json::json;
use std::io::{self, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::atomic::AtomicBool;

// Public test-only TLS identity; it is never used by a deployed connection.
pub(in crate::rest_api) const CERT: &[u8] =
    include_bytes!("../../../tests/fixtures/job-log-tls/cert.der");
const KEY: &[u8] = include_bytes!("../../../tests/fixtures/job-log-tls/key.der");

pub(in crate::rest_api) struct Storage {
    pub(in crate::rest_api) url: String,
    pub(in crate::rest_api) requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Storage {
    pub(in crate::rest_api) fn start(handler: impl Fn(&str) -> String + Send + 'static) -> Self {
        Self::start_bytes(move |request| handler(request).into_bytes())
    }
    pub(in crate::rest_api) fn start_bytes(
        handler: impl Fn(&str) -> Vec<u8> + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!(
            "https://localhost:{}/log?sig=SIGNED-URL-SECRET",
            listener.local_addr().unwrap().port()
        );
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(CERT.to_vec())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                KEY.to_vec(),
            )),
        )
        .unwrap();
        let config = Arc::new(config);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let deadline = Instant::now() + crate::bounded::HANG_GUARD;
            while !stopped.load(Ordering::Relaxed) && Instant::now() < deadline {
                match listener.accept() {
                    Ok((socket, _)) => {
                        // On Windows, the socket can inherit the listener's nonblocking mode.
                        // TLS uses blocking I/O with the timeouts below.
                        socket.set_nonblocking(false).unwrap();
                        socket
                            .set_read_timeout(Some(crate::bounded::HANG_GUARD))
                            .unwrap();
                        socket
                            .set_write_timeout(Some(crate::bounded::HANG_GUARD))
                            .unwrap();
                        let connection =
                            rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                        let mut stream = rustls::StreamOwned::new(connection, socket);
                        let mut request = Vec::new();
                        let mut byte = [0u8; 1];
                        while !request.ends_with(b"\r\n\r\n") && request.len() < 16_384 {
                            match stream.read(&mut byte) {
                                Ok(1) => request.push(byte[0]),
                                Ok(_) => break,
                                Err(error) => {
                                    std::eprintln!("read credentialless storage fixture: {error}");
                                    break;
                                }
                            }
                        }
                        // The fixture accepts bodyless GET and HEAD requests;
                        // never reply to a partial header after an I/O error.
                        if !request.ends_with(b"\r\n\r\n") {
                            continue;
                        }
                        let request = String::from_utf8_lossy(&request).into_owned();
                        assert!(request.starts_with("GET ") || request.starts_with("HEAD "));
                        observed.lock().unwrap().push(request.clone());
                        let reply = handler(&request);
                        if let Err(error) = stream.write_all(&reply) {
                            std::eprintln!("write credentialless storage fixture: {error}");
                            continue;
                        }
                        stream.conn.send_close_notify();
                        if let Err(error) = stream.flush() {
                            std::eprintln!("close credentialless storage fixture TLS: {error}");
                            continue;
                        }
                        // Signal EOF before dropping the socket. Drain any
                        // final peer alert under the socket's read timeout.
                        let _ = stream.sock.shutdown(Shutdown::Write);
                        let _ = io::copy(&mut (&mut stream.sock).take(16_384), &mut io::sink());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::park_timeout(Duration::from_millis(2))
                    }
                    Err(error) => panic!("storage accept: {error}"),
                }
            }
        });
        Self {
            url,
            requests,
            stop,
            worker: Some(worker),
        }
    }
}
impl Drop for Storage {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let Some(worker) = self.worker.take() else {
            return;
        };
        // While a failing test unwinds, neither wait for the worker nor
        // re-raise its panic: a second panic in a destructor aborts the whole
        // test binary and loses every other result. The worker is left
        // detached and ends at its own accept deadline.
        if std::thread::panicking() {
            return;
        }
        if worker.join().is_err() {
            panic!("the TLS storage fixture's worker panicked; its message is above");
        }
    }
}
/// Assert that no field of a transport reply that reaches the agent carries
/// `secret`. Checks the fields themselves rather than the Debug rendering,
/// which would pass for nothing if a Debug impl stopped printing a field.
pub(in crate::rest_api) fn assert_reply_omits(reply: &TransportResponse, secret: &str) {
    let fields = [
        ("error_code", reply.error_code.clone()),
        ("error_message", reply.error_message.clone()),
        ("vendor_request_id", reply.vendor_request_id.clone()),
        ("served_from", reply.served_from.clone()),
        ("response", reply.response.as_ref().map(Value::to_string)),
    ];
    for (name, value) in fields {
        assert!(
            !value.as_deref().unwrap_or("").contains(secret),
            "reply field {name} carries the secret: {value:?}"
        );
    }
}

pub(in crate::rest_api) fn response(status: u16, headers: &str, body: &str) -> String {
    format!("HTTP/1.1 {status} Test\r\n{headers}Connection: close\r\n\r\n{body}")
}
fn run(url: &str, allowed_hosts: Vec<String>, max_bytes: usize) -> TransportResponse {
    let url = url.to_owned();
    let (api, server) = super::super::tests::start_server(1, move |_, request| {
        assert!(request.to_ascii_lowercase().contains(
            "authorization: bearer API-CREDENTIAL"
                .to_ascii_lowercase()
                .as_str()
        ));
        assert!(request.to_ascii_lowercase().contains(
            "x-api-secret: custom API-CREDENTIAL"
                .to_ascii_lowercase()
                .as_str()
        ));
        assert!(!request.lines().next().unwrap().contains("max_bytes"));
        response(
            302,
            &format!("Location: {url}\r\nContent-Length: 0\r\n"),
            "",
        )
    });
    let mut op = super::super::tests::http_op(
        HttpMethod::Get,
        "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs",
    );
    op.credentialless_tail = Some(CredentiallessTail {
        allowed_hosts,
        kind: crate::manifest::CredentiallessTailKind::JobLog,
    });
    let mut config = super::super::tests::config(api, vec![("github.actions.job_log", op)]);
    config.credential_bindings.push(CredentialBinding {
        ref_role: "credential".into(),
        placement: "header".into(),
        key: "X-Api-Secret".into(),
        prefix: "custom ".into(),
        required: true,
    });
    config.test_root_certificate = Some(CERT.to_vec());
    config.request_timeout = Duration::from_secs(3);
    let transport = RestTransport::new(config);
    let result = transport.dispatch(
        super::super::tests::request(
            "ci",
            "github.actions.job_log",
            json!({"owner":"o","repo":"r","job_id":42,"max_bytes":max_bytes}),
        ),
        &ResolvedCredential::new(b"API-CREDENTIAL".to_vec(), None, 0),
    );
    server.join().unwrap();
    result
}

#[test]
fn range_store_returns_bounded_tail_without_credentials() {
    let log = "prefix ignored\n\u{1b}[31mtest FAILED\u{1b}[0m\n";
    let total = log.len();
    let max = 21;
    let storage = Storage::start(move |request| {
        if request.starts_with("HEAD ") {
            return response(200, &format!("Content-Length: {total}\r\n"), "");
        }
        assert!(request
            .to_ascii_lowercase()
            .contains(&format!("range: bytes={}-", total - max)));
        let tail = &log[total - max..];
        response(
            206,
            &format!(
                "Content-Length: {}\r\nContent-Range: bytes {}-{}/{total}\r\n",
                tail.len(),
                total - max,
                total - 1
            ),
            tail,
        )
    });
    let result = run(&storage.url, vec!["localhost".into()], max);
    let body = result.response.unwrap();
    assert_eq!(
        body,
        json!({"total_bytes":total,"truncated":true,"text":"test FAILED\n"})
    );
    let requests = storage.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests.iter().all(
            |request| !request.to_ascii_lowercase().contains("authorization:")
                && !request.to_ascii_lowercase().contains("x-api-secret:")
        ),
        "{requests:?}"
    );
}

#[test]
fn ignoring_range_streams_only_the_tail() {
    let log = format!("{}failure summary\n", "x".repeat(100_000));
    let total = log.len();
    let storage = Storage::start(move |request| {
        response(
            200,
            &format!("Content-Length: {total}\r\n"),
            if request.starts_with("HEAD ") {
                ""
            } else {
                &log
            },
        )
    });
    let result = run(&storage.url, vec!["localhost".into()], 16);
    assert_eq!(
        result.response.unwrap(),
        json!({"total_bytes":total,"truncated":true,"text":"failure summary\n"})
    );
}

#[test]
fn unlisted_storage_host_is_refused() {
    let storage = Storage::start(|_| response(200, "Content-Length: 3\r\n", "log"));
    let result = run(&storage.url, vec!["*.blob.core.windows.net".into()], 20);
    assert_eq!(
        result.error_code.as_deref(),
        Some("job_log_redirect_refused")
    );
    assert!(storage.requests.lock().unwrap().is_empty());
}

#[test]
fn plaintext_storage_redirect_is_refused() {
    let (storage, server) = super::super::tests::start_server(0, |_, _| unreachable!());
    let result = run(
        &format!("{storage}/log?sig=SIGNED-URL-SECRET"),
        vec!["127.0.0.1".into()],
        20,
    );
    assert_eq!(
        result.error_code.as_deref(),
        Some("job_log_redirect_refused")
    );
    server.join().unwrap();
}

#[test]
fn second_storage_redirect_is_refused() {
    let storage = Storage::start(|request| {
        if request.starts_with("HEAD ") {
            response(200, "Content-Length: 3\r\n", "")
        } else {
            response(
                302,
                "Location: https://localhost/other?sig=SIGNED-URL-SECRET\r\nContent-Length: 0\r\n",
                "",
            )
        }
    });
    let result = run(&storage.url, vec!["localhost".into()], 20);
    assert_eq!(
        result.error_code.as_deref(),
        Some("job_log_redirect_refused")
    );
    assert_eq!(storage.requests.lock().unwrap().len(), 2);
}

#[test]
fn log_read_cap_refuses_large_ignored_ranges() {
    let storage = Storage::start(|request| {
        response(
            200,
            &format!("Content-Length: {}\r\n", MAX_LOG_READ_BYTES + 1),
            if request.starts_with("HEAD ") {
                ""
            } else {
                "log"
            },
        )
    });
    let result = run(&storage.url, vec!["localhost".into()], 20);
    assert_eq!(result.error_code.as_deref(), Some("job_log_read_limit"));
}

#[test]
fn empty_log_is_a_named_refusal() {
    let storage = Storage::start(|_| response(200, "Content-Length: 0\r\n", ""));
    let result = run(&storage.url, vec!["localhost".into()], 20);
    assert_eq!(result.error_code.as_deref(), Some("job_log_unavailable"));
}

#[test]
fn signed_url_and_known_credentials_are_not_returned() {
    let body = Arc::new(Mutex::new(String::new()));
    let served = Arc::clone(&body);
    let storage = Storage::start(move |request| {
        let log = served.lock().unwrap();
        response(
            200,
            &format!("Content-Length: {}\r\n", log.len()),
            if request.starts_with("HEAD ") {
                ""
            } else {
                &log
            },
        )
    });
    *body.lock().unwrap() = format!("{} API-CREDENTIAL", storage.url);
    let result = run(&storage.url, vec!["localhost".into()], 4096);
    let text = result.response.unwrap()["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(text, "[signed URL redacted] [credential redacted]");
}

#[test]
fn allowlist_matches_one_account_label_and_no_userinfo() {
    let hosts = vec!["*.blob.core.windows.net".into()];
    assert!(destination_allowed(
        &"https://account.blob.core.windows.net/log?sig=secret"
            .parse()
            .unwrap(),
        &hosts
    ));
    for url in [
        "https://blob.core.windows.net/log",
        "https://a.b.blob.core.windows.net/log",
        "https://badblob.core.windows.net/log",
        "https://a.blob.core.windows.net.evil.test/log",
        "https://user:secret@account.blob.core.windows.net/log",
    ] {
        assert!(!destination_allowed(&url.parse().unwrap(), &hosts), "{url}");
    }
}

#[test]
fn partial_range_that_is_not_a_tail_is_refused() {
    let storage = Storage::start(|request| {
        if request.starts_with("HEAD ") {
            response(200, "Content-Length: 100\r\n", "")
        } else {
            response(
                206,
                "Content-Length: 3\r\nContent-Range: bytes 0-2/100\r\n",
                "log",
            )
        }
    });
    let result = run(&storage.url, vec!["localhost".into()], 20);
    assert_eq!(
        result.error_code.as_deref(),
        Some("job_log_download_failed")
    );
    assert!(result.response.is_none());
}

#[test]
fn expired_storage_log_is_a_named_refusal() {
    let storage = Storage::start(|request| {
        if request.starts_with("HEAD ") {
            response(200, "Content-Length: 3\r\n", "")
        } else {
            response(404, "Content-Length: 3\r\n", "bad")
        }
    });
    let result = run(&storage.url, vec!["localhost".into()], 20);
    assert_eq!(result.error_code.as_deref(), Some("job_log_unavailable"));
    assert!(result.response.is_none());
}

#[test]
fn signed_url_never_appears_in_operator_diagnostics() {
    const TEST: &str = "rest_api::job_log::tests::signed_url_never_appears_in_operator_diagnostics";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_some() {
        super::super::tests::logging::init_child();
        let storage = Storage::start(|request| {
            if request.starts_with("HEAD ") {
                response(200, "Content-Length: 3\r\n", "")
            } else {
                response(500, "Content-Length: 17\r\n", "SIGNED-URL-SECRET")
            }
        });
        let result = run(&storage.url, vec!["localhost".into()], 20);
        assert_eq!(
            result.error_code.as_deref(),
            Some("job_log_download_failed")
        );
        assert_reply_omits(&result, "SIGNED-URL-SECRET");
        return;
    }
    let output = crate::test_http::bounded::child_test_output(
        TEST,
        &[("PLEXUS_LOG_STDERR_CHILD", "1")],
        "job log diagnostic child",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("REST log storage failed status=500 destination=\"[signed URL redacted]\""),
        "{stderr}"
    );
    assert!(!stderr.contains("SIGNED-URL-SECRET"), "{stderr}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SIGNED-URL-SECRET"));
}

fn body_response(body: String) -> (Response, crate::test_http::FixedRequestServer) {
    let (url, server) = super::super::tests::start_server(1, move |_, _| response(200, "", &body));
    (
        crate::http_support::client_builder()
            .build()
            .unwrap()
            .get(url)
            .send()
            .unwrap(),
        server,
    )
}

#[test]
fn stream_cap_refuses_unknown_length_logs() {
    let (response, server) = body_response("x".repeat(16_384));
    assert_eq!(
        read_tail(response, 10, Instant::now(), LOG_DEADLINE, 8192),
        Err("job_log_read_limit")
    );
    server.join().unwrap();
}

#[test]
fn expired_download_deadline_refuses_before_body_read() {
    let (response, server) = body_response("log".into());
    assert_eq!(
        read_tail(
            response,
            10,
            Instant::now() - LOG_DEADLINE,
            LOG_DEADLINE,
            MAX_LOG_READ_BYTES
        ),
        Err("job_log_read_limit")
    );
    server.join().unwrap();
}

#[test]
fn unknown_length_tail_reports_read_bytes_and_lossy_utf8() {
    let (response, server) = body_response("ignored\nrégression FAILED".into());
    let (tail, read) = read_tail(
        response,
        16,
        Instant::now(),
        LOG_DEADLINE,
        MAX_LOG_READ_BYTES,
    )
    .unwrap();
    assert_eq!(read, 26);
    assert_eq!(strip_ansi(&tail), "�gression FAILED");
    server.join().unwrap();
}

#[test]
fn credentialed_download_leg_preserves_auth_throttle_and_gateway_failures() {
    for (status, headers, expected_code, expected_retry) in [
        (401, "", "http_401", Retryability::Terminal),
        (403, "", "http_403", Retryability::Terminal),
        (
            403,
            "X-RateLimit-Remaining: 0\r\n",
            "throttled",
            Retryability::Throttle,
        ),
        (429, "", "throttled", Retryability::Throttle),
        (
            503,
            "Retry-After: 60\r\n",
            "throttled",
            Retryability::Throttle,
        ),
        (502, "", "http_502", Retryability::Terminal),
    ] {
        let (endpoint, server) =
            super::super::tests::start_server(1, move |_, _| response(status, headers, "{}"));
        let cfg = super::super::tests::config(endpoint, vec![]);
        let operation = super::super::tests::http_op(crate::manifest::HttpMethod::Get, "/logs");
        let tail = CredentiallessTail {
            allowed_hosts: vec!["storage.example".into()],
            kind: crate::manifest::CredentiallessTailKind::JobLog,
        };
        let mut throttle = None;
        let result = api_redirect(
            &crate::http_support::client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            &mut throttle,
            &TransportClock::real(),
            &cfg,
            &operation,
            &tail,
            &json!({}),
            &ResolvedCredential::anonymous(),
            Duration::from_secs(1),
            &Default::default(),
            "conn-github-actions",
        )
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(
            result.error_code.as_deref(),
            Some(expected_code),
            "credentialed API status must retain its class: {status}"
        );
        assert_eq!(result.retryability, expected_retry);
        if expected_retry == Retryability::Throttle {
            assert!(throttle.is_some());
        }
        if status == 502 {
            assert_eq!(result.transmission, TransmissionState::OutcomeUnknown);
        }
    }
}

#[test]
fn storage_requires_the_standard_https_port_and_redacts_leading_token_suffixes() {
    assert!(!destination_allowed(
        &reqwest::Url::parse("https://storage.example:444/log").unwrap(),
        &["storage.example".into()]
    ));
    assert!(destination_allowed(
        &reqwest::Url::parse("https://storage.example:443/log").unwrap(),
        &["storage.example".into()]
    ));
    let token = ResolvedCredential::new(b"prefix-SECRET-SUFFIX".to_vec(), None, 1);
    let text = redact(
        b"SECRET-SUFFIX\nrest of log",
        &reqwest::Url::parse("https://storage.example/log").unwrap(),
        &token,
    );
    assert!(
        !text.contains("SECRET-SUFFIX"),
        "a tail beginning inside the credential must redact the known suffix"
    );
}

#[test]
fn tail_reader_uses_the_configured_deadline() {
    let (endpoint, server) = super::super::tests::start_server(1, |_, _| response(200, "", "body"));
    let response = crate::http_support::client_builder()
        .build()
        .unwrap()
        .get(endpoint)
        .send()
        .unwrap();
    let result = read_tail(
        response,
        16,
        Instant::now() - Duration::from_millis(20),
        Duration::from_millis(10),
        MAX_LOG_READ_BYTES,
    );
    server.join().unwrap();
    assert_eq!(
        result,
        Err("job_log_read_limit"),
        "tail reader must use the caller's shortened deadline"
    );
}

fn run_range(url: &str, offset: u64, length: u64) -> TransportResponse {
    let url = url.to_owned();
    let (api, server) = super::super::tests::start_server(1, move |_, request| {
        let line = request.lines().next().unwrap();
        assert_eq!(line, "GET /repos/o/r/actions/jobs/42/logs HTTP/1.1");
        response(
            302,
            &format!("Location: {url}\r\nContent-Length: 0\r\n"),
            "",
        )
    });
    let mut op = super::super::tests::http_op(
        HttpMethod::Get,
        "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs",
    );
    op.credentialless_tail = Some(CredentiallessTail {
        allowed_hosts: vec!["localhost".into()],
        kind: crate::manifest::CredentiallessTailKind::JobLog,
    });
    let mut config = super::super::tests::config(api, vec![("github.actions.job_log", op)]);
    config.test_root_certificate = Some(CERT.to_vec());
    config.request_timeout = Duration::from_secs(3);
    let transport = RestTransport::new(config);
    let result = transport.dispatch(
        super::super::tests::request(
            "bot",
            "github.actions.job_log",
            json!({"owner":"o","repo":"r","job_id":42,"offset":offset,"length":length}),
        ),
        &ResolvedCredential::new(b"BOT-CREDENTIAL".to_vec(), None, 0),
    );
    server.join().unwrap();
    result
}

#[test]
fn a_range_read_asks_storage_for_exactly_that_range_without_credentials() {
    let log = "line one\nline two\nline three\n";
    let total = log.len();
    let storage = Storage::start(move |request| {
        assert!(
            request.starts_with("GET "),
            "one GET and no HEAD: {request}"
        );
        assert!(request.to_ascii_lowercase().contains("range: bytes=9-17"));
        let window = &log[9..18];
        response(
            206,
            &format!(
                "Content-Length: {}\r\nContent-Range: bytes 9-17/{total}\r\n",
                window.len()
            ),
            window,
        )
    });
    let result = run_range(&storage.url, 9, 9);
    assert_eq!(
        result.response.unwrap(),
        json!({"body":"line two\n","offset":9,"length":9,"total_bytes":total})
    );
    let requests = storage.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].to_ascii_lowercase().contains("authorization:"));
    assert!(!requests[0].contains("BOT-CREDENTIAL"));
}

/// The range fields count raw log bytes, so a client resumes at `offset +
/// length`, while `body` is display text: escape sequences are removed and a
/// character split by the range edge becomes U+FFFD. The two lengths differ,
/// and the `github-read-bot/job-log-range-display-text` vector shows the same
/// reply to AFT.
#[test]
fn a_range_read_counts_raw_bytes_while_the_body_is_display_text() {
    // "\x1b[31m✓ ok\x1b[0m\n" followed by the first two of the three bytes of "✓".
    let mut window = b"\x1b[31m\xe2\x9c\x93 ok\x1b[0m\n".to_vec();
    window.extend_from_slice(b"\xe2\x9c");
    let length = window.len();
    let storage = Storage::start_bytes(move |_| {
        let mut reply = format!(
            "HTTP/1.1 206 Test\r\nContent-Length: {length}\r\nContent-Range: bytes 100-{}/4000\r\nConnection: close\r\n\r\n",
            100 + length - 1
        )
        .into_bytes();
        reply.extend_from_slice(&window);
        reply
    });
    let result = run_range(&storage.url, 100, length as u64);
    let reply = result.response.unwrap();
    assert_eq!(
        reply,
        json!({"body":"✓ ok\n\u{fffd}","offset":100,"length":length,"total_bytes":4000})
    );
    assert_ne!(
        reply["body"].as_str().unwrap().len(),
        length,
        "body is display text, so its byte length need not equal the raw range length"
    );
}

#[test]
fn a_range_read_that_storage_ignores_keeps_only_the_asked_window() {
    let log = "0123456789abcdef";
    let storage =
        Storage::start(move |_| response(200, &format!("Content-Length: {}\r\n", log.len()), log));
    let result = run_range(&storage.url, 4, 6);
    assert_eq!(
        result.response.unwrap(),
        json!({"body":"456789","offset":4,"length":6,"total_bytes":16})
    );
}

#[test]
fn a_range_past_the_end_is_an_empty_read_that_names_the_length() {
    let storage = Storage::start(move |_| {
        response(
            416,
            "Content-Range: bytes */16\r\nContent-Length: 0\r\n",
            "",
        )
    });
    let result = run_range(&storage.url, 64, 10);
    assert_eq!(
        result.response.unwrap(),
        json!({"body":"","offset":64,"length":0,"total_bytes":16})
    );
}

#[test]
fn a_range_read_refuses_a_second_storage_redirect() {
    // Storage may only answer the range itself. Following a further redirect
    // would take a second hop to a host nobody reviewed, so the read refuses
    // and stops after the one storage request.
    let storage = Storage::start(|_| {
        response(
            302,
            "Location: https://localhost/other?sig=SIGNED-URL-SECRET\r\nContent-Length: 0\r\n",
            "",
        )
    });
    let result = run_range(&storage.url, 0, 16);
    assert_eq!(
        result.error_code.as_deref(),
        Some("job_log_redirect_refused")
    );
    assert_eq!(storage.requests.lock().unwrap().len(), 1);
}
