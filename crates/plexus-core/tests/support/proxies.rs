//! Small proxies on loopback for tests of connections that go through one: HTTP
//! `CONNECT` and SOCKS5. The internet is one port on loopback here, so a proxy
//! leads every name there and remembers which name it was asked for. A small
//! service with REST and MCP can stand behind them.
//!
//! The variables that name a proxy count for a whole process, so a test sets them
//! only in a child process of its own (`bounded::child_test_output`).

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};

/// Longer than any test waits for one step, so only a broken test meets it.
const IO_LIMIT: Duration = Duration::from_secs(30);

/// A sign-in that must never be seen in a log, an error or a `Debug` text.
pub const SIGN_IN: (&str, &str) = ("proxy-user-canary", "proxy-pass-canary");
/// `SIGN_IN` as an HTTP proxy gets it.
pub const SIGN_IN_BASE64: &str = "cHJveHktdXNlci1jYW5hcnk6cHJveHktcGFzcy1jYW5hcnk=";

/// The name in the certificate of the service. No name server knows it, so only a
/// proxy that gets the name leads there.
pub const SERVICE: &str = "wrong.example";
/// The authority behind `TRUSTED`, for `SSL_CERT_FILE` of a child process.
pub const CA_PEM: &[u8] = include_bytes!("../fixtures/computer-tls/ca.pem");

/// A certificate and its key.
type Certificate = (&'static [u8], &'static [u8]);
pub const TRUSTED: Certificate = (
    include_bytes!("../fixtures/computer-tls/wrong-name-cert.der"),
    include_bytes!("../fixtures/computer-tls/wrong-name-key.der"),
);
pub const UNTRUSTED: Certificate = (
    include_bytes!("../fixtures/computer-tls/unknown-cert.der"),
    include_bytes!("../fixtures/computer-tls/unknown-key.der"),
);

#[derive(Clone, Copy)]
pub enum Kind {
    Connect,
    Socks5,
}

#[derive(Clone, Copy)]
pub enum Answer {
    /// Lead the connection to this port on loopback.
    LeadTo(u16),
    /// The status of an HTTP proxy, or the reply number of a SOCKS5 one.
    Refuse(u16),
    /// Take the question and say nothing.
    Silence,
}

pub struct TestProxy {
    kind: Kind,
    port: u16,
    asked: Arc<Mutex<Vec<String>>>,
    signed_in: Arc<Mutex<Vec<String>>>,
}

impl TestProxy {
    pub fn start(kind: Kind, answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let signed_in = Arc::new(Mutex::new(Vec::new()));
        let (names, sign_ins) = (asked.clone(), signed_in.clone());
        // It ends with the child process.
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (names, sign_ins) = (names.clone(), sign_ins.clone());
                std::thread::spawn(move || {
                    let _ = client.set_read_timeout(Some(IO_LIMIT));
                    let _ = match kind {
                        Kind::Connect => serve_connect(client, answer, &names, &sign_ins),
                        Kind::Socks5 => serve_socks5(client, answer, &names, &sign_ins),
                    };
                });
            }
        });
        Self {
            kind,
            port,
            asked,
            signed_in,
        }
    }

    /// The address with `SIGN_IN`, as a person writes it into a variable.
    pub fn url(&self) -> String {
        let scheme = match self.kind {
            Kind::Connect => "http",
            Kind::Socks5 => "socks5",
        };
        let (name, password) = SIGN_IN;
        format!("{scheme}://{name}:{password}@127.0.0.1:{}", self.port)
    }

    /// The `name:port` of every connection it was asked for since the last call.
    pub fn take_asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    /// The sign-ins it got since the last call.
    pub fn take_signed_in(&self) -> Vec<String> {
        std::mem::take(&mut self.signed_in.lock().unwrap())
    }
}

/// The address of a proxy that isn't there: nobody listens on its port.
pub fn missing_proxy_url() -> String {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let (name, password) = SIGN_IN;
    format!("http://{name}:{password}@127.0.0.1:{port}")
}

/// Set this proxy for every kind of connection, and nothing else. Only in a child
/// process with one test.
pub fn set_for_everything(url: &str) {
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
        std::env::remove_var(name);
        std::env::remove_var(name.to_ascii_lowercase());
    }
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        std::env::set_var(name, url);
    }
}

fn serve_connect(
    mut client: TcpStream,
    answer: Answer,
    names: &Mutex<Vec<String>>,
    sign_ins: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head.lines();
    let question = lines.next().unwrap_or_default();
    // Anything but CONNECT is kept as it came, so that a test sees it.
    let name = question
        .strip_prefix("CONNECT ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or(question);
    names.lock().unwrap().push(name.to_owned());
    for line in lines {
        if let Some((header, value)) = line.split_once(": ") {
            if header.eq_ignore_ascii_case("proxy-authorization") {
                sign_ins.lock().unwrap().push(value.to_owned());
            }
        }
    }
    match answer {
        Answer::LeadTo(port) => {
            client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
            lead(client, port)
        }
        Answer::Refuse(status) => client.write_all(
            format!("HTTP/1.1 {status} No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        ),
        Answer::Silence => wait_for_end(client),
    }
}

fn serve_socks5(
    mut client: TcpStream,
    answer: Answer,
    names: &Mutex<Vec<String>>,
    sign_ins: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting)?;
    let mut methods = vec![0; usize::from(greeting[1])];
    client.read_exact(&mut methods)?;
    if methods.contains(&2) {
        client.write_all(&[5, 2])?;
        client.read_exact(&mut [0])?;
        let name = short_text(&mut client)?;
        let password = short_text(&mut client)?;
        sign_ins.lock().unwrap().push(format!("{name}:{password}"));
        client.write_all(&[1, 0])?;
    } else {
        client.write_all(&[5, 0])?;
    }
    let mut question = [0; 4];
    client.read_exact(&mut question)?;
    let name = match question[3] {
        3 => short_text(&mut client)?,
        // An address instead of a name: the client looked the name up itself.
        1 => {
            let mut address = [0; 4];
            client.read_exact(&mut address)?;
            std::net::Ipv4Addr::from(address).to_string()
        }
        other => format!("(address type {other})"),
    };
    let mut port = [0; 2];
    client.read_exact(&mut port)?;
    names
        .lock()
        .unwrap()
        .push(format!("{name}:{}", u16::from_be_bytes(port)));
    let reply = |number: u8| [5, number, 0, 1, 0, 0, 0, 0, 0, 0];
    match answer {
        Answer::LeadTo(port) => {
            client.write_all(&reply(0))?;
            lead(client, port)
        }
        Answer::Refuse(number) => client.write_all(&reply(number as u8)),
        Answer::Silence => wait_for_end(client),
    }
}

/// A text with its length in one byte before it.
fn short_text(client: &mut TcpStream) -> std::io::Result<String> {
    let mut length = [0];
    client.read_exact(&mut length)?;
    let mut text = vec![0; usize::from(length[0])];
    client.read_exact(&mut text)?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

fn wait_for_end(mut client: TcpStream) -> std::io::Result<()> {
    std::io::copy(&mut client, &mut std::io::sink()).map(|_| ())
}

/// Carry the bytes both ways until one side ends.
fn lead(client: TcpStream, port: u16) -> std::io::Result<()> {
    let server = TcpStream::connect(("127.0.0.1", port))?;
    let (mut from_client, mut to_server) = (client.try_clone()?, server.try_clone()?);
    let there = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_server);
        let _ = to_server.shutdown(Shutdown::Write);
    });
    let (mut from_server, mut to_client) = (server, client);
    let _ = std::io::copy(&mut from_server, &mut to_client);
    let _ = to_client.shutdown(Shutdown::Both);
    let _ = there.join();
    Ok(())
}

/// The service: REST and MCP on one TLS port, a new connection for each request.
/// Returns the port and how many requests it got.
pub fn start_service((cert, key): Certificate) -> (u16, Arc<AtomicUsize>) {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
    )
    .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    // It ends with the child process.
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let _ = serve(socket, &config, &counted);
        }
    });
    (port, requests)
}

fn serve(
    socket: TcpStream,
    config: &Arc<rustls::ServerConfig>,
    requests: &AtomicUsize,
) -> std::io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    let connection =
        rustls::ServerConnection::new(config.clone()).map_err(std::io::Error::other)?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        request.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: ")?.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    requests.fetch_add(1, Ordering::SeqCst);
    let (status, reply) = answer(&head, &body);
    stream.write_all(
        format!(
            "HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )
        .as_bytes(),
    )?;
    stream.conn.send_close_notify();
    stream.flush()
}

fn answer(head: &str, body: &[u8]) -> (u16, String) {
    if head.starts_with("get /repositories") {
        return (200, json!({"repositories":[],"cursor":null}).to_string());
    }
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let result = match body["method"].as_str() {
        None => return (200, json!({"created":true}).to_string()),
        // An older server, so the client goes on with `initialize`.
        Some("server/discover") => return (400, String::new()),
        Some("notifications/initialized") => return (202, String::new()),
        Some("initialize") => json!({}),
        Some("tools/list") => json!({"tools":[{"name":"write_tool","inputSchema":{}}]}),
        Some(_) => json!({"ok":true}),
    };
    (
        200,
        json!({"jsonrpc":"2.0","id":body["id"],"result":result}).to_string(),
    )
}
