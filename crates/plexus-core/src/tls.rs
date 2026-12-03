//! Provider shared by Plexus's outbound TLS clients.

/// Select the provider before a client builds its rustls config. Binaries do
/// this at startup, but tests and other library callers can reach client
/// constructors directly. Rustls cannot infer a default with both providers
/// enabled in the same process.
pub fn install_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
    });
}

/// Observe the key-exchange offer from the real client without requiring a
/// certificate or pinning the byte encoding of the ClientHello.
#[cfg(any(test, feature = "test-support"))]
pub async fn assert_hybrid_client_hello(listener: tokio::net::TcpListener) {
    use rustls::NamedGroup::{X25519, X25519MLKEM768};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let handshake = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        let mut buffer = [0; 4096];
        loop {
            let len = socket.read(&mut buffer).await.unwrap();
            assert_ne!(len, 0, "client closed before sending its ClientHello");
            let mut bytes = &buffer[..len];
            while !bytes.is_empty() {
                assert_ne!(acceptor.read_tls(&mut bytes).unwrap(), 0);
                if let Some(accepted) = acceptor.accept().unwrap() {
                    let hello = accepted.client_hello();
                    let groups = hello
                        .named_groups()
                        .expect("client offers key-exchange groups");
                    assert_eq!(groups.first(), Some(&X25519MLKEM768), "offered {groups:?}");
                    assert!(groups.contains(&X25519), "offered {groups:?}");
                    return;
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), handshake)
        .await
        .expect("client sent a complete ClientHello on loopback");
}
