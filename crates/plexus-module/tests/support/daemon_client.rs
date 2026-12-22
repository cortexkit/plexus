//! A test's own client connection to an in-process subc daemon.

use subc_transport::authenticate_client;
use tokio::net::TcpStream;

/// Connect to the daemon's first endpoint and authenticate as a client.
pub async fn connect_client(connection: &subc_transport::ConnectionInfo) -> TcpStream {
    let endpoint = connection.endpoints.first().expect("daemon endpoint");
    let mut stream = tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .expect("timed out connecting to daemon endpoint")
    .expect("connect daemon");
    authenticate_client(&mut stream, connection, crate::bounded::HANG_GUARD)
        .await
        .expect("authenticate daemon client");
    stream
}
