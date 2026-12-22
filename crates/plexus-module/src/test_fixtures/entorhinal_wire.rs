use serde_json::{json, Value};
use std::time::Duration;
use subc_protocol::{Flags, Frame, FrameType, RouteTarget};
use subc_transport::{authenticate_server, read_frame, write_frame, ConnectionInfo};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

pub(crate) const LIMIT: Duration = crate::bounded::HANG_GUARD;
pub(crate) const EPOCH: u32 = 7;

pub(crate) async fn recv(socket: &mut TcpStream) -> Frame {
    timeout(LIMIT, read_frame(socket))
        .await
        .expect("request did not arrive")
        .unwrap()
        .expect("route closed before request")
}

pub(crate) async fn send(
    socket: &mut TcpStream,
    kind: FrameType,
    channel: u16,
    epoch: u32,
    corr: u64,
    body: Vec<u8>,
) {
    let frame = Frame::build(kind, Flags(0), channel, epoch, corr, body).unwrap();
    timeout(LIMIT, write_frame(socket, &frame))
        .await
        .unwrap()
        .unwrap();
}

pub(crate) async fn accept_route(
    listener: &TcpListener,
    connection: &ConnectionInfo,
    channel: u16,
) -> TcpStream {
    let (mut socket, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    authenticate_server(
        &mut socket,
        &connection.key,
        &connection.daemon_id,
        &connection.daemon_ver,
        LIMIT,
    )
    .await
    .unwrap();

    let describe = recv(&mut socket).await;
    assert_eq!(describe.body, br#"{"op":"server.describe"}"#);
    send(
        &mut socket, FrameType::Response, 0, 0, describe.header.corr,
        br#"{"op":"server.describe","protocol_ver":1,"subc_ops":[],"capabilities":[],"connected_clients":1}"#.to_vec(),
    ).await;
    let open = recv(&mut socket).await;
    assert_eq!(open.header.channel, 0);
    let request: Value = serde_json::from_slice(&open.body).unwrap();
    assert_eq!(request["op"], "route.open");
    assert_eq!(
        request["target"],
        serde_json::to_value(RouteTarget::ManagementSurface {
            module_id: "entorhinal".into()
        })
        .unwrap()
    );
    let body = json!({"op":"route.open","route_channel":channel,"route_epoch":EPOCH,"request_window":3,"watch_window":1});
    send(
        &mut socket,
        FrameType::Response,
        0,
        0,
        open.header.corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .await;
    socket
}
