//! Observe the budget connection alone; routing and health probes use other connections.

use super::*;
use std::sync::atomic::AtomicBool;
use subc_transport::auth::authenticate_server;
use subc_transport::{ConnectionInfo, Endpoint};
use tokio::net::TcpListener;
use tokio::sync::Notify;

#[derive(Default)]
struct Controls {
    watch: AtomicUsize,
    list: AtomicUsize,
    open: AtomicUsize,
    first_open_capabilities: Mutex<Option<Value>>,
    refuse_open: AtomicBool,
    disconnect: Notify,
    catalog: Mutex<CatalogReply>,
}

#[derive(Clone, Copy, Default)]
pub(super) enum CatalogReply {
    #[default]
    Forward,
    Empty,
    Unavailable,
}

pub(super) struct BudgetWire {
    task: JoinHandle<()>,
    controls: Arc<Controls>,
    pub(super) path: PathBuf,
}

impl BudgetWire {
    pub(super) async fn start(directory: &Path, daemon: &ConnectionInfo) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut connection = daemon.clone();
        connection.endpoints = vec![Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        }];
        let path = directory.join("budget-probe-connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let controls = Arc::new(Controls::default());
        let observed = controls.clone();
        let daemon = daemon.clone();
        let task = tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.unwrap();
                tokio::select! {
                    () = forward(client, &daemon, &observed) => {},
                    () = observed.disconnect.notified() => {},
                }
            }
        });
        Self {
            task,
            controls,
            path,
        }
    }

    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (
            self.controls.watch.load(Ordering::SeqCst),
            self.controls.list.load(Ordering::SeqCst),
            self.controls.open.load(Ordering::SeqCst),
        )
    }

    pub(super) fn first_open_capabilities(&self) -> Option<Value> {
        self.controls
            .first_open_capabilities
            .lock()
            .unwrap()
            .clone()
    }

    pub(super) fn disconnect(&self) {
        // Disconnect only the current socket. If it has already closed, do not
        // leave a notification that aborts the next socket's handshake.
        self.controls.disconnect.notify_waiters();
    }

    pub(super) fn refuse_opens(&self) {
        self.controls.refuse_open.store(true, Ordering::SeqCst);
    }

    pub(super) fn catalog_reply(&self, reply: CatalogReply) {
        *self.controls.catalog.lock().unwrap() = reply;
    }
}

impl Drop for BudgetWire {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn forward(mut client: TcpStream, connection: &ConnectionInfo, controls: &Controls) {
    authenticate_server(
        &mut client,
        &connection.key,
        &connection.daemon_id,
        &connection.daemon_ver,
        crate::bounded::HANG_GUARD,
    )
    .await
    .unwrap();
    let daemon = connect_client(connection).await;
    let (mut client_read, client_write) = client.into_split();
    let (mut daemon_read, mut daemon_write) = daemon.into_split();
    let client_write = tokio::sync::Mutex::new(client_write);
    let requests = async {
        while let Ok(Some(frame)) = read_frame(&mut client_read).await {
            if frame.header.ty == FrameType::Request && frame.header.channel == 0 {
                let request: Value = serde_json::from_slice(&frame.body).unwrap();
                let reply = match request["op"].as_str() {
                    Some("catalog.watch") => {
                        controls.watch.fetch_add(1, Ordering::SeqCst);
                        None
                    }
                    Some("catalog.list") => {
                        controls.list.fetch_add(1, Ordering::SeqCst);
                        match *controls.catalog.lock().unwrap() {
                            CatalogReply::Forward => None,
                            CatalogReply::Empty => Some((
                                FrameType::Response,
                                json!({
                                    "op":"catalog.list", "generation":0, "modules":[], "subc_ops":[]
                                }),
                            )),
                            CatalogReply::Unavailable => Some((
                                FrameType::Error,
                                json!({
                                    "code":"unavailable", "message":"fixture refused catalog read"
                                }),
                            )),
                        }
                    }
                    Some("route.open") => {
                        controls.open.fetch_add(1, Ordering::SeqCst);
                        controls
                            .first_open_capabilities
                            .lock()
                            .unwrap()
                            .get_or_insert_with(|| request["consumer_capabilities"].clone());
                        controls.refuse_open.load(Ordering::SeqCst).then(|| {
                            (
                                FrameType::Error,
                                json!({
                                    "code":"route_denied", "message":"fixture refused route open"
                                }),
                            )
                        })
                    }
                    _ => None,
                };
                if let Some((ty, body)) = reply {
                    let reply = Frame::build_with_version(
                        frame.header.ver,
                        ty,
                        frame.header.flags,
                        0,
                        0,
                        frame.header.corr,
                        serde_json::to_vec(&body).unwrap(),
                    )
                    .unwrap();
                    write_frame(&mut *client_write.lock().await, &reply)
                        .await
                        .unwrap();
                    continue;
                }
            }
            if write_frame(&mut daemon_write, &frame).await.is_err() {
                break;
            }
        }
    };
    let replies = async {
        let mut sent_initial_generation = false;
        while let Ok(Some(frame)) = read_frame(&mut daemon_read).await {
            // Freeze later catalog pushes on this connection so unrelated
            // manifest updates cannot be mistaken for reads by the search.
            if frame.header.ty == FrameType::StreamData && frame.header.channel == 0 {
                if sent_initial_generation {
                    continue;
                }
                sent_initial_generation = true;
            }
            if write_frame(&mut *client_write.lock().await, &frame)
                .await
                .is_err()
            {
                break;
            }
        }
    };
    tokio::select! {
        () = requests => {},
        () = replies => {},
    }
}
