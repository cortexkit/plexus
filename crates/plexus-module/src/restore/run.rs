use std::path::Path;
use std::time::Duration;

use cortexkit_restore::run::{RestoreRunReply, RestoreRunRequest};
use subc_protocol::{Frame, FrameType};

pub(super) trait Runs {
    fn lookup(&self, id: &str) -> Option<RestoreRunReply>;
}

pub(super) struct Service;

impl Runs for Service {
    fn lookup(&self, id: &str) -> Option<RestoreRunReply> {
        let connection = subc_transport::connection_file::discover_reachable(None).ok()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                request(&connection.discovered.path, id),
            )
            .await
            .ok()
            .flatten()
        })
    }
}

async fn request(connection: &Path, id: &str) -> Option<RestoreRunReply> {
    let mut stream = crate::runtime_loop::connect_to_subc(connection)
        .await
        .ok()?;
    let request = Frame::build(
        FrameType::Request,
        crate::wire::control_flags(),
        0,
        0,
        1,
        serde_json::to_vec(&RestoreRunRequest::new(id)).ok()?,
    )
    .ok()?;
    subc_transport::write_frame(&mut stream, &request)
        .await
        .ok()?;
    let reply = subc_transport::read_frame(&mut stream).await.ok()??;
    if reply.header.ty != FrameType::Response
        || reply.header.channel != 0
        || reply.header.epoch != 0
        || reply.header.corr != 1
    {
        return None;
    }
    RestoreRunReply::decode(&reply.body).ok()
}
