//! Requests that plexus makes of the CortexKit service on its own connection,
//! outside of any route.

use std::sync::Arc;
use std::time::{Duration, Instant};

use subc_protocol::{ErrorBody, Frame, FrameType};
use tokio::sync::mpsc;

use crate::scope_reader::PendingControlReplies;

#[derive(Clone)]
pub struct DaemonCalls {
    writer: mpsc::Sender<Frame>,
    version: u8,
    pending: Arc<PendingControlReplies>,
}

pub(crate) enum CallError {
    /// The service refused, as `code: message`.
    Refused(String),
    /// Nobody answered, or the request couldn't be sent.
    Unanswered(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(detail) => write!(f, "refused: {detail}"),
            Self::Unanswered(detail) => f.write_str(detail),
        }
    }
}

impl DaemonCalls {
    pub fn new(
        writer: mpsc::Sender<Frame>,
        version: u8,
        pending: Arc<PendingControlReplies>,
    ) -> Self {
        Self {
            writer,
            version,
            pending,
        }
    }

    /// Send `request` and wait for the answer's body. `timeout` covers queuing
    /// the request, too. Blocks the thread.
    pub(crate) fn call(
        &self,
        request: &impl serde::Serialize,
        timeout: Duration,
    ) -> Result<Vec<u8>, CallError> {
        let failed = |detail: &str| CallError::Unanswered(detail.to_owned());
        let body = serde_json::to_vec(request)
            .map_err(|error| CallError::Unanswered(format!("encode the request: {error}")))?;
        let deadline = Instant::now() + timeout;
        let (correlation, replies) = self
            .pending
            .register()
            .map_err(|error| CallError::Unanswered(error.0))?;
        let mut frame = Frame::build_with_version(
            self.version,
            FrameType::Request,
            crate::wire::control_flags(),
            0,
            0,
            correlation,
            body,
        )
        .map_err(|error| {
            self.pending.forget(correlation);
            CallError::Unanswered(format!("build the request frame: {error}"))
        })?;
        loop {
            match self.writer.try_send(frame) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.pending.forget(correlation);
                    return Err(failed("the daemon connection is closed"));
                }
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        self.pending.forget(correlation);
                        return Err(failed("the daemon connection's send queue stayed full"));
                    }
                    frame = returned;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        let reply = replies
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| {
                self.pending.forget(correlation);
                failed("the daemon did not answer in time")
            })?;
        if reply.header.ty == FrameType::Error {
            return Err(CallError::Refused(
                serde_json::from_slice::<ErrorBody>(&reply.body)
                    .map(|body| format!("{}: {}", body.code, body.message))
                    .unwrap_or_else(|_| "an unreadable error body".to_string()),
            ));
        }
        Ok(reply.body)
    }
}
