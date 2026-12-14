//! In-process log capture for unit tests that assert on diagnostics.
//!
//! `tracing` caches each callsite's interest process-wide. Creating a
//! subscriber rebuilds that cache from every live subscriber, and two rebuilds
//! racing on different test threads can leave a callsite marked uninterested
//! while a capturing subscriber is live, so its events are silently dropped.
//! Every in-process capture in this crate takes one lock, so no two capturing
//! subscribers are created at the same time, and rebuilds the cache once its
//! own subscriber is installed.
use std::sync::{Arc, Mutex};

static CAPTURE: Mutex<()> = Mutex::new(());

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run `run` with a plain-text subscriber scoped to this thread and return
/// everything it logged.
pub(crate) fn capture_logs(run: impl FnOnce()) -> String {
    let _serial = CAPTURE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        run();
    });
    let output = log.0.lock().unwrap().clone();
    String::from_utf8(output).unwrap()
}
