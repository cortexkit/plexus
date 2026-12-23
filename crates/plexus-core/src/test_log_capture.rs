//! In-process log capture for unit tests that assert on diagnostics.
//!
//! With only one registered dispatcher, tracing-core 0.1.36 uses the current
//! thread's default to compute process-wide callsite interest. A test on
//! another thread can then register a callsite as `Never` even while capture
//! is active. Rebuilding the cache at capture entry misses those new callsites.
use std::sync::{Arc, LazyLock, Mutex};
use tracing::{level_filters::LevelFilter, Dispatch};
use tracing_subscriber::layer::SubscriberExt;

static CAPTURE: Mutex<()> = Mutex::new(());
// Keep a second dispatcher registered whenever capture is live, so both new
// callsites and rebuilds consult the dispatcher registry. The anchor stays
// alive between captures, is never a default, and enables no levels on its own.
static DISPATCH_ANCHOR: LazyLock<Dispatch> =
    LazyLock::new(|| Dispatch::new(tracing_subscriber::registry().with(LevelFilter::OFF)));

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
    LazyLock::force(&DISPATCH_ANCHOR);
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let output = log.0.lock().unwrap().clone();
    String::from_utf8(output).unwrap()
}

#[test]
fn first_event_on_another_thread_does_not_disable_capture() {
    fn emit(message: &str) {
        tracing::error!(target: "governance", "{message}");
    }

    let logs = capture_logs(|| {
        // Register this callsite on a thread without a capture before hitting
        // the same callsite on the capturing thread.
        let outside = std::thread::spawn(|| emit("outside capture"));
        outside.join().unwrap();
        emit("inside capture");
    });
    assert_eq!(logs.lines().count(), 1, "{logs}");
    assert!(logs.contains("inside capture"), "{logs}");
}
