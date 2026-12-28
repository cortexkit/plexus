//! The ck-plexus daemon Tokio runtime.
//!
//! The runtime's pool threads carry `plexus-rt-*` names so a profiler (macOS
//! `sample`, Linux `perf`) can identify the daemon runtime. Tokio shares the
//! naming callback between async workers and blocking threads; callback order
//! does not reliably identify a thread's role, so the names do not claim one.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

/// Name prefix for all daemon runtime pool threads (`plexus-rt-0`, ...).
pub const RUNTIME_THREAD_PREFIX: &str = "plexus-rt";

fn thread_name(sequence: usize) -> String {
    format!("{RUNTIME_THREAD_PREFIX}-{sequence}")
}

/// The daemon runtime builder: a multi-thread runtime with every driver
/// enabled and named, protected worker and blocking threads. Thread counts are Tokio's
/// defaults, exactly as `#[tokio::main]` built before; only the names are new.
pub fn builder() -> tokio::runtime::Builder {
    let spawned = Arc::new(AtomicUsize::new(0));
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    builder.thread_name_fn(move || {
        let sequence = spawned.fetch_add(1, Ordering::SeqCst);
        thread_name(sequence)
    });
    // Every pool thread, async or blocking, guards itself against other
    // same-user programs before it runs any task; one that cannot stops the
    // process.
    builder.on_thread_start(plexus_core::thread_protection::protect_runtime_thread);
    builder
}

/// How long a finished daemon waits for threads that are still in a call.
const LAST_CALLS: std::time::Duration = std::time::Duration::from_millis(500);

/// Run the daemon to its end. Fails only when the OS refuses the threads, in
/// which case there is no daemon to run.
///
/// `main` has stopped its own tasks by the end of itself. A call to another
/// module that nobody waits for any more can still sit in a thread for half a
/// minute, and Tokio would wait for that thread without a limit. The process
/// ends without it: every store write is one transaction, so none is left half done.
pub fn run<T>(main: impl std::future::Future<Output = T>) -> std::io::Result<T> {
    let runtime = build()?;
    let result = runtime.block_on(main);
    runtime.shutdown_timeout(LAST_CALLS);
    Ok(result)
}

fn build() -> std::io::Result<tokio::runtime::Runtime> {
    builder().build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_that_hangs_does_not_hold_up_the_end() {
        let (hang_up, hanging) = std::sync::mpsc::channel::<()>();
        let started = std::time::Instant::now();
        let result = run(async {
            let (entered, inside) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                tokio::task::block_in_place(|| {
                    entered.send(()).unwrap();
                    let _ = hanging.recv_timeout(std::time::Duration::from_secs(30));
                });
            });
            inside.await.unwrap();
            7
        });
        assert_eq!(result.unwrap(), 7);
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        drop(hang_up);
    }

    #[test]
    fn daemon_runtime_names_workers_and_blocking_threads_without_claiming_roles() {
        let runtime = build().expect("daemon test runtime builds");
        let worker = runtime.block_on(async {
            // `block_on` polls its future on the calling thread, so hop onto
            // the pool to observe a worker thread's name.
            tokio::task::spawn(async {
                std::thread::current()
                    .name()
                    .unwrap_or("<unnamed>")
                    .to_string()
            })
            .await
            .expect("worker probe runs")
        });
        let blocking = runtime.block_on(async {
            tokio::task::spawn_blocking(|| {
                std::thread::current()
                    .name()
                    .unwrap_or("<unnamed>")
                    .to_string()
            })
            .await
            .expect("blocking probe runs")
        });
        for (role, name) in [("async", worker), ("blocking", blocking)] {
            let sequence = name
                .strip_prefix("plexus-rt-")
                .and_then(|suffix| suffix.parse::<usize>().ok());
            assert!(
                sequence.is_some(),
                "{role} work runs on a numbered daemon runtime thread, got {name:?}",
            );
        }
    }

    #[test]
    fn daemon_runtime_protects_workers_and_blocking_threads() {
        use plexus_core::thread_protection::current_thread_is_protected;
        let runtime = build().expect("daemon test runtime builds");
        let worker = runtime.block_on(async {
            tokio::task::spawn(async { current_thread_is_protected() })
                .await
                .expect("worker probe runs")
        });
        let blocking = runtime.block_on(async {
            tokio::task::spawn_blocking(current_thread_is_protected)
                .await
                .expect("blocking probe runs")
        });
        assert!(worker, "async work runs on a protected runtime thread");
        assert!(blocking, "blocking work runs on a protected runtime thread");
    }
}
