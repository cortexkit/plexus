//! Protection for the threads plexus starts itself.
//!
//! On Windows, any other program running as the same user can by default open
//! one of our threads and suspend it, read or rewrite its registers, or replace
//! its access control list, which is enough to take over what the thread is
//! doing. [`subc_os::protect_current_thread`] gives the calling thread an
//! access control list that refuses those requests. On macOS and Linux it does
//! nothing and always succeeds.
//!
//! The protection only reaches a thread that asks for it, so every thread
//! plexus starts asks first, before doing any work: std threads call
//! [`protect_current_thread`], and Tokio runtimes register
//! [`protect_runtime_thread`] as their `on_thread_start` hook. Threads that
//! libraries (HTTP clients, the probe compiler pool) or Windows itself start
//! inside the process never call it and stay unprotected; this module cannot
//! reach them.
//!
//! A thread that cannot be protected must not run unprotected: the caller turns
//! the error into a failure of whatever the thread was for.

use std::io;

/// Protect the calling thread from other programs running as the same user.
///
/// Call it first thing on a thread plexus starts. The error names the thread
/// and the operating system's reason, ready to report as it is.
pub fn protect_current_thread() -> io::Result<()> {
    protect_with(subc_os::protect_current_thread)
}

fn protect_with(protect: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    protect().map_err(|error| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        io::Error::new(
            error.kind(),
            format!(
                "could not protect thread '{name}' from other programs running as the same user: {error}"
            ),
        )
    })?;
    #[cfg(any(test, feature = "test-support"))]
    PROTECTED.with(|protected| protected.set(true));
    Ok(())
}

/// The `on_thread_start` hook for every Tokio runtime plexus builds.
///
/// Tokio gives the hook no way to fail, and a panic inside it only ends that
/// one thread: the runtime keeps running without the worker, and work queued
/// for it never runs. So a thread that cannot be protected stops the whole
/// process instead, and whoever supervises plexus sees it crash.
pub fn protect_runtime_thread() {
    if let Err(error) = protect_current_thread() {
        tracing::error!(
            target: "health",
            %error,
            "stopping the process rather than run unprotected"
        );
        // Runtime threads start before the log is set up (the daemon builds its
        // runtime first) and in the admin CLI, which has no log; stderr is the
        // only place the reason is sure to reach before the abort.
        std::eprintln!("{error}; stopping the process rather than run unprotected");
        std::process::abort();
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PROTECTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the calling thread has been through [`protect_current_thread`]
/// successfully, so tests can check that a runtime or thread is wired to it.
#[cfg(any(test, feature = "test-support"))]
pub fn current_thread_is_protected() -> bool {
    PROTECTED.with(|protected| protected.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_current_thread_succeeds_on_a_fresh_thread() {
        let outcome = std::thread::Builder::new()
            .name("plexus-protect-test".into())
            .spawn(|| {
                let before = current_thread_is_protected();
                let result = protect_current_thread().map_err(|error| error.to_string());
                (before, result, current_thread_is_protected())
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread finished");
        assert_eq!(outcome, (false, Ok(()), true));
    }

    #[test]
    fn protection_failure_names_the_thread_and_leaves_it_unmarked() {
        let outcome = std::thread::Builder::new()
            .name("plexus-protect-failure-test".into())
            .spawn(|| {
                let error = protect_with(|| Err(io::Error::other("access denied")))
                    .expect_err("a refused protection is an error");
                (error.to_string(), current_thread_is_protected())
            })
            .expect("spawn test thread")
            .join()
            .expect("test thread finished");
        assert_eq!(
            outcome,
            (
                "could not protect thread 'plexus-protect-failure-test' from other programs running as the same user: access denied".to_owned(),
                false
            )
        );
    }
}
