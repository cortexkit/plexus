#![allow(dead_code)]

//! Completion waits for test workers and child processes must not turn a missing event into a hung suite.

use std::future::Future;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const WAIT: Duration = Duration::from_secs(2);

// Store-backed race workers include serialized durable writes, not just a
// channel handoff. Ordinary full-run withdrawal rounds reached 1.175 s; shared
// disk stalls have also exceeded 2 s. Keep an order-of-magnitude margin over
// that measured round while retaining a finite deadlock watchdog.
pub const STORE_WORK_WAIT: Duration = Duration::from_secs(10);

// Test executables can share a heavily loaded runner with many other tests.
// A 30 s bound has killed isolated child tests on Windows x64 CI, where some
// neighboring tests take over 60 s. Allow two minutes to detect a hang, not
// to assert how fast a healthy child should start or run.
const CHILD_HANG_GUARD: Duration = Duration::from_secs(120);
const SKIP_SCRATCH_SWEEP: &str = include_str!("scratch_env.txt").trim_ascii_end();

/// Kill a long-running test service and reap it without blocking indefinitely.
/// A timed-out destructor must not defeat the test's outer async deadline.
pub fn kill_and_wait_within(
    child: &mut std::process::Child,
    timeout: Duration,
    label: &str,
) -> std::io::Result<std::process::ExitStatus> {
    let _ = child.kill();
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("{label}: child did not exit within {timeout:?} after kill"),
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait for a channel message without letting a missing reply hang its test.
pub async fn recv_within<T>(
    receive: impl Future<Output = Option<T>>,
    timeout: Duration,
    expected: &str,
) -> T {
    match recv_option_within(receive, timeout, expected).await {
        Some(value) => value,
        None => panic!("{expected}: reply channel closed before a reply arrived"),
    }
}

/// Bound a receive where channel closure is itself an expected outcome.
pub async fn recv_option_within<T>(
    receive: impl Future<Output = Option<T>>,
    timeout: Duration,
    expected: &str,
) -> Option<T> {
    match tokio::time::timeout(timeout, receive).await {
        Ok(value) => value,
        Err(_) => panic!("{expected}: timed out waiting {timeout:?} for a reply"),
    }
}

pub struct Task<T> {
    done: mpsc::Receiver<std::thread::Result<T>>,
    thread: JoinHandle<()>,
}

impl<T: Send + 'static> Task<T> {
    pub fn spawn(work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, done) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            let _ = tx.send(result);
        });
        Self { done, thread }
    }

    pub fn join(self) -> Result<T, String> {
        self.join_timeout(WAIT)
    }

    pub fn join_timeout(self, timeout: Duration) -> Result<T, String> {
        let result = self.done.recv_timeout(timeout).map_err(|error| {
            // Dropping a JoinHandle detaches it: never autojoin an unresponsive
            // worker while unwinding the test that should report the failure.
            format!("test worker did not finish within {timeout:?}: {error}")
        })?;
        // The result is sent immediately before return, with no further I/O.
        self.thread
            .join()
            .map_err(|_| "test worker panicked after completion".to_owned())?;
        result.map_err(|panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "test worker panicked".to_owned())
        })
    }
}

/// Spawn a child with concurrent pipe drains and the shared hang guard.
/// The result preserves spawn errors so callers can retry transient executable-busy errors.
pub fn child_output(
    command: &mut std::process::Command,
    label: &str,
) -> std::io::Result<std::process::Output> {
    child_output_within(command, CHILD_HANG_GUARD, label)
}

/// Override the guard only when testing the watchdog itself.
pub fn child_output_within(
    command: &mut std::process::Command,
    timeout: Duration,
    label: &str,
) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    use std::sync::{Arc, OnceLock};

    if !command.get_envs().any(|(key, _)| key == SKIP_SCRATCH_SWEEP) {
        command.env(SKIP_SCRATCH_SWEEP, "1");
    }
    let name = format!(
        "{} {}",
        command.get_program().to_string_lossy(),
        command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let deadline = Instant::now() + timeout;
    let (mut child, spawn_started) = loop {
        let spawn_started = Instant::now();
        match command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => break (child, spawn_started),
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                panic!("{label}: child command `{name}` remained busy for {timeout:?}: {error}");
            }
            Err(error) => return Err(error),
        }
    };
    let spawn_elapsed = spawn_started.elapsed();
    let stdout = child.stdout.take().expect("piped child stdout");
    let stderr = child.stderr.take().expect("piped child stderr");
    let stdout_first = Arc::new(OnceLock::new());
    let stderr_first = Arc::new(OnceLock::new());
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    {
        let first = Arc::clone(&stdout_first);
        std::thread::spawn(move || {
            let _ = out_tx.send(read_child_pipe(stdout, spawn_started, &first));
        });
    }
    {
        let first = Arc::clone(&stderr_first);
        std::thread::spawn(move || {
            let _ = err_tx.send(read_child_pipe(stderr, spawn_started, &first));
        });
    }

    let mut status = None;
    let mut out = None;
    let mut err = None;
    while status.is_none() || out.is_none() || err.is_none() {
        if status.is_none() {
            status = child.try_wait()?;
        }
        if out.is_none() {
            if let Ok(result) = out_rx.try_recv() {
                out = Some(result?);
            }
        }
        if err.is_none() {
            if let Ok(result) = err_rx.try_recv() {
                err = Some(result?);
            }
        }
        if status.is_some() && out.is_some() && err.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let first_output = match stdout_first
                .get()
                .into_iter()
                .chain(stderr_first.get())
                .min()
            {
                Some(elapsed) => format!("first output observed {elapsed:?} after starting spawn"),
                None => "no output".to_owned(),
            };
            let pending = [
                (status.is_none(), "exit"),
                (out.is_none(), "stdout EOF"),
                (err.is_none(), "stderr EOF"),
            ]
            .into_iter()
            .filter_map(|(missing, phase)| missing.then_some(phase))
            .collect::<Vec<_>>()
            .join(", ");
            terminate_child_tree(&mut child);
            panic!(
                "{label}: child command `{name}` did not finish within {timeout:?} \
                 (spawn returned after {spawn_elapsed:?}; {first_output}; waiting for {pending})"
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    Ok(std::process::Output {
        status: status.expect("child exited before completion"),
        stdout: out.expect("child stdout closed before completion"),
        stderr: err.expect("child stderr closed before completion"),
    })
}

fn read_child_pipe(
    mut pipe: impl std::io::Read,
    spawn_started: Instant,
    first_output: &std::sync::OnceLock<Duration>,
) -> std::io::Result<Vec<u8>> {
    let mut first_byte = [0];
    match pipe.read_exact(&mut first_byte) {
        Ok(()) => {
            let _ = first_output.set(spawn_started.elapsed());
            let mut bytes = first_byte.to_vec();
            pipe.read_to_end(&mut bytes)?;
            Ok(bytes)
        }
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// Run one test of the current test binary as a child process, with `envs`
/// set, and return its output once it finishes within the shared hang guard.
///
/// The child must exit successfully and report exactly one passed test.
/// `--exact` with a name that matches nothing runs zero tests and still exits
/// successfully, so without that check a parent asserting what the child did
/// NOT print would pass without the scenario having run. Ignored tests run too
/// (`--include-ignored`), so a fixture meant only for a child can be ignored
/// and never reports a pass for a run that did nothing.
pub fn child_test_output(test: &str, envs: &[(&str, &str)], label: &str) -> std::process::Output {
    let mut command =
        std::process::Command::new(std::env::current_exe().expect("current test executable"));
    command.args(["--exact", test, "--nocapture", "--include-ignored"]);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = child_output(&mut command, label)
        .unwrap_or_else(|error| panic!("{label}: could not start {test}: {error}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{label}: {test} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 1 passed;"),
        "{label}: {test} did not run exactly one test: {stdout}"
    );
    output
}

fn terminate_child_tree(child: &mut std::process::Child) {
    use std::process::Stdio;
    #[cfg(unix)]
    {
        // The child owns a process group so descendants cannot keep its pipes
        // open after the leader exits. `kill` targets that group, not the test.
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}
