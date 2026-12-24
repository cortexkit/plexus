//! What happens while a health probe waits on a vendor that never answers:
//! polling goes on, and a shutdown names the probe instead of reporting a stuck
//! task and starts no further one.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A loopback MCP endpoint that accepts connections and answers nothing
/// until released, standing in for a vendor that is slow to reply.
/// After release it closes every held and later connection at once.
struct SilentVendor {
    url: String,
    accepted: Arc<AtomicUsize>,
    release: Option<std::sync::mpsc::Sender<()>>,
}

impl SilentVendor {
    /// Listen on a fresh loopback port. Each accepted connection sends
    /// `connection_id` on `entered`.
    fn start(connection_id: &'static str, entered: std::sync::mpsc::Sender<&'static str>) -> Self {
        crate::test_support::assert_loopback_is_not_proxied();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepted);
        let (release, released) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = entered.send(connection_id);
                // Nothing is ever sent on `release`; dropping it ends this
                // wait at once, for this connection and every later one.
                let _ = released.recv_timeout(crate::bounded::HANG_GUARD);
                drop(stream);
            }
        });
        Self {
            url,
            accepted,
            release: Some(release),
        }
    }

    fn release(&mut self) {
        self.release.take();
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// Module state with one credential-free MCP connection per entry, each
/// served at its own URL, so a health probe of each reaches its own vendor.
fn probed_state(connections: &[(&str, &str)]) -> Arc<ModuleState> {
    let store = Arc::new(crate::test_support::open_memory_store("probe-shutdown"));
    let schema = json!({"type": "object", "properties": {"team": {"type": "string"}}});
    for (connection_id, url) in connections {
        // Manifest keys allow only lowercase letters, digits and underscores.
        let key = format!("stub_{}", connection_id.replace('-', "_"));
        store
            .upsert_manifest(
                plexus_core::storage::CATALOG_PRINCIPAL,
                &crate::test_mcp_manifest(&key, url, &schema),
            )
            .expect("store manifest");
        store
            .insert_connection(
                "direct",
                connection_id,
                &key,
                "active",
                &json!({"required": [], "optional": [], "write_enabling": ["team"]}),
            )
            .expect("insert connection");
    }
    Arc::new(ModuleState {
        health: Arc::new(health::HealthState::new()),
        runtime: runtime_for_test(store),
    })
}

/// Wait on a blocking channel without holding up the runtime.
async fn first_probe(entered: std::sync::mpsc::Receiver<&'static str>) -> &'static str {
    tokio::task::spawn_blocking(move || entered.recv_timeout(crate::bounded::HANG_GUARD))
        .await
        .expect("wait for a probe")
        .expect("the health probe must reach a vendor")
}

/// A task stopped while its health probe waits on a vendor overruns
/// its grace doing what a blocking vendor call must do, so shutdown names
/// the probe and its connection at info instead of warning about a task
/// that failed to stop.
#[test]
fn shutdown_during_a_health_probe_names_the_probe_at_info() {
    const TEST: &str =
        "scheduler_shutdown_leg_tests::shutdown_during_a_health_probe_names_the_probe_at_info";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = crate::bounded::child_output(
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", TEST, "--nocapture"])
                .env("PLEXUS_LOG_STDERR_CHILD", "1"),
            "health probe shutdown diagnostic child",
        )
        .expect("run health probe shutdown child");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        crate::test_support::assert_exactly_one_test_passed(TEST, &output);
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("task=\"health probes\""))
            .collect();
        assert_eq!(lines.len(), 1, "one shutdown line for the probes: {stderr}");
        let parsed = cortexkit_log::parse_line(lines[0]).expect("fleet-formatted diagnostic");
        assert_eq!(parsed.logger, "plexus.wire", "{}", lines[0]);
        assert_eq!(
            parsed.level,
            cortexkit_log::ParsedLevel::Info,
            "{}",
            lines[0]
        );
        // The probe's age varies, so check the text on either side of it.
        assert!(
            lines[0].contains(
                "background task is waiting on a vendor leg at the end of its shutdown grace; aborting the task without waiting for the vendor task=\"health probes\" purpose=\"health probe\" connection_id=conn-probe action=\"catalog discovery\" running_ms="
            ) && lines[0].ends_with(
                " grace_ms=50"
            ),
            "{}",
            lines[0]
        );
        return;
    }
    crate::test_logging::init_child();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("multi-thread runtime");
    runtime.block_on(async {
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let mut vendor = SilentVendor::start("conn-probe", entered_tx);
        let state = probed_state(&[("conn-probe", &vendor.url)]);
        let (shutdown, stop) = mpsc::channel::<()>(1);
        state.runtime.probe_waits.polls_done();
        let (task, legs) = health_probes::spawn(state, stop);
        first_probe(entered).await;
        drop(shutdown);
        stop_task_watching(
            "health probes",
            task,
            std::time::Duration::from_millis(50),
            Some(&legs),
        )
        .await;
        vendor.release();
    });
}

/// Stop arriving while one health probe waits on its vendor lets that probe
/// finish, but no probe of the next connection starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopping_task_starts_no_new_health_probe() {
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let mut first = SilentVendor::start("conn-first", entered_tx.clone());
    let mut second = SilentVendor::start("conn-second", entered_tx);
    let state = probed_state(&[("conn-first", &first.url), ("conn-second", &second.url)]);
    let (shutdown, stop) = mpsc::channel::<()>(1);
    state.runtime.probe_waits.polls_done();
    let (task, _legs) = health_probes::spawn(Arc::clone(&state), stop);
    let probed = first_probe(entered).await;
    drop(shutdown);
    // The task's blocking section cannot see the closed channel; a
    // listener task on another worker raises its stop flag. Give that task
    // ample time to run before the held probe returns.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // Release both, so a task that ignores the stop probes the other
    // connection at once instead of hanging on it.
    first.release();
    second.release();
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .expect("the task stops once the held probe returns")
        .expect("the task ends cleanly");
    let (probed_vendor, other_vendor) = if probed == "conn-first" {
        (&first, &second)
    } else {
        (&second, &first)
    };
    assert!(
        probed_vendor.accepted() >= 1,
        "the held probe reached its vendor"
    );
    assert_eq!(
        other_vendor.accepted(),
        0,
        "no probe of another connection starts after the stop"
    );
}

/// A server that accepts and never answers must not hold up polling: the
/// scheduler goes on with its passes, and the health report stays current,
/// while the probe still waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polling_goes_on_while_a_probe_waits() {
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let mut vendor = SilentVendor::start("conn-probe", entered_tx);
    let state = probed_state(&[("conn-probe", &vendor.url)]);
    let (probe_shutdown, probe_stop) = mpsc::channel::<()>(1);
    state.runtime.probe_waits.polls_done();
    let (probes, legs) = health_probes::spawn(Arc::clone(&state), probe_stop);
    first_probe(entered).await;

    let (shutdown, stop) = mpsc::channel::<()>(1);
    let scheduler = crate::test_support::spawn_test_scheduler(Arc::clone(&state), stop);
    assert!(
        crate::test_support::scheduler_passes(&state.health, 5).await,
        "the scheduler must run its passes"
    );
    assert_eq!(
        legs.current().expect("the probe still waits").connection_id,
        "conn-probe"
    );
    let subc_protocol::session::ModuleControlResponse::HealthCheck { metrics, .. } =
        state.health.report()
    else {
        panic!("expected a health check response");
    };
    assert_eq!(metrics.expect("metrics")["connections"], json!(1));

    drop(shutdown);
    drop(probe_shutdown);
    vendor.release();
    for task in [scheduler, probes] {
        tokio::time::timeout(crate::bounded::HANG_GUARD, task)
            .await
            .expect("the task stops")
            .expect("the task ends cleanly");
    }
}
