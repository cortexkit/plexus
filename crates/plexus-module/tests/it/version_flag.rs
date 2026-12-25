//! `ck-plexus --version` must answer outside supervision. Placement scripts run
//! it on a staged binary before any supervisor has set SUBC_MODULE_ID, and it
//! used to exit with "SUBC_MODULE_ID is not set" like a normal launch.

use super::bounded;

use std::process::Command;

use cortexkit_test_support::ckdev_binary;

/// It only reads the source, which is the same on every system, and takes about ten seconds of
/// a hosted runner.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "reads only source files; the Linux run checks them"
)]
fn test_binary_spawns_use_ckdev_names() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    cortexkit_test_support::assert_test_binary_spawns(&[crates]);
}

#[test]
fn version_answers_with_no_supervisor_environment() {
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    let output = bounded::child_output(
        Command::new(&binary).arg("--version").env_clear(),
        "test binary command",
    )
    .expect("run ck-plexus --version");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "--version exited {:?}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stdout.trim(), plexus_module::version_line());
    assert!(
        stdout.contains(env!("PLEXUS_BUILD_COMMIT")),
        "the version line names the build commit: {stdout}"
    );
}

#[test]
fn admin_version_reports_the_daemon_build_identity() {
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus-admin"));
    let output = bounded::child_output(
        Command::new(&binary).arg("--version").env_clear(),
        "test binary command",
    )
    .expect("run ck-plexus-admin --version");
    assert!(
        output.status.success(),
        "--version exited {:?}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        plexus_module::version_line().replacen("ck-plexus ", "ck-plexus-admin ", 1)
    );
}

#[test]
fn a_normal_launch_still_requires_the_supervisor_environment() {
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    let output = bounded::child_output(Command::new(&binary).env_clear(), "test binary command")
        .expect("run ck-plexus");
    let stderr = String::from_utf8_lossy(&output.stderr);
    // A refusal, not a crash: a panic also exits unsuccessfully (101), so the
    // exit code and the reason are checked, not only failure.
    assert_eq!(
        output.status.code(),
        Some(1),
        "a launch without SUBC_MODULE_ID must refuse, not start or crash: {stderr}"
    );
    assert!(
        stderr.starts_with("ck-plexus: ") && stderr.contains("SUBC_MODULE_ID"),
        "the refusal must name the missing supervisor variable: {stderr}"
    );
}

/// An argument that is not UTF-8 is refused like any other unexpected launch,
/// never by a panic while reading the command line.
#[cfg(unix)]
#[test]
fn a_non_utf8_argument_does_not_panic() {
    use std::os::unix::ffi::OsStrExt;
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    let output = bounded::child_output(
        Command::new(&binary)
            .arg(std::ffi::OsStr::from_bytes(b"--vers\xffion"))
            .env_clear(),
        "test binary command",
    )
    .expect("run ck-plexus");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "a non-UTF-8 argument must not panic: {stderr}"
    );
    assert_ne!(output.status.code(), Some(101), "{stderr}");
}

fn admin_probe_command(root: &std::path::Path, args: &[&str]) -> Command {
    use std::fs;

    for name in ["home", "tmp", "run", "local"] {
        fs::create_dir_all(root.join(name)).expect("create probe sandbox directory");
    }
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus-admin"));
    let mut command = Command::new(&binary);
    command
        .args(args)
        .env_clear()
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("TMPDIR", root.join("tmp"))
        .env("TEMP", root.join("tmp"))
        .env("TMP", root.join("tmp"))
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("LOCALAPPDATA", root.join("local"))
        // Poison values prove the probe answers before logging, fleet identity
        // handling, connection-file discovery or a runtime can touch them.
        .env("RUST_LOG", "trace")
        .env("SUBC_MODULE_ID", "probe-decoy-module")
        .env("SUBC_LAUNCH_NONCE", "probe-decoy-nonce")
        .env("SUBC_CONNECTION_FILE", root.join("absent-connection.json"));
    command
}

/// `ck` allows two seconds for this answer. One slow start on a busy machine says nothing about
/// the program, so one start of ten within the limit is enough. A program that waits for
/// anything before it answers is slow every time.
#[test]
fn admin_ck_domain_handshake_is_one_fast_silent_line_before_anything_else() {
    use std::time::{Duration, Instant};

    let scratch = plexus_core::test_scratch::Scratch::directory("admin-domain-probe");
    let mut command = admin_probe_command(scratch.path(), &["--ck-domain"]);
    let mut took = Vec::new();
    for _ in 0..10 {
        let started = Instant::now();
        let output = bounded::child_output(&mut command, "admin --ck-domain probe")
            .expect("run ck-plexus-admin --ck-domain");
        took.push(started.elapsed());

        assert!(
            output.status.success(),
            "--ck-domain exited {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "--ck-domain must write nothing to stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).expect("UTF-8 headline"),
            "Service Connections: list and remove permissions, add services and search providers\n"
        );
        if took.last() < Some(&Duration::from_secs(2)) {
            return;
        }
    }
    panic!("--ck-domain never answered within the two-second handshake budget: {took:?}");
}

#[test]
fn admin_ck_domain_is_refused_beside_other_arguments_and_kept_out_of_help() {
    let scratch = plexus_core::test_scratch::Scratch::directory("admin-domain-probe-args");
    for args in [
        &["--ck-domain", "extra"][..],
        &["--ck-domain", "--help"][..],
        &["--help", "--ck-domain"][..],
        &["--version", "--ck-domain"][..],
        &["list-grants", "--ck-domain"][..],
        &["list-grants", "--subc", "x", "--ck-domain"][..],
    ] {
        let mut command = admin_probe_command(scratch.path(), args);
        let output = bounded::child_output(&mut command, "refused --ck-domain combination")
            .expect("run refused --ck-domain combination");
        assert!(
            !output.status.success(),
            "{args:?} must not be accepted: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            output.stdout.is_empty(),
            "{args:?} must not print a headline or help on stdout: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.is_empty() && !stderr.contains("panicked"),
            "{args:?}: {stderr}"
        );
    }

    let mut help_command = admin_probe_command(scratch.path(), &["--help"]);
    let help = bounded::child_output(&mut help_command, "admin --help").expect("run admin --help");
    assert!(help.status.success());
    assert!(
        !String::from_utf8_lossy(&help.stdout).contains("--ck-domain"),
        "--help must not advertise the handshake flag"
    );
}
