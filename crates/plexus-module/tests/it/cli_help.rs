use super::bounded;
use cortexkit_test_support::ckdev_binary;
use plexus_core::test_scratch::Scratch;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use subc_transport::connection_file::{self, ConnectionInfo, Endpoint};

/// Give each child its own HOME, runtime dir and temp dir so connection-file
/// discovery can never reach a daemon running on the test machine. The scratch
/// guard is returned so it stays alive until the child exits.
fn isolated_admin(args: &[&str]) -> (Scratch, Command) {
    let scratch = Scratch::directory("admin-cli");
    for name in ["home", "run", "tmp", "local"] {
        fs::create_dir_all(scratch.join(name)).expect("create isolated admin directory");
    }
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus-admin"));
    let mut command = Command::new(&binary);
    command
        .args(args)
        .env_clear()
        // Windows can't open any socket without this variable.
        .envs(std::env::var_os("SystemRoot").map(|path| ("SystemRoot", path)))
        .env("HOME", scratch.join("home"))
        .env("USERPROFILE", scratch.join("home"))
        .env("XDG_RUNTIME_DIR", scratch.join("run"))
        .env("TMPDIR", scratch.join("tmp"))
        .env("TEMP", scratch.join("tmp"))
        .env("TMP", scratch.join("tmp"))
        .env("LOCALAPPDATA", scratch.join("local"))
        .env("APPDATA", scratch.join("local"));
    (scratch, command)
}

fn admin(args: &[&str]) -> Output {
    let (_scratch, mut command) = isolated_admin(args);
    bounded::child_output(&mut command, "admin command").expect("run admin")
}

fn write_connection(path: &Path, port: u16) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create connection parent");
    }
    let info = ConnectionInfo {
        schema: connection_file::SCHEMA_VERSION,
        wire_version: None,
        endpoints: vec![Endpoint {
            host: "127.0.0.1".to_owned(),
            port,
        }],
        key: vec![0x42; connection_file::KEY_LEN],
        daemon_id: [0x11; connection_file::DAEMON_ID_LEN],
        pid: 4242,
        daemon_ver: "test".to_owned(),
    };
    #[cfg(unix)]
    {
        // Write owner-only directly: discovery checks the file's own mode and
        // ownership, not ancestor modes under a shared test scratch root.
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("create connection file");
        serde_json::to_writer_pretty(&mut file, &info).expect("write connection file");
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .expect("set owner-only mode");
    }
    #[cfg(windows)]
    connection_file::write_atomic(path, &info).expect("write connection file");
}

fn assert_command_help(command: &str, child: Option<&str>, help: &str) -> String {
    let mut args = vec![command];
    args.extend(child);
    let name = args.join(" ");
    args.extend(["--invalid", help]);
    let output = admin(&args);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{name} {help}: {stderr}");
    assert!(
        stdout.contains(&format!("usage: ck plexus-admin {name}")),
        "{stdout}"
    );
    assert!(stdout.contains("options:"), "{stdout}");
    assert!(!stdout.contains("--ck-domain"), "{stdout}");
    assert!(stderr.is_empty(), "{name} {help}: {stderr}");
    stdout
}

#[test]
fn every_command_and_subcommand_answers_help_offline() {
    let top = admin(&["--help"]);
    assert!(top.status.success());
    assert!(admin(&["--bogus", "--help"]).status.success());
    let text = String::from_utf8(top.stdout).unwrap();
    let listing = text
        .split_once("commands:\n")
        .unwrap()
        .1
        .split("\n\n")
        .next()
        .unwrap();
    let commands: BTreeSet<_> = listing
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|line| !line.starts_with(' '))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(!commands.is_empty());
    for command in commands {
        let stdout = assert_command_help(command, None, "--help");
        if let Some((_, subcommands)) = stdout.split_once("subcommands:\n") {
            for line in subcommands.lines().take_while(|line| !line.is_empty()) {
                let child = line.split_whitespace().next().unwrap();
                assert_command_help(command, Some(child), "--help");
            }
        }
    }
}

/// Each place that reads the flag, once: alone, after an unknown command, after
/// a command and after a subcommand.
#[test]
fn the_short_help_flag_answers_like_the_long_one() {
    for unnamed in [&["-h"][..], &["--bogus", "-h"][..]] {
        let output = admin(unnamed);
        assert!(output.status.success());
        assert_eq!(output.stdout, admin(&["--help"]).stdout);
    }
    assert_command_help("grant", None, "-h");
    assert_command_help("github-watch", Some("export"), "-h");
}

#[test]
fn usage_and_command_help_mark_subc_optional() {
    let top = admin(&["--help"]);
    assert!(top.status.success());
    let top_text = String::from_utf8_lossy(&top.stdout);
    assert!(
        top_text.contains("usage: ck plexus-admin <command> [--subc <connection file>] [flags]"),
        "{top_text}"
    );
    assert!(top_text.contains("optional"), "{top_text}");
    assert!(
        !top_text.contains("daemon connection file (required)"),
        "{top_text}"
    );

    for args in [
        &["list-grants", "--help"][..],
        &["issue-ticket", "--help"][..],
        &["github-watch", "export", "--help"][..],
    ] {
        let output = admin(args);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("usage: ck plexus-admin "), "{text}");
        assert!(
            text.contains("Daemon connection file (optional;"),
            "{args:?}: {text}"
        );
        assert!(
            !text.contains("Daemon connection file (required)"),
            "{text}"
        );
        assert!(!text.contains("--ck-domain"), "{text}");
    }
}

#[test]
fn no_service_names_tried_places_and_the_plain_sentence() {
    for args in [
        &["list-grants"][..],
        &["issue-ticket", "--app", "linear", "--actions", "*"][..],
    ] {
        let (scratch, mut command) = isolated_admin(args);
        let output =
            bounded::child_output(&mut command, "admin without service").expect("run admin");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}: {:?}", output.stdout);
        assert!(
            stderr.contains("The CortexKit service doesn't seem to be running")
                && stderr.contains("ck stack status"),
            "{args:?}: {stderr}"
        );
        let runtime_file = scratch
            .join("run")
            .join(connection_file::CONNECTION_FILE_NAME);
        let mut installed_file: PathBuf = scratch.join("home");
        for part in [".local", "share", "cortexkit", "run"] {
            installed_file.push(part);
        }
        installed_file.push(connection_file::CONNECTION_FILE_NAME);
        let temp_dir = scratch.join("tmp");
        for tried in [runtime_file, installed_file, temp_dir] {
            assert!(
                stderr.contains(&tried.display().to_string()),
                "{args:?}: error must name tried location {}: {stderr}",
                tried.display()
            );
        }
    }
}

#[test]
fn command_without_subc_uses_subc_connection_file() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind closed-port probe");
    let port = listener.local_addr().expect("local addr").port();
    // Nothing listens on this port, so a reached connect attempt fails at once
    // with a transport error naming the chosen file, never discovery's message.
    drop(listener);

    for args in [
        &["list-grants"][..],
        &["issue-ticket", "--app", "linear", "--actions", "*"][..],
    ] {
        let (scratch, mut command) = isolated_admin(args);
        let named = scratch.join("named-env-connection.json");
        write_connection(&named, port);
        command.env("SUBC_CONNECTION_FILE", &named);
        let output = bounded::child_output(&mut command, "admin via SUBC_CONNECTION_FILE")
            .expect("run admin");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("connect {}", named.display()))
                && !stderr.contains("no usable subc connection file"),
            "{args:?}: must connect through SUBC_CONNECTION_FILE's file: {stderr}"
        );
    }
}

#[test]
fn explicit_wrong_subc_path_never_falls_back() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fallback listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let port = listener.local_addr().expect("local addr").port();

    let (scratch, mut command) = isolated_admin(&["list-grants"]);
    let named = scratch.join("fallback-connection.json");
    write_connection(&named, port);
    let mut installed = scratch.join("home");
    for part in [".local", "share", "cortexkit", "run"] {
        installed.push(part);
    }
    installed.push(connection_file::CONNECTION_FILE_NAME);
    write_connection(&installed, port);

    let wrong = scratch
        .join("wrong-explicit")
        .join("missing-connection.json");
    command.args(["--subc", wrong.to_str().expect("utf-8 path")]);
    command.env("SUBC_CONNECTION_FILE", &named);
    let output =
        bounded::child_output(&mut command, "admin with wrong explicit subc").expect("run admin");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(
        stderr.contains(&wrong.display().to_string()),
        "error must name the explicit path it failed on: {stderr}"
    );
    assert!(
        !stderr.contains(&named.display().to_string())
            && !stderr.contains(&installed.display().to_string()),
        "must not fall back to SUBC_CONNECTION_FILE or default locations: {stderr}"
    );
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("fallback service must not be contacted: {other:?}"),
    }
    drop(scratch);
}

#[test]
fn invalid_options_are_named_before_startup() {
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    let output = bounded::child_output(
        Command::new(&binary).arg("--bogus").env_clear(),
        "daemon invalid option",
    )
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("--bogus") && stderr.contains("--help"),
        "{stderr}"
    );
    assert!(!stderr.contains("logger"), "{stderr}");

    for args in [
        &["--bogus"][..],
        &["list-grants", "--json", "--subc", "x"][..],
    ] {
        let output = admin(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(64), "{stderr}");
        assert!(
            stderr.contains(args[if args[0] == "--bogus" { 0 } else { 1 }]),
            "{stderr}"
        );
        assert!(stderr.contains("--help"), "{stderr}");
    }
}

#[test]
fn a_value_without_its_option_is_refused_with_the_options_of_the_command() {
    for (arguments, expected) in [
        (
            ["remove-policy", "policy-1"].as_slice(),
            "unexpected argument 'policy-1'; remove-policy takes --policy",
        ),
        (
            &["list-connections", "exa"],
            "unexpected argument 'exa'; list-connections takes no options",
        ),
    ] {
        let output = admin(arguments);
        assert_eq!(output.status.code(), Some(64));
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains(expected), "{text}");
    }
}
