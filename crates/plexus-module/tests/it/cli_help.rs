use super::bounded;
use cortexkit_test_support::ckdev_binary;
use std::process::{Command, Output};
use std::time::Duration;

fn admin(args: &[&str]) -> Output {
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus-admin"));
    bounded::child_output(
        Command::new(&binary).args(args).env_clear(),
        Duration::from_secs(60),
        "admin help",
    )
    .expect("run admin")
}

#[test]
fn every_command_and_subcommand_answers_both_help_flags_offline() {
    let top = admin(&["--help"]);
    assert!(top.status.success());
    for help in ["--help", "-h"] {
        assert!(admin(&["--bogus", help]).status.success());
    }
    let text = String::from_utf8(top.stdout).unwrap();
    let listing = text
        .split_once("commands:\n")
        .unwrap()
        .1
        .split("\n\n")
        .next()
        .unwrap();
    let commands: Vec<_> = listing
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|line| !line.starts_with(' '))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(!commands.is_empty());
    for command in commands {
        for help in ["--help", "-h"] {
            let output = admin(&[command, "--invalid", help]);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{command} {help}: {stderr}");
            assert!(
                stdout.contains(&format!("usage: ck-plexus-admin {command}")),
                "{stdout}"
            );
            assert!(stdout.contains("options:"), "{stdout}");
            assert!(stderr.is_empty(), "{command} {help}: {stderr}");
            if let Some((_, subcommands)) = stdout.split_once("subcommands:\n") {
                for line in subcommands.lines().take_while(|line| !line.is_empty()) {
                    let child = line.split_whitespace().next().unwrap();
                    let output = admin(&[command, child, "--invalid", help]);
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    assert!(
                        output.status.success(),
                        "{command} {child} {help}: {stderr}"
                    );
                    assert!(
                        stdout.contains(&format!("usage: ck-plexus-admin {command} {child}")),
                        "{stdout}"
                    );
                    assert!(stdout.contains("options:"), "{stdout}");
                    assert!(stderr.is_empty(), "{stderr}");
                }
            }
        }
    }
}

#[test]
fn invalid_options_are_named_before_startup() {
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    let output = bounded::child_output(
        Command::new(&binary).arg("--bogus").env_clear(),
        Duration::from_secs(60),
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
