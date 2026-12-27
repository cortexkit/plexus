use std::process::{Command, Stdio};

use super::bounded;
use cortexkit_test_support::ckdev_binary;
use plexus_core::test_scratch::Scratch;

#[test]
fn causes_prints_the_release_list_without_starting_the_module() {
    let home = Scratch::directory("causes-flag-home");
    let binary = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    let output = bounded::child_output(
        Command::new(&binary)
            .arg("--causes")
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_DATA_HOME", home.path().join("data"))
            .env("XDG_STATE_HOME", home.path().join("state"))
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .stdin(Stdio::null()),
        "print causes",
    )
    .expect("run ck-plexus --causes");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(std::fs::read_dir(home.path()).unwrap().next().is_none());
    assert_eq!(
        output.stdout,
        plexus_core::causes::list().to_json().as_bytes()
    );
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/reasons-v1/causes-plexus.json");
    if std::env::var("PLEXUS_REGENERATE_REASONS").as_deref() == Ok("1") {
        std::fs::write(&fixture, &output.stdout).unwrap();
    }
    assert_eq!(output.stdout, std::fs::read(fixture).unwrap());
}
