//! A reader that stops early, as in `ck plexus-admin … | head -1`. `println!` answers that with a
//! panic and exit code 101.

use super::bounded;
use cortexkit_test_support::ckdev_binary;
use std::process::{Command, Output, Stdio};

/// Run a command whose reader is gone before the first byte.
fn without_reader(binary: &str, argument: &'static str) -> Output {
    let mut command = Command::new(ckdev_binary(binary));
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    command.arg(argument).stdout(writer).stderr(Stdio::piped());
    bounded::Task::spawn(move || command.output())
        .join()
        .unwrap()
        .unwrap()
}

#[test]
fn a_report_ends_quietly_without_its_reader() {
    for (binary, argument) in [
        (env!("CARGO_BIN_EXE_ck-plexus-admin"), "--help"),
        (env!("CARGO_BIN_EXE_ck-plexus-admin"), "--version"),
        (env!("CARGO_BIN_EXE_ck-plexus"), "--help"),
        (env!("CARGO_BIN_EXE_ck-plexus"), "--version"),
    ] {
        let output = without_reader(binary, argument);
        assert!(output.status.success(), "{argument}: {output:?}");
        assert!(output.stderr.is_empty(), "{argument}: {output:?}");
    }
}

/// Another program reads these, and half of one must not pass for a whole one.
#[test]
fn a_document_without_its_reader_is_an_error_in_words() {
    for argument in ["--manifest", "--causes"] {
        let output = without_reader(env!("CARGO_BIN_EXE_ck-plexus"), argument);
        assert_eq!(output.status.code(), Some(1), "{argument}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("could not be written"), "{argument}: {said}");
        assert!(!said.contains("panicked"), "{argument}: {said}");
    }
}
