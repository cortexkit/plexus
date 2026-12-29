//! A reader that stops early, as in `ck plexus-admin … | head -1`. `println!` answers that with a
//! panic and exit code 101.

use super::bounded;
use cortexkit_test_support::ckdev_binary;
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Run a command whose reader is gone before the first byte. Returns what it said on stderr, too.
fn without_reader(binary: &Path, argument: &str) -> (ExitStatus, String) {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut child = Command::new(binary)
        .arg(argument)
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // At most a few lines come on stderr, so they fit into its pipe until the command has ended.
    let deadline = Instant::now() + bounded::HANG_GUARD;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = bounded::kill_and_wait_within(&mut child, bounded::HANG_GUARD, argument);
            panic!("{argument} didn't end");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut said = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    (status, said)
}

#[test]
fn a_report_ends_quietly_without_its_reader() {
    let admin = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus-admin"));
    let module = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    for (binary, argument) in [
        (&admin, "--help"),
        (&admin, "--version"),
        (&module, "--help"),
        (&module, "--version"),
    ] {
        let (status, said) = without_reader(binary, argument);
        assert!(status.success(), "{argument}: {status}: {said}");
        assert_eq!(said, "", "{argument}");
    }
}

/// Another program reads these, and half of one must not pass for a whole one.
#[test]
fn a_document_without_its_reader_is_an_error_in_words() {
    let module = ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus"));
    for argument in ["--manifest", "--causes"] {
        let (status, said) = without_reader(&module, argument);
        assert_eq!(status.code(), Some(1), "{argument}: {said}");
        assert!(said.contains("could not be written"), "{argument}: {said}");
        assert!(!said.contains("panicked"), "{argument}: {said}");
    }
}
