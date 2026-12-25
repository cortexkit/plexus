use cortexkit_test_support::ckdev_binary;
use cortexkit_windows_program_info::{check_program, Program};

/// A program without its name builds and runs all the same, so only this test notices when the
/// call in `build.rs` gets lost.
#[test]
fn windows_shows_the_name_version_and_icon_of_both_programs() {
    for (path, file, description) in [
        (
            ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus")),
            "ck-plexus",
            "Service Connections",
        ),
        (
            ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus-admin")),
            "ck-plexus-admin",
            "Service Connections Command Line",
        ),
    ] {
        check_program(
            path.as_ref(),
            &Program {
                file,
                description,
                version: env!("CARGO_PKG_VERSION"),
            },
        )
        .unwrap_or_else(|wrong| panic!("{wrong}"));
    }
}
