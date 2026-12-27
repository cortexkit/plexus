#![forbid(unsafe_code)]

use std::process::ExitCode;

/// A startup failure is printed to stderr as one plain line before the process
/// exits. Plexus's other diagnostics go to its log file under its data
/// directory, but the daemon captures each module's stderr separately (that
/// capture is what `ck module logs` and test harnesses read), so a module that
/// dies during startup, such as when the daemon's one-time launch secret
/// cannot be read, must say why there too.
fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(command) if command == "doctor" => {
            return plexus_module::doctor::run(&args.collect::<Vec<_>>());
        }
        Some(command) if command == "restore" => {
            return plexus_module::restore::run(&args.collect::<Vec<_>>());
        }
        Some(command) if command == "--causes" => {
            if let Some(argument) = args.next() {
                eprintln!(
                    "ck-plexus: unexpected argument {}; see --help",
                    argument.to_string_lossy()
                );
                return ExitCode::from(2);
            }
            print!("{}", plexus_core::causes::list().to_json());
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    // Choose the process default before any client builds a rustls config:
    // rustls cannot pick automatically when the local bus also enables ring.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // The main thread drives `run_entry` through `block_on`, so it runs plexus's
    // work like any runtime thread and is protected first, the same way.
    if let Err(error) = plexus_core::thread_protection::protect_current_thread() {
        eprintln!("ck-plexus: {error}");
        return ExitCode::FAILURE;
    }
    let runtime = match plexus_module::daemon_runtime::build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("ck-plexus: failed to build runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(plexus_module::run_entry()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ck-plexus: {error}");
            ExitCode::FAILURE
        }
    }
}
