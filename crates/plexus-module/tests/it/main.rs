#[path = "../support/bounded.rs"]
mod bounded;
#[path = "../support/fixture_launcher.rs"]
mod fixture_launcher;
#[path = "../support/rust_sources.rs"]
mod rust_sources;

mod check_catalog;
mod cli_help;
mod consent_requester;
mod consumer_identity_source_scan;
mod doctor;
mod fixture_launch;
mod launch_nonce_source_scan;
mod manifest_flag;
mod removed_claim_operations;
mod server_listed_plugins;
mod smoke_probe;
mod version_flag;
#[cfg(windows)]
mod windows_program_info;
