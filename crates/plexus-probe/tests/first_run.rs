//! A run that starts while the guest is still being compiled. The guest is
//! compiled once per process, so this test needs a test program of its own.

use std::sync::{Arc, Barrier};

use plexus_probe::{ProbeSandbox, ProbeValue, ReturnSchema};
use serde_json::{json, Value};

/// A probe may become due while the guest is still being compiled. It waits
/// for that, and the wait doesn't count against its time budget: a debug build
/// compiles for about as long as a run may take.
#[test]
fn a_run_that_arrives_during_preparation_waits_and_succeeds() {
    let start = Arc::new(Barrier::new(2));
    let preparing = std::thread::spawn({
        let start = Arc::clone(&start);
        move || {
            start.wait();
            ProbeSandbox::warm_up()
        }
    });
    start.wait();
    let result = ProbeSandbox::new(Vec::<String>::new())
        .expect("the run waits for the sandbox")
        .run(
            "() => true",
            json!({}),
            &ReturnSchema::Bool,
            |_: &str, _: Value| Err::<Value, _>("no action is declared".to_string()),
        );
    assert_eq!(result, Ok(ProbeValue::Bool(true)));
    assert_eq!(preparing.join().expect("the preparation ends"), Ok(()));
}
