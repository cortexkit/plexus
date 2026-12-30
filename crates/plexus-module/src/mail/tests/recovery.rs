use super::*;

const FIXTURE: &str = "mail::tests::recovery::killed_mail_source_fixture";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn killed_mail_source_fixture() {
    let Some(directory) = std::env::var_os("PLEXUS_TEST_MAIL_RECOVERY_DIRECTORY") else {
        return;
    };
    let directory = Path::new(&directory);
    let step = std::env::var("PLEXUS_TEST_MAIL_RECOVERY_STEP").unwrap();
    let mut rig = Rig::at(Some(directory));
    let address_id = rig
        .mail()
        .open_store()
        .ok()
        .unwrap()
        .address_id(ACCOUNT)
        .unwrap();
    rig.owner.assign(&address_id, START);
    assert!(rig.mail().refresh_once());
    rig.standard_binds().await;
    rig.clock.advance(MINUTE);
    rig.message();
    let checkpoint = match step.as_str() {
        "admitted" => {
            let (_, changes) = rig.mail().look_once(START);
            assert_eq!(changes.len(), 1);
            Value::Null
        }
        "frozen" => {
            // Stop after the real handler has frozen a batch, before any
            // reply is written to the consumer's frame stream.
            let binding = rig.routes.binding(2, 1).unwrap().unwrap();
            super::super::serve(&rig.state, &binding, batch("7", Value::Null)).unwrap()
        }
        "released" => body(&rig.call(2, batch("7", Value::Null)).await)["result"].clone(),
        "acknowledged" => {
            let notice: Value =
                serde_json::from_slice(&std::fs::read(directory.join("released.json")).unwrap())
                    .unwrap();
            body(&rig.call(2, batch("7", notice["position"].clone())).await)["result"].clone()
        }
        _ => panic!("unknown mail recovery step"),
    };
    let output = directory.join(format!("{step}.json"));
    let staging = output.with_extension("part");
    std::fs::write(&staging, checkpoint.to_string()).unwrap();
    std::fs::rename(staging, output).unwrap();
    // Let the parent kill the process with its database and routes still open.
    std::thread::park_timeout(Duration::from_secs(30));
    panic!("fixture exited without being killed");
}

#[test]
fn killed_after_admission_freeze_and_release_delivers_one_notice() {
    let scratch = Scratch::directory("assigned-mail-recovery");
    let executable = cortexkit_test_support::ckdev_binary(std::env::current_exe().unwrap());
    let run = |step: &str| {
        let mut child = std::process::Command::new(&executable)
            .args(["--exact", FIXTURE])
            .env("PLEXUS_TEST_MAIL_RECOVERY_DIRECTORY", scratch.path())
            .env("PLEXUS_TEST_MAIL_RECOVERY_STEP", step)
            .spawn()
            .unwrap();
        let marker = scratch.path().join(format!("{step}.json"));
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !marker.is_file() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "mail fixture stopped before {step}"
            );
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("timed out waiting for {step}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        serde_json::from_slice::<Value>(&std::fs::read(marker).unwrap()).unwrap()
    };
    run("admitted");
    let frozen = run("frozen");
    assert_eq!(frozen["count"], 1);
    let released = run("released");
    assert_eq!(released, frozen);
    assert_eq!(
        run("acknowledged"),
        json!({"outcome":"nothing","position":released["position"],"more":false})
    );
}
