//! `gh run cancel`, `gh run rerun` and `gh workflow run` through the real
//! facade and REST transport against a fake GitHub. The same cases are the
//! samples the owner of the `gh` shim builds against.
use super::v22::Run;
use super::*;
use sha2::{Digest, Sha256};

const GRANTS: &[(&str, &str)] = &[
    ("cancel_workflow_run", "write"),
    ("force_cancel_workflow_run", "write"),
    ("rerun_workflow_run", "write"),
    ("rerun_failed_workflow_jobs", "write"),
    ("rerun_workflow_job", "write"),
    ("dispatch_workflow", "write"),
    ("github.actions.run.get", "read"),
    ("github.actions.job.get", "read"),
];
const RUN: &str = "/repos/org/repo/actions/runs/123";
const JOB: &str = "/repos/org/repo/actions/jobs/456";
const DISPATCH: &str = "/repos/org/repo/actions/workflows/ci.yml/dispatches";
const RUN_URL: &str = "https://github.com/org/repo/actions/runs/789";

fn request(action: &str, target: Value, body: Value) -> Value {
    let mut request = json!({"operation":"gh.route", "gh_route_schema":1, "action":action,
        "repository":"org/repo", "manifest_version":23, "rung_as_of_unix_secs":1793066213,
        "metadata":{"agent_id":"alfonso-aft", "pid":4242}, "target":target});
    if !body.is_null() {
        request["body"] = body;
    }
    request
}

fn run_with(answers: &[(u16, Value)]) -> Run {
    Run::with_grants(answers.to_vec(), "", GRANTS)
}

fn cancel() -> Value {
    request("run cancel", json!({"run_id":123}), Value::Null)
}

fn force_cancel() -> Value {
    request("run cancel", json!({"run_id":123}), json!({"force":true}))
}

fn rerun(body: Value) -> Value {
    request("run rerun", json!({"run_id":123}), body)
}

fn rerun_job() -> Value {
    request("run rerun", json!({"job_id":456}), Value::Null)
}

/// GitHub's answer to a read of the run, whose code comes from `head`.
fn run_from(head: Value) -> (u16, Value) {
    (
        200,
        json!({"id":123, "name":"CI", "status":"completed",
            "repository":{"full_name":"org/repo"}, "head_repository":head}),
    )
}

fn own_run() -> (u16, Value) {
    run_from(json!({"full_name":"org/repo"}))
}

fn fork_run() -> (u16, Value) {
    run_from(json!({"full_name":"contributor/repo", "fork":true}))
}

fn job() -> (u16, Value) {
    (
        200,
        json!({"id":456, "run_id":123, "name":"test", "status":"completed"}),
    )
}

/// The answers GitHub gives in turn to `request`: those to the reads that have
/// to come first, for a run of the repository itself, and then `answer`.
fn answers(request: &Value, answer: (u16, Value)) -> Vec<(u16, Value)> {
    let mut answers = Vec::new();
    if request["action"] == "run rerun" {
        if !request["target"]["job_id"].is_null() {
            answers.push(job());
        }
        answers.push(own_run());
    }
    answers.push(answer);
    answers
}

/// The calls of the reads in [`answers`], in the form [`Run::wire`] gives.
fn reads(request: &Value) -> Vec<(String, Value)> {
    let mut paths = Vec::new();
    if request["action"] == "run rerun" {
        if !request["target"]["job_id"].is_null() {
            paths.push(JOB);
        }
        paths.push(RUN);
    }
    paths
        .into_iter()
        .map(|path| (format!("GET {path} HTTP/1.1"), Value::Null))
        .collect()
}

fn start() -> Value {
    request(
        "workflow run",
        json!({"workflow":"ci.yml"}),
        json!({"ref":"main", "inputs":{"os":"linux"}}),
    )
}

/// GitHub's answer to a start since API version 2026-03-10.
fn started() -> Value {
    json!({"workflow_run_id":789, "run_url":"https://api.github.com/repos/org/repo/actions/runs/789",
        "html_url":RUN_URL})
}

/// The name of an accepted request, the request, GitHub's answer, the path and
/// body GitHub got, and the result the caller gets.
type Accepted = (&'static str, Value, (u16, Value), String, Value, Value);

fn accepted() -> Vec<Accepted> {
    let plain = || json!({"accepted":true});
    let debug = || json!({"enable_debug_logging":true});
    vec![
        (
            "run-cancel",
            cancel(),
            (202, json!({})),
            format!("{RUN}/cancel"),
            json!({}),
            plain(),
        ),
        (
            "run-cancel-force",
            force_cancel(),
            (202, json!({})),
            format!("{RUN}/force-cancel"),
            json!({}),
            plain(),
        ),
        (
            "run-rerun",
            rerun(Value::Null),
            (201, json!({})),
            format!("{RUN}/rerun"),
            json!({}),
            plain(),
        ),
        (
            "run-rerun-debug",
            rerun(json!({"debug":true})),
            (201, json!({})),
            format!("{RUN}/rerun"),
            debug(),
            plain(),
        ),
        (
            "run-rerun-failed",
            rerun(json!({"failed":true})),
            (201, json!({})),
            format!("{RUN}/rerun-failed-jobs"),
            json!({}),
            plain(),
        ),
        (
            "run-rerun-failed-debug",
            rerun(json!({"failed":true, "debug":true})),
            (201, json!({})),
            format!("{RUN}/rerun-failed-jobs"),
            debug(),
            plain(),
        ),
        (
            "run-rerun-job",
            rerun_job(),
            (201, json!({})),
            format!("{JOB}/rerun"),
            json!({}),
            plain(),
        ),
        (
            "run-rerun-job-debug",
            request("run rerun", json!({"job_id":456}), json!({"debug":true})),
            (201, json!({})),
            format!("{JOB}/rerun"),
            debug(),
            plain(),
        ),
        (
            "workflow-run",
            start(),
            (200, started()),
            DISPATCH.into(),
            json!({"ref":"main", "inputs":{"os":"linux"}}),
            json!({"accepted":true, "run_id":789, "html_url":RUN_URL}),
        ),
        (
            "workflow-run-without-run-named",
            request(
                "workflow run",
                json!({"workflow":42}),
                json!({"ref":"refs/tags/v1.2.3"}),
            ),
            (204, Value::Null),
            "/repos/org/repo/actions/workflows/42/dispatches".into(),
            json!({"ref":"refs/tags/v1.2.3"}),
            plain(),
        ),
    ]
}

/// GitHub's refusals: a name, the request, the status and message, and the
/// reason the caller gets, if the wording is a reviewed one.
type VendorRefusal = (
    &'static str,
    Value,
    u16,
    &'static str,
    Option<(&'static str, &'static str)>,
);

fn vendor_refusals() -> Vec<VendorRefusal> {
    let run = |reason| Some(("WorkflowRun", reason));
    let workflow = |reason| Some(("Workflow", reason));
    vec![
        (
            "github-run-already-completed",
            cancel(),
            409,
            "Cannot cancel a workflow run that is completed.",
            run("run_already_completed"),
        ),
        (
            "github-run-already-completed-force",
            force_cancel(),
            409,
            "Cannot cancel a workflow run that is completed.",
            run("run_already_completed"),
        ),
        (
            "github-run-not-queued-yet",
            cancel(),
            409,
            "Cannot cancel a workflow run that has not been queued yet.",
            run("run_not_queued_yet"),
        ),
        (
            "github-run-already-running",
            rerun(Value::Null),
            403,
            "This workflow is already running",
            run("run_already_running"),
        ),
        (
            "github-run-too-old",
            rerun(json!({"failed":true})),
            403,
            "Unable to retry this workflow run because it was created over a month ago",
            run("run_too_old_to_rerun"),
        ),
        (
            "github-no-dispatch-trigger",
            start(),
            422,
            "Workflow does not have 'workflow_dispatch' trigger",
            workflow("workflow_dispatch_trigger_missing"),
        ),
        (
            "github-unexpected-inputs",
            start(),
            422,
            "Unexpected inputs provided: [\"os\"]",
            workflow("unexpected_inputs"),
        ),
        (
            "github-required-input-missing",
            start(),
            422,
            "Required input 'version' not provided",
            workflow("required_input_missing"),
        ),
        (
            "github-ref-not-found",
            start(),
            422,
            "No ref found for: main",
            workflow("ref_not_found"),
        ),
        (
            "github-permission-missing",
            cancel(),
            403,
            "Resource not accessible by integration",
            None,
        ),
    ]
}

/// The name of a request that a read stops, the request, and GitHub's answers to
/// its reads.
type StoppedByRead = (&'static str, Value, Vec<(u16, Value)>);

/// Repeats that are refused because the read of the run doesn't show that the
/// run's code comes from the repository itself.
fn from_a_fork() -> Vec<StoppedByRead> {
    vec![
        ("run-rerun-from-fork", rerun(Value::Null), vec![fork_run()]),
        (
            "run-rerun-failed-from-fork",
            rerun(json!({"failed":true})),
            vec![fork_run()],
        ),
        (
            "run-rerun-job-from-fork",
            rerun_job(),
            vec![job(), fork_run()],
        ),
        (
            "run-rerun-fork-deleted",
            rerun(Value::Null),
            vec![run_from(Value::Null)],
        ),
    ]
}

/// GitHub's answer when the read of a run fails and a later one may work.
fn failed_read() -> StoppedByRead {
    (
        "run-rerun-read-failed",
        rerun(Value::Null),
        vec![(500, Value::Null)],
    )
}

/// Requests refused before anything is claimed or sent, by the field the
/// refusal names. [`oversized_inputs`] is one more, left out of the samples
/// for its size.
fn malformed() -> Vec<(&'static str, Value, &'static str)> {
    let workflow = |workflow: Value| {
        request(
            "workflow run",
            json!({"workflow":workflow}),
            json!({"ref":"main"}),
        )
    };
    let with_ref = |name: Value| {
        request(
            "workflow run",
            json!({"workflow":"ci.yml"}),
            json!({"ref":name}),
        )
    };
    let with_inputs = |inputs: Value| {
        request(
            "workflow run",
            json!({"workflow":"ci.yml"}),
            json!({"ref":"main", "inputs":inputs}),
        )
    };
    let mut unknown = cancel();
    unknown["force"] = json!(true);
    let many: serde_json::Map<_, _> = (0..26)
        .map(|index| (format!("input-{index:02}"), json!("x")))
        .collect();
    vec![
        ("unknown-top-level-field", unknown, "force"),
        (
            "run-cancel-with-body",
            request("run cancel", json!({"run_id":123}), json!({"failed":false})),
            "failed",
        ),
        (
            "run-cancel-force-not-boolean",
            request("run cancel", json!({"run_id":123}), json!({"force":"true"})),
            "force",
        ),
        (
            "run-cancel-job",
            request("run cancel", json!({"job_id":456}), Value::Null),
            "job_id",
        ),
        (
            "run-cancel-zero",
            request("run cancel", json!({"run_id":0}), Value::Null),
            "run_id",
        ),
        (
            "run-rerun-without-id",
            request("run rerun", json!({}), Value::Null),
            "run_id",
        ),
        (
            "run-rerun-with-both-ids",
            request(
                "run rerun",
                json!({"run_id":123, "job_id":456}),
                Value::Null,
            ),
            "run_id",
        ),
        (
            "run-rerun-job-failed",
            request("run rerun", json!({"job_id":456}), json!({"failed":true})),
            "failed",
        ),
        (
            "run-rerun-failed-not-boolean",
            rerun(json!({"failed":"true"})),
            "failed",
        ),
        (
            "run-rerun-debug-not-boolean",
            rerun(json!({"debug":1})),
            "debug",
        ),
        (
            "run-rerun-unknown-field",
            rerun(json!({"attempt":2})),
            "attempt",
        ),
        (
            "workflow-with-slash",
            workflow(json!("dir/ci.yml")),
            "workflow",
        ),
        (
            "workflow-with-backslash",
            workflow(json!("dir\\ci.yml")),
            "workflow",
        ),
        (
            "workflow-with-dot-dot",
            workflow(json!("..ci.yml")),
            "workflow",
        ),
        (
            "workflow-with-control-character",
            workflow(json!("ci\n.yml")),
            "workflow",
        ),
        ("workflow-empty", workflow(json!("")), "workflow"),
        ("workflow-zero", workflow(json!(0)), "workflow"),
        (
            "workflow-too-long",
            workflow(json!("a".repeat(256))),
            "workflow",
        ),
        (
            "ref-missing",
            request("workflow run", json!({"workflow":"ci.yml"}), json!({})),
            "ref",
        ),
        ("ref-with-colon", with_ref(json!("other:main")), "ref"),
        (
            "ref-with-control-character",
            with_ref(json!("ma\tin")),
            "ref",
        ),
        ("ref-too-long", with_ref(json!("a".repeat(256))), "ref"),
        (
            "inputs-too-many",
            with_inputs(Value::Object(many)),
            "inputs",
        ),
        (
            "inputs-value-not-a-string",
            with_inputs(json!({"debug":true})),
            "inputs",
        ),
        (
            "workflow-run-unknown-field",
            request(
                "workflow run",
                json!({"workflow":"ci.yml"}),
                json!({"ref":"main", "return_run_details":true}),
            ),
            "return_run_details",
        ),
    ]
}

fn oversized_inputs(bytes: usize) -> Value {
    let mut request = start();
    request["body"]["inputs"] = json!({"os":"x".repeat(bytes - "os".len())});
    request
}

/// One sample: the request, every call GitHub got with its answer, and the
/// facade's whole reply.
fn sample(name: &str, request: &Value, answers: &[(u16, Value)], run: &Run) -> Value {
    let reply = run.call(request);
    let github: Vec<_> = run
        .wire()
        .into_iter()
        .zip(answers)
        .map(|((line, body), (status, answer))| {
            json!({"request_line":line, "request_body":body, "status":status, "response":answer})
        })
        .collect();
    json!({"name":name, "request":request, "github":github, "reply":reply})
}

#[test]
fn each_run_request_writes_once_and_replays_its_answer() {
    for (name, request, answer, path, body, result) in accepted() {
        let run = run_with(&answers(&request, answer));
        let first = run.call(&request);
        assert_eq!(
            first["result"],
            json!({"status":"completed", "result":result}),
            "{name}: {first}"
        );
        let mut sent = reads(&request);
        sent.push((format!("POST {path} HTTP/1.1"), body));
        assert_eq!(run.wire(), sent, "{name}");
        assert_eq!(run.call(&request)["result"], first["result"], "{name}");
        assert_eq!(run.wire(), sent, "{name}: a nonce must send only once");
        run.server.join().unwrap();
    }
}

#[test]
fn nothing_but_the_named_run_comes_back_from_a_start() {
    let mut answer = started();
    answer["note"] = json!("PRIVATE_MARKER");
    let run = run_with(&[(200, answer)]);
    let reply = run.call(&start());
    assert_eq!(
        reply["result"]["result"],
        json!({"accepted":true, "run_id":789, "html_url":RUN_URL})
    );
    run.server.join().unwrap();
    // The same fields in the answer to a cancel mean nothing.
    let run = run_with(&[(202, started())]);
    let reply = run.call(&cancel());
    assert_eq!(reply["result"]["result"], json!({"accepted":true}));
    run.server.join().unwrap();
}

#[test]
fn a_workflow_file_name_is_one_encoded_path_segment() {
    let run = run_with(&[(204, Value::Null)]);
    let reply = run.call(&request(
        "workflow run",
        json!({"workflow":"build %2f & test?.yml"}),
        json!({"ref":"main"}),
    ));
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(
        run.wire()[0].0,
        "POST /repos/org/repo/actions/workflows/build%20%252f%20%26%20test%3F.yml/dispatches HTTP/1.1"
    );
    run.server.join().unwrap();
}

/// A flag that is off is the same request as one without the flag, so the
/// second spelling finds the first one's receipt.
#[test]
fn a_flag_that_is_off_equals_one_left_out() {
    let run = run_with(&[own_run(), (201, json!({}))]);
    let first = run.call(&rerun(json!({"failed":false, "debug":false})));
    assert_eq!(first["result"]["status"], "completed", "{first}");
    for body in [Value::Null, json!({}), json!({"debug":false})] {
        assert_eq!(run.call(&rerun(body))["result"], first["result"]);
    }
    assert_eq!(
        run.wire()[1..],
        [(format!("POST {RUN}/rerun HTTP/1.1"), json!({}))]
    );
    let other = run.call(&rerun(json!({"debug":true})));
    assert_eq!(other["result"]["refusal_code"], "nonce_payload_mismatch");
    run.server.join().unwrap();
}

#[test]
fn a_cancel_that_is_not_forced_is_the_ordinary_one() {
    let run = run_with(&[(202, json!({}))]);
    let unforced = request("run cancel", json!({"run_id":123}), json!({"force":false}));
    let first = run.call(&unforced);
    assert_eq!(first["result"]["status"], "completed", "{first}");
    assert_eq!(run.call(&cancel())["result"], first["result"]);
    assert_eq!(
        run.wire(),
        [(format!("POST {RUN}/cancel HTTP/1.1"), json!({}))]
    );
    let forced = run.call(&force_cancel());
    assert_eq!(forced["result"]["refusal_code"], "nonce_payload_mismatch");
    run.server.join().unwrap();
}

#[test]
fn githubs_refusals_give_a_reason_from_the_closed_list() {
    for (name, request, status, message, reason) in vendor_refusals() {
        let answer = json!({"message":message, "status":status.to_string()});
        let answers = answers(&request, (status, answer));
        let run = run_with(&answers);
        let reply = run.call(&request);
        let code = match reason {
            Some((resource, reason)) => format!(
                "vendor_rejected{{status: {status}, errors: [{{\"code\":\"custom\",\"reason\":\"{reason}\",\"resource\":\"{resource}\"}}]}}"
            ),
            None => format!("vendor_rejected{{status: {status}}}"),
        };
        assert_eq!(reply["result"]["refusal_code"], code, "{name}: {reply}");
        assert_eq!(reply["result"]["retry_same_nonce"], false, "{name}");
        assert!(!reply.to_string().contains(message), "{name}: {reply}");
        assert_eq!(run.call(&request)["result"], reply["result"], "{name}");
        assert_eq!(run.wire().len(), answers.len(), "{name}");
        run.server.join().unwrap();
    }
}

#[test]
fn a_run_whose_code_comes_from_a_fork_is_never_repeated() {
    let mut without_head = own_run();
    without_head
        .1
        .as_object_mut()
        .unwrap()
        .remove("head_repository");
    let mut other_run = own_run();
    other_run.1["id"] = json!(124);
    let mut other_repository = own_run();
    other_repository.1["repository"]["full_name"] = json!("org/other");
    let unclear = [
        ("no head repository", without_head),
        ("another run", other_run),
        ("another repository", other_repository),
        ("no run at all", (200, json!({}))),
    ]
    .map(|(name, answer)| (name, rerun(Value::Null), vec![answer]));
    for (name, request, answers) in from_a_fork().into_iter().chain(unclear) {
        let run = run_with(&answers);
        let first = run.call(&request);
        assert_eq!(
            first["result"],
            json!({"status":"refused", "refusal_code":"run_from_a_fork",
                "code":"run_from_a_fork", "transmission":"not_sent",
                "retryable":false, "retry_same_nonce":false,
                "detail":{"message":"This run's code comes from a fork, so a bot can't repeat it. A person has to repeat it on GitHub."}}),
            "{name}: {first}"
        );
        assert_eq!(run.call(&request)["result"], first["result"], "{name}");
        assert_eq!(run.wire(), reads(&request), "{name}: only the reads");
        run.server.join().unwrap();
    }
}

#[test]
fn the_repository_of_a_run_is_compared_without_case() {
    let mut answer = run_from(json!({"full_name":"ORG/Repo"}));
    answer.1["repository"]["full_name"] = json!("Org/Repo");
    let run = run_with(&[answer, (201, json!({}))]);
    let reply = run.call(&rerun(Value::Null));
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    run.server.join().unwrap();
}

/// Not knowing where the code comes from isn't the same as knowing that it
/// comes from a fork. The refusal says what failed, and the same nonce may read
/// again and then write.
#[test]
fn a_failed_read_of_the_run_sends_no_write_and_may_be_tried_again() {
    const UNKNOWN: &str = "pre_dispatch_read_incomplete{reason: transport_unknown}";
    const INVALID: &str = "pre_dispatch_read_incomplete{reason: invalid_response}";
    let mut other_job = job();
    other_job.1["id"] = json!(457);
    let mut job_without_run = job();
    job_without_run.1.as_object_mut().unwrap().remove("run_id");
    let gone = || (404, json!({"message":"Not Found"}));
    let hidden = || {
        (
            403,
            json!({"message":"Resource not accessible by integration"}),
        )
    };
    let run_reads = [
        ("500", (500, Value::Null), UNKNOWN),
        ("404", gone(), "vendor_rejected{status: 404}"),
        ("403", hidden(), "vendor_rejected{status: 403}"),
    ];
    let job_reads = [
        ("job 404", gone(), "vendor_rejected{status: 404}"),
        ("job 403", hidden(), "vendor_rejected{status: 403}"),
        ("another job", other_job, INVALID),
        ("job without a run", job_without_run, INVALID),
    ];
    let cases = run_reads
        .into_iter()
        .flat_map(|(name, answer, code)| {
            [
                (name, rerun(Value::Null), vec![answer.clone()], code),
                (name, rerun_job(), vec![job(), answer], code),
            ]
        })
        .chain(
            job_reads
                .into_iter()
                .map(|(name, answer, code)| (name, rerun_job(), vec![answer], code)),
        );
    for (name, request, failed, code) in cases {
        let mut all = failed.clone();
        all.extend(answers(&request, (201, json!({}))));
        let run = run_with(&all);
        let first = run.call(&request);
        assert_eq!(
            first["result"],
            json!({"status":"refused", "refusal_code":code,
                "transmission":"not_sent", "retry_same_nonce":true}),
            "{name}: {first}"
        );
        assert_eq!(
            run.wire(),
            reads(&request)[..failed.len()],
            "{name}: only reads"
        );
        let retry = run.call(&request);
        assert_eq!(retry["result"]["status"], "completed", "{name}: {retry}");
        assert_eq!(run.wire().len(), all.len(), "{name}");
        run.server.join().unwrap();
    }
}

#[test]
fn a_malformed_run_request_is_refused_by_field_and_never_sent() {
    let too_large = ("inputs-too-large", oversized_inputs(65_536), "inputs");
    let run = run_with(&[]);
    for (name, request, field) in malformed().into_iter().chain([too_large]) {
        let reply = run.call(&request);
        assert_eq!(
            reply["result"]["refusal_code"],
            format!("request_field_forbidden{{field: {field}}}"),
            "{name}: {reply}"
        );
    }
    assert!(run.wire().is_empty());
    run.server.join().unwrap();

    let run = run_with(&[(204, Value::Null)]);
    let reply = run.call(&oversized_inputs(65_535));
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    run.server.join().unwrap();
}

#[test]
fn an_unknown_outcome_stays_unknown_and_is_not_sent_again() {
    for (_, request, ..) in accepted() {
        let answers = answers(&request, (500, Value::Null));
        let run = run_with(&answers);
        let first = run.call(&request);
        assert_eq!(first["result"], json!({"status":"outcome_unknown"}));
        assert_eq!(run.call(&request)["result"], first["result"]);
        assert_eq!(run.wire().len(), answers.len(), "{request}");
        run.server.join().unwrap();
    }
}

#[test]
fn a_run_request_for_a_repository_of_another_bot_is_never_sent() {
    let run = run_with(&[]);
    for (_, mut request, ..) in accepted() {
        request["repository"] = json!("foreign/repo");
        let reply = run.call(&request);
        assert_eq!(reply["result"]["refusal_code"], "repository_unbound");
    }
    assert!(run.wire().is_empty());
    run.server.join().unwrap();
}

/// What a bot gets while no carried vocabulary defines the run requests. The
/// rules can't have given it the action, so a missing grant isn't the reason.
/// Once a vocabulary defines them, this sample has no place any more.
fn not_supported_yet(name: &str) -> Value {
    let run = run_with(&[]);
    run.keep_only_issue_creation();
    let sample = sample(name, &cancel(), &[], &run);
    run.server.join().unwrap();
    sample
}

const REGENERATE: &str = "PLEXUS_REGENERATE_BOT_RUN_SAMPLES";

#[test]
fn the_samples_for_the_gh_shim_are_the_facades_real_replies() {
    let mut samples = Vec::new();
    for (name, request, answer, ..) in accepted() {
        let answers = answers(&request, answer);
        let run = run_with(&answers);
        samples.push(sample(name, &request, &answers, &run));
        run.server.join().unwrap();
    }
    for (name, request, status, message, _) in vendor_refusals() {
        let answer = json!({"message":message, "status":status.to_string()});
        let answers = answers(&request, (status, answer));
        let run = run_with(&answers);
        samples.push(sample(name, &request, &answers, &run));
        run.server.join().unwrap();
    }
    for (name, request, answers) in from_a_fork().into_iter().chain([failed_read()]) {
        let run = run_with(&answers);
        samples.push(sample(name, &request, &answers, &run));
        run.server.join().unwrap();
    }
    for (name, request, _) in malformed() {
        let run = run_with(&[]);
        samples.push(sample(name, &request, &[], &run));
        run.server.join().unwrap();
    }
    samples.push(not_supported_yet("not-supported-yet"));
    let answers = [(500, Value::Null)];
    let run = run_with(&answers);
    samples.push(sample(
        "workflow-run-outcome-unknown",
        &start(),
        &answers,
        &run,
    ));
    run.server.join().unwrap();

    let mut document = json!({"samples":samples});
    document.sort_all_objects();
    let rendered = format!("{}\n", serde_json::to_string_pretty(&document).unwrap());
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../plexus-module/tests/fixtures/bot-request-runs-v1");
    if std::env::var(REGENERATE).as_deref() == Ok("1") {
        std::fs::write(directory.join("samples.json"), &rendered).unwrap();
        std::fs::write(
            directory.join("SHA256SUMS"),
            format!("{:x}  samples.json\n", Sha256::digest(&rendered)),
        )
        .unwrap();
    }
    let read = |name: &str| std::fs::read_to_string(directory.join(name)).unwrap();
    assert_eq!(
        read("samples.json"),
        rendered,
        "the replies changed; rerun with {REGENERATE}=1 and review the diff"
    );
    assert_eq!(
        read("SHA256SUMS"),
        format!("{:x}  samples.json\n", Sha256::digest(&rendered))
    );
}
