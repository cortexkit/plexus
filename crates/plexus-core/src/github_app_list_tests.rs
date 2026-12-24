use super::*;
use crate::test_http::FixedRequestServer;
use serde_json::Value;

const SAMPLES: &str = include_str!("../tests/fixtures/github-app-relay-v1/repositories.jsonl");

/// The recorded replies, unchanged since they were copied here.
fn sample(name: &str) -> Value {
    let sums = include_str!("../tests/fixtures/github-app-relay-v1/SHA256SUMS");
    let digest = crate::jcs::sha256_hex(SAMPLES.as_bytes());
    assert!(
        sums.contains(&format!("{digest}  repositories.jsonl")),
        "the recorded replies were changed here"
    );
    SAMPLES
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|sample| sample["name"] == name)
        .unwrap_or_else(|| panic!("no sample {name}"))
}

fn reply(sample: &Value) -> String {
    let body = sample["body"].as_str().unwrap();
    let retry = sample["retry_after"]
        .as_str()
        .map(|after| format!("Retry-After: {after}\r\n"))
        .unwrap_or_default();
    format!(
        "HTTP/1.1 {} Sample\r\n{retry}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        sample["status"],
        body.len()
    )
}

/// Read against a server that gives these replies in turn. Returns the request
/// lines it got as well.
fn read_with(replies: Vec<String>) -> (Result<Vec<AppRepository>, AppListError>, Vec<String>) {
    let (sender, requests) = std::sync::mpsc::channel();
    let (url, server) =
        FixedRequestServer::start(replies.len(), "relay list", move |index, request| {
            sender.send(request.to_owned()).unwrap();
            replies[index].clone()
        });
    let result = read(
        &format!("{url}/v1/relay/github/repositories"),
        b"ckwr_secret",
    );
    server.join().unwrap();
    (result, requests.iter().collect())
}

#[test]
fn all_pages_make_one_list() {
    let first = sample("first-page");
    let cursor = serde_json::from_str::<Value>(first["body"].as_str().unwrap()).unwrap()["cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let (listed, requests) = read_with(vec![reply(&first), reply(&sample("last-page"))]);
    let row = |id: i64, installation_id| AppRepository {
        id,
        full_name: format!("fixture-org/repo-{id}"),
        installation_id,
    };
    assert_eq!(
        listed.unwrap(),
        [row(812345678, 73150), row(812345681, 73153)]
    );
    assert!(requests[0].starts_with("GET /v1/relay/github/repositories HTTP/1.1"));
    assert!(requests[0]
        .to_ascii_lowercase()
        .contains("authorization: bearer ckwr_secret"));
    assert!(
        requests[1].starts_with(&format!(
            "GET /v1/relay/github/repositories?cursor={cursor} HTTP/1.1"
        )),
        "{}",
        requests[1]
    );
    assert_eq!(read_with(vec![reply(&sample("empty"))]).0, Ok(vec![]));
}

#[test]
fn a_part_of_the_list_is_no_list() {
    let (result, _) = read_with(vec![
        reply(&sample("first-page")),
        reply(&sample("github-unavailable")),
    ]);
    assert_eq!(result, Err(failed("http_502")));
}

#[test]
fn each_refusal_is_told_apart() {
    assert_eq!(
        read_with(vec![reply(&sample("unauthorized"))]).0,
        Err(AppListError::Refused)
    );
    assert_eq!(
        read_with(vec![reply(&sample("rate-limited"))]).0,
        Err(AppListError::RateLimited(Duration::from_secs(60)))
    );
}

/// The sign-in is only for the relay, and a name from the network must not
/// reach the store or the log in any other form.
#[test]
fn redirects_and_strange_names_end_the_reading() {
    let redirect = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\n\
                    Content-Length: 0\r\nConnection: close\r\n\r\n";
    assert_eq!(read_with(vec![redirect.into()]).0, Err(failed("http_302")));
    let body = r#"{"repositories":[{"id":1,"full_name":"a/b\nforged line","installation_id":1}]}"#;
    let strange = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(read_with(vec![strange]).0, Err(failed("invalid_reply")));
}
