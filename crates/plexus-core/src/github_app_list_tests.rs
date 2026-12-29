use super::*;
use crate::test_http::FixedRequestServer;
use serde_json::{json, Value};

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
fn read_with(replies: Vec<String>) -> (Result<AppRepositoryList, AppListError>, Vec<String>) {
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
        AppRepositoryList {
            repositories: vec![row(812345678, 73150), row(812345681, 73153)],
            ended: vec![],
            held: vec![],
        }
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
    assert_eq!(
        read_with(vec![reply(&sample("empty"))]).0,
        Ok(AppRepositoryList::default())
    );
}

#[test]
fn an_account_whose_connection_ended_is_read_from_the_recorded_reply() {
    let listed = read_with(vec![reply(&sample("ended"))]).0.unwrap();
    assert!(listed.repositories.is_empty());
    let [ended] = &listed.ended[..] else {
        panic!("{:?}", listed.ended)
    };
    assert_eq!(ended.installation_id, 73154);
    assert_eq!(ended.account_login, "acme");
    assert_eq!(ended.reason, Some(AppDisconnection::AdminLeft));
    assert_eq!(ended.ended_at_ms, 1_798_390_800_000);
}

#[test]
fn an_organization_that_another_account_holds_is_read_from_the_recorded_reply() {
    let pages = ["held-first-page", "held-last-page"].map(|name| reply(&sample(name)));
    let listed = read_with(pages.into()).0.unwrap();
    assert!(listed.repositories.is_empty());
    assert_eq!(listed.ended.len(), 1);
    let held = |installation_id, account_login: &str| HeldInstallation {
        installation_id,
        account_login: account_login.into(),
    };
    assert_eq!(
        listed.held,
        [held(73155, "first-org"), held(73156, "second-org")]
    );
}

#[test]
fn bad_held_rows_do_not_spoil_the_repository_list() {
    let (listed, _) = read_with(vec![page(json!({
        "repositories":[{"id":1,"full_name":"live-org/repo","installation_id":1}],
        "held":[false, {}, {"installation_id":0,"account_login":"acme"},
            {"installation_id":42,"account_login":"acme/two"},
            {"installation_id":43,"account_login":"Acme-Org","extra":true}]
    }))]);
    let listed = listed.unwrap();
    assert_eq!(listed.repositories.len(), 1);
    assert_eq!(listed.held.len(), 1);
    assert_eq!(listed.held[0].account_login, "Acme-Org");
}

fn page(body: Value) -> String {
    reply(&json!({"status": 200, "body": body.to_string()}))
}

#[test]
fn bad_ended_rows_do_not_spoil_the_repository_list() {
    let at = "2026-12-27T17:00:00.123Z";
    let valid = json!({"installation_id":43,"account_login":"Acme-Org","reason":"admin_left","at":at,"extra":false});
    let (listed, _) = read_with(vec![page(json!({
        "repositories":[{"id":1,"full_name":"live-org/repo","installation_id":1}],
        "ended":[false, {}, {"installation_id":"42","account_login":"acme","at":at},
            {"installation_id":0,"account_login":"acme","at":at},
            {"installation_id":-1,"account_login":"acme","at":at},
            {"installation_id":42,"account_login":"acme/two","at":at},
            {"installation_id":42,"account_login":"acme--two","at":at},
            {"installation_id":42,"account_login":"acme","at":"yesterday"}, valid,
            {"installation_id":44,"account_login":"beta","reason":"new-reason","at":at},
            {"installation_id":45,"account_login":"gamma","reason":null,"at":at}]
    }))]);
    let listed = listed.unwrap();
    assert_eq!(listed.repositories[0].full_name, "live-org/repo");
    assert_eq!(
        listed
            .ended
            .iter()
            .map(|row| row.installation_id)
            .collect::<Vec<_>>(),
        [43, 44, 45]
    );
    assert_eq!(listed.ended[0].account_login, "Acme-Org");
    assert_eq!(listed.ended[0].reason, Some(AppDisconnection::AdminLeft));
    assert_eq!(listed.ended[0].ended_at_ms, 1_798_390_800_123);
    assert_eq!(listed.ended[1].reason, None);
    assert_eq!(listed.ended[2].reason, None);
}

#[test]
fn only_the_last_page_reports_up_to_fifty_ended_installations() {
    let ended = |id| json!({"installation_id":id,"account_login":format!("org-{id}"),"at":"2026-12-27T17:00:00Z"});
    let (listed, _) = read_with(vec![
        page(json!({"repositories":[],"ended":[ended(200)],"cursor":"next"})),
        page(json!({"repositories":[],"ended":(1..=51).map(ended).collect::<Vec<_>>()})),
    ]);
    let listed = listed.unwrap();
    assert!(listed
        .ended
        .iter()
        .map(|row| row.installation_id)
        .eq(1..=50));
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
