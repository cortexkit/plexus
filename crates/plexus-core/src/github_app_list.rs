//! Read from CortexKit's relay which repositories its public GitHub app may
//! see for this account.

use crate::http_support::{client_builder, connect_problem, read_body_bounded, response_throttle};
use crate::poller::iso8601::parse_to_millis;
use crate::storage::github_app::{
    AppDisconnection, AppRepository, EndedInstallation, HeldInstallation,
};
use crate::storage::relay::is_repository_name;
use reqwest::header::{HeaderValue, AUTHORIZATION};
use serde::Deserialize;
use serde_json::Value;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Less than the whole request may take: only this limit tells that a proxy that
/// never answers was what the request waited for.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// All pages together. The next reading starts over, so a slow one ends here.
const READING_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_BODY: usize = 1024 * 1024;
/// A page has up to 100 repositories. More pages than this mean that the
/// cursor goes round in circles.
const MAX_PAGES: usize = 500;
/// How many ended installations the relay names, and how many held ones.
const MAX_NAMED: usize = 50;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AppRepositoryList {
    pub repositories: Vec<AppRepository>,
    pub ended: Vec<EndedInstallation>,
    pub held: Vec<HeldInstallation>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppListError {
    /// The relay doesn't accept the sign-in.
    Refused,
    /// It wants to be asked again only after this time.
    RateLimited(Duration),
    /// Anything that can pass, by a short code for the log and for health.
    Failed(String),
}

#[derive(Deserialize)]
struct Page {
    repositories: Vec<Row>,
    cursor: Option<String>,
    ended: Option<Value>,
    held: Option<Value>,
}

#[derive(Deserialize)]
struct Row {
    id: i64,
    full_name: String,
    installation_id: i64,
}

fn failed(code: &str) -> AppListError {
    AppListError::Failed(code.into())
}

fn is_github_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && !login.starts_with('-')
        && !login.ends_with('-')
        && !login.contains("--")
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn held_installation(row: &Value) -> Option<HeldInstallation> {
    let installation_id = row.get("installation_id")?.as_i64().filter(|id| *id > 0)?;
    let login = row
        .get("account_login")?
        .as_str()
        .filter(|login| is_github_login(login))?;
    Some(HeldInstallation {
        installation_id,
        account_login: login.to_owned(),
    })
}

fn ended_installation(row: &Value) -> Option<EndedInstallation> {
    let HeldInstallation {
        installation_id,
        account_login,
    } = held_installation(row)?;
    let ended_at_ms = parse_to_millis(row.get("at")?.as_str()?)?;
    let reason = row
        .get("reason")
        .and_then(Value::as_str)
        .and_then(AppDisconnection::from_code);
    Some(EndedInstallation {
        installation_id,
        account_login,
        reason,
        ended_at_ms,
    })
}

/// The rows of one of the relay's lists of installations. One that can't be read
/// is left out and spoils nothing else.
fn installations<T>(rows: Option<Value>, read: fn(&Value) -> Option<T>) -> Vec<T> {
    let rows = rows.as_ref().and_then(Value::as_array);
    rows.into_iter()
        .flatten()
        .filter_map(read)
        .take(MAX_NAMED)
        .collect()
}

/// The complete repository list, or nothing: a part of it would look like
/// repositories that were taken away. Only the last page names installations
/// that ended or that another account holds. It blocks, so don't call it on an
/// async worker.
pub fn read(url: &str, credential: &[u8]) -> Result<AppRepositoryList, AppListError> {
    let mut bearer = Zeroizing::new(b"Bearer ".to_vec());
    bearer.extend_from_slice(credential);
    let mut bearer = HeaderValue::from_bytes(&bearer).map_err(|_| AppListError::Refused)?;
    bearer.set_sensitive(true);
    let client = client_builder()
        // The sign-in is only for this address.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|_| failed("client"))?;
    let started = Instant::now();
    let mut repositories = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let left = READING_TIMEOUT
            .checked_sub(started.elapsed())
            .ok_or_else(|| failed("timeout"))?;
        let mut request = client
            .get(url)
            .header(AUTHORIZATION, bearer.clone())
            .timeout(REQUEST_TIMEOUT.min(left));
        if let Some(cursor) = &cursor {
            request = request.query(&[("cursor", cursor)]);
        }
        // The error's own text can repeat the address with its cursor.
        let response = request.send().map_err(|error| {
            failed(match connect_problem(&error) {
                Some(problem) => problem.code(),
                None if error.is_timeout() => "timeout",
                None => "unreachable",
            })
        })?;
        let status = response.status().as_u16();
        match status {
            200 => {}
            401 => return Err(AppListError::Refused),
            429 => {
                return Err(AppListError::RateLimited(
                    response_throttle(status, response.headers()).unwrap_or(REQUEST_TIMEOUT),
                ))
            }
            _ => return Err(failed(&format!("http_{status}"))),
        }
        let body = read_body_bounded(response, MAX_BODY).map_err(|_| failed("incomplete_reply"))?;
        let page: Page = Some(body)
            .filter(|body| !body.truncated)
            .and_then(|body| serde_json::from_str(&body.text).ok())
            .ok_or_else(|| failed("invalid_reply"))?;
        for row in page.repositories {
            if row.id <= 0 || !is_repository_name(&row.full_name) {
                return Err(failed("invalid_reply"));
            }
            repositories.push(AppRepository {
                id: row.id,
                full_name: row.full_name,
                installation_id: row.installation_id,
            });
        }
        match page.cursor {
            None => {
                return Ok(AppRepositoryList {
                    repositories,
                    ended: installations(page.ended, ended_installation),
                    held: installations(page.held, held_installation),
                });
            }
            Some(next) if cursor.as_ref() == Some(&next) => break,
            next => cursor = next,
        }
    }
    Err(failed("endless_list"))
}

#[cfg(test)]
#[path = "github_app_list_tests.rs"]
mod tests;
