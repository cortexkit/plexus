//! Private security report projection shared by relay admission and tests.
//!
//! A private security advisory is an unpublished vulnerability report. Its
//! title (`summary`), `description`, reporter identities (`author`, `sender`),
//! `credits`, `cwes`, `vulnerabilities` and every other report field must never
//! reach storage, logs or the bus, where an unpublished hole could be read or
//! retained. Only a fixed allowlist of metadata leaves this module.

use crate::poller::iso8601::parse_to_millis;
use serde_json::{json, Value};

/// GitHub's GHSA alphabet (`[23456789cfghjmpqrvwx]`) excludes visually ambiguous
/// letters and digits, and documented GHSA ids use it in lowercase.
fn is_ghsa_char(byte: u8) -> bool {
    matches!(
        byte,
        b'2'..=b'9'
            | b'c'
            | b'f'
            | b'g'
            | b'h'
            | b'j'
            | b'm'
            | b'p'
            | b'q'
            | b'r'
            | b'v'
            | b'w'
            | b'x'
    )
}

pub(crate) fn valid_ghsa_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("GHSA-") else {
        return false;
    };
    let groups: Vec<&str> = rest.split('-').collect();
    groups.len() == 3
        && groups
            .iter()
            .all(|group| group.len() == 4 && group.bytes().all(is_ghsa_char))
}

/// Build the notice body and its activity timestamp from validated identity and
/// the webhook's `repository_advisory` object. Reading only `severity` and
/// `created_at` here keeps caller mistakes from copying report text into a body.
pub(crate) fn notice(
    key: &str,
    repo: &str,
    ghsa_id: &str,
    advisory: &Value,
) -> (Value, Option<i64>) {
    let severity = advisory
        .get("severity")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "critical" | "high" | "medium" | "low"));
    let reported = advisory
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(|text| parse_to_millis(text).map(|millis| (text, millis)));
    let repo_lower = repo.to_ascii_lowercase();
    let body = json!({
        "event_key": key,
        "kind": "security_report",
        "repo": repo_lower,
        "ghsa_id": ghsa_id,
        "url": format!("https://github.com/{repo_lower}/security/advisories/{ghsa_id}"),
        "severity": severity,
        "reported_at": reported.map(|(text, _)| text),
    });
    (body, reported.map(|(_, millis)| millis))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ghsa_ids_follow_github_alphabet_and_shape() {
        for good in [
            "GHSA-2222-3333-4444",
            "GHSA-2345-6789-cfgh",
            "GHSA-jmpx-wvqr-2345",
            "GHSA-cccc-ffff-gggg",
            "GHSA-hhhh-jjjj-mmmm",
            "GHSA-pppp-qqqq-rrrr",
            "GHSA-vvvv-wwww-xxxx",
        ] {
            assert!(valid_ghsa_id(good), "{good} must be accepted");
        }
        for bad in [
            "GHSA-aaaa-bbbb-cccc",      // 'a' and 'b' are outside GitHub's GHSA alphabet
            "GHSA-AAAA-BBBB-CCCC",      // uppercase group characters
            "GHSA-0000-1111-2222",      // 0 and 1 are excluded
            "GHSA-1111-2222-3333",      // 1 is excluded
            "GHSA-2222-3333-444",       // short group
            "GHSA-2222-3333-44444",     // long group
            "GHSA-2222-3333",           // only two groups
            "GHSA-2222-3333-4444-5555", // four groups
            "GHSA2222-3333-4444",       // missing hyphen
            "ghsa-2222-3333-4444",      // lowercase prefix
            "GHSA-2222-3333-444e",      // 'e' is excluded
            "GHSA-2222-3333-444\n",
            "",
        ] {
            assert!(!valid_ghsa_id(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn notice_reads_only_allowed_members_and_builds_url() {
        let advisory = json!({
            "ghsa_id": "GHSA-2222-3333-4444",
            "html_url": "https://evil.example/title-with-secret",
            "summary": "secret summary",
            "description": "secret description",
            "author": {"login": "secret-reporter"},
            "severity": "high",
            "created_at": "2026-12-23T10:00:00Z",
            "cwes": [{"name": "secret cwe"}],
            "credits": [{"login": "secret-credit"}],
        });
        let (body, activity) = notice("key", "Org/Repo", "GHSA-2222-3333-4444", &advisory);
        assert_eq!(activity, parse_to_millis("2026-12-23T10:00:00Z"));
        assert_eq!(
            body,
            json!({
                "event_key": "key",
                "kind": "security_report",
                "repo": "org/repo",
                "ghsa_id": "GHSA-2222-3333-4444",
                "url": "https://github.com/org/repo/security/advisories/GHSA-2222-3333-4444",
                "severity": "high",
                "reported_at": "2026-12-23T10:00:00Z",
            })
        );
        for forbidden in [
            "secret summary",
            "secret description",
            "secret-reporter",
            "evil.example",
            "secret cwe",
            "secret-credit",
        ] {
            assert!(!body.to_string().contains(forbidden));
        }

        for level in ["critical", "high", "medium", "low"] {
            let (body, _) = notice(
                "key",
                "org/repo",
                "GHSA-2222-3333-4444",
                &json!({"severity": level}),
            );
            assert_eq!(body["severity"], level);
            assert!(body["reported_at"].is_null());
        }
        for (severity, created_at) in [
            (json!("unknown"), json!("not-a-time")),
            (json!("High"), Value::Null),
            (json!(5), json!(12345)),
            (Value::Null, json!("2026-13-01T00:00:00Z")),
        ] {
            let (body, activity) = notice(
                "key",
                "org/repo",
                "GHSA-2222-3333-4444",
                &json!({"severity": severity, "created_at": created_at}),
            );
            assert!(body["severity"].is_null(), "{severity}");
            assert!(body["reported_at"].is_null(), "{created_at}");
            assert_eq!(activity, None);
        }
    }
}
