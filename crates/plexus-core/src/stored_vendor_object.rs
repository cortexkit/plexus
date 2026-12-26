//! What Plexus keeps of the object that GitHub sent for an event.
//!
//! The kept text is the event's version 1 body: it is stored here for 30 days
//! and travels to the person's other computers. GitHub describes the same
//! repository and the same accounts anew in every object, with dozens of
//! addresses each, and lists every step of a test job. Nobody reads those, and
//! they were seven tenths of all event text.

use serde_json::Value;

/// Accounts, wherever they stand in the object.
const ACCOUNTS: [&str; 8] = [
    "actor",
    "assignee",
    "author",
    "closed_by",
    "merged_by",
    "sender",
    "triggering_actor",
    "user",
];

/// The object without the parts that nobody reads: a job's steps, the addresses
/// that GitHub derives from others, and all but the identity of an account or a
/// repository. Everything that `event_body_schema` names stays.
pub(crate) fn trimmed(object: &Value) -> Value {
    let mut kept = object.clone();
    let Some(members) = kept.as_object_mut() else {
        return kept;
    };
    members.remove("steps");
    members.remove("_links");
    for side in ["head", "base"] {
        if let Some(branch) = members.get_mut(side) {
            trim_identities(branch);
        }
    }
    trim_identities(&mut kept);
    kept
}

fn trim_identities(object: &mut Value) {
    for name in ACCOUNTS {
        keep_only(object.get_mut(name), &["id", "login", "type"]);
    }
    for name in ["repo", "repository", "head_repository"] {
        keep_only(
            object.get_mut(name),
            &["id", "name", "full_name", "private", "fork"],
        );
    }
}

/// Leaves anything that isn't an object as it is, such as an account that some
/// sources send as a plain login.
fn keep_only(value: Option<&mut Value>, names: &[&str]) {
    if let Some(members) = value.and_then(Value::as_object_mut) {
        members.retain(|name, _| names.contains(&name.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn account(login: &str) -> Value {
        json!({
            "login": login, "id": 1, "type": "User",
            "avatar_url": "https://example.com/a", "repos_url": "https://example.com/r",
        })
    }

    fn repository(name: &str) -> Value {
        json!({
            "id": 7, "name": name, "full_name": format!("owner/{name}"),
            "private": true, "fork": false,
            "owner": account("owner"), "keys_url": "https://example.com/k",
        })
    }

    #[test]
    fn a_job_loses_its_steps_and_nothing_else() {
        let mut job = json!({
            "id": 5, "run_id": 4, "run_attempt": 2, "conclusion": "failure",
            "completed_at": "2026-12-26T01:00:00Z", "runner_name": "runner",
            "run": {"run_id": 4, "run_attempt": 2, "pull_requests": [{"number": 3}]},
        });
        let expected = job.clone();
        job["steps"] = json!([{"name": "Set up job", "conclusion": "success"}]);
        assert_eq!(trimmed(&job), expected);
    }

    #[test]
    fn accounts_and_repositories_keep_who_they_are() {
        let kept_account = json!({"login": "octocat", "id": 1, "type": "User"});
        let kept_repository = json!({
            "id": 7, "name": "repo", "full_name": "owner/repo", "private": true, "fork": false,
        });
        let branch = |repo: &Value, user: &Value| json!({"ref": "main", "sha": "abc", "repo": repo, "user": user});
        let whole = json!({
            "number": 3, "state": "open", "title": "A title", "body": "A text",
            "user": account("octocat"), "merged_by": null, "actor": "octocat",
            "repository": repository("repo"), "head_repository": repository("repo"),
            "head": branch(&repository("repo"), &account("octocat")),
            "base": branch(&repository("repo"), &account("octocat")),
            "_links": {"self": {"href": "https://example.com"}},
        });
        assert_eq!(
            trimmed(&whole),
            json!({
                "number": 3, "state": "open", "title": "A title", "body": "A text",
                "user": kept_account, "merged_by": null, "actor": "octocat",
                "repository": kept_repository, "head_repository": kept_repository,
                "head": branch(&kept_repository, &kept_account),
                "base": branch(&kept_repository, &kept_account),
            })
        );
    }

    #[test]
    fn an_object_of_another_shape_stays_as_it_is() {
        for value in [
            json!(null),
            json!([1]),
            json!({"head": "main", "user": null}),
        ] {
            assert_eq!(trimmed(&value), value);
        }
    }
}
