use super::taxonomy::Failure;
use serde_json::{json, Value};

pub(super) const TIES: &str = "comment_author_has_ties";
pub(super) const NOT_FOUND: &str = "vendor_rejected{status: 404}";
pub(super) const LIMIT_MESSAGE: &str = "This bot has deleted 10 comments in the last 24 hours, and that is the most. Ask the person to look at the others on GitHub.";

pub(super) fn stranger_login(comment: &Value) -> Option<&str> {
    let login = comment["user"]["login"].as_str()?;
    (comment["user"]["type"] == "User"
        && matches!(
            comment["author_association"].as_str(),
            Some("NONE" | "FIRST_TIMER" | "FIRST_TIME_CONTRIBUTOR")
        )
        && !login.is_empty()
        && login
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some(login)
}

pub(super) fn no_repo_role(permission: &Value) -> bool {
    matches!(permission["permission"].as_str(), Some("read" | "none"))
        && permission["permission"] == permission["role_name"]
}

pub(super) fn author_has_ties(id: &Value, comment: &Value) -> Failure {
    let author_login = comment["user"]["login"].as_str();
    let author_association = comment["author_association"].as_str();
    let author = author_login.unwrap_or("unknown");
    let association = author_association.unwrap_or("unknown");
    json!({"code":TIES, "detail":{
        "author_login":author_login, "author_association":author_association,
        "message":format!("This command deletes only comments of people without ties to the repository. Comment {id} was written by {author} ({association}). Its author or a maintainer can delete it on GitHub.")
    }}).to_string().into()
}

pub(super) fn snapshot(comment: &Value, id: &Value) -> Option<Value> {
    const BODY_CHARS: usize = 20_000;
    if comment["id"] != *id {
        return None;
    }
    let body = comment["body"].as_str()?;
    let cut = body.char_indices().nth(BODY_CHARS).map(|(byte, _)| byte);
    let mut saved = json!({
        "id": id,
        "url": comment["html_url"].as_str()?,
        "author": stranger_login(comment)?,
        "author_association": comment["author_association"].as_str()?,
        "created_at": comment["created_at"].as_str()?,
        "updated_at": comment["updated_at"].as_str()?,
        "body": &body[..cut.unwrap_or(body.len())],
    });
    if cut.is_some() {
        saved["body_cut"] = json!(true);
    }
    Some(saved)
}
