//! The card that asks a person for more access at a plugin's service.
//!
//! Its button opens the service's sign-in; both answers are declines, so
//! nothing on the card gives anybody anything. That is why Approvals lets the
//! text of an open card change in place. The card belongs to Service
//! Connections' own route, never to a Fonso's: a second Fonso must reach the
//! same card, and any of them being gone must not keep it from being closed.

use super::*;
use crate::storage::access_requests::AccessRequest;
use crate::storage::target_rules::RuleHolder;
use crate::text::{bounded_label, prefix_within_chars};
use std::collections::BTreeSet;

/// What Approvals declares once it can show a card with a sign-in button.
pub const CAPABILITY: &str = "consent-sign-in/v1";
/// What Agent Coordination declares once it can tell a Fonso how its request
/// for more access ended.
pub const NOTICES_CAPABILITY: &str = "plugin-access-requests/v1";

const NOT_NOW: &str = "not_now";
const DONT_ASK: &str = "dont_ask";
/// The longest list of permissions in a fact, and in the prompt's sentence.
const LISTED_CHARS: usize = 300;
/// How many Fonsos the prompt names before it only counts them.
const NAMED_ASKERS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInCardState {
    Open,
    NotNow,
    DontAsk,
    /// Closed without an answer.
    Ended,
}

/// Permission names separated by commas, with the rest counted when they don't
/// fit: "a, b and 12 more". The first name is always whole.
pub fn listed_scopes(scopes: &BTreeSet<String>, quote: &str) -> String {
    let mut shown: Vec<String> = Vec::new();
    let mut chars = 0;
    for scope in scopes {
        let scope = format!("{quote}{scope}{quote}");
        chars += scope.chars().count() + 2;
        if !shown.is_empty() && chars > LISTED_CHARS {
            break;
        }
        shown.push(scope);
    }
    let more = scopes.len() - shown.len();
    if more > 0 {
        return format!("{} and {more} more", shown.join(", "));
    }
    match shown.pop() {
        Some(last) if !shown.is_empty() => format!("{} and {last}", shown.join(", ")),
        last => last.unwrap_or_default(),
    }
}

/// `service` is already a bounded label. Its quotes would end the quoted tool
/// name beside it, so a tool's title loses them.
fn quoted(tool: &str) -> String {
    let tool = bounded_label(tool, 60).unwrap_or_else(|| "a tool".into());
    format!("“{}”", tool.replace(['“', '”', '"'], "'"))
}

fn wish(request: &AccessRequest, service: &str, labels: &BTreeMap<String, String>) -> String {
    let named: Vec<(String, String)> = request
        .askers
        .iter()
        .map(|asker| {
            let label = RuleHolder::Agent(asker.agent_id.clone())
                .local_label(labels.get(&asker.agent_id).map(String::as_str))
                .and_then(|label| bounded_label(&label, 80))
                .unwrap_or_else(|| "a Fonso".into());
            let label = label
                .strip_prefix("a Fonso")
                .map_or(label.clone(), |rest| format!("A Fonso{rest}"));
            (label, quoted(&asker.tool))
        })
        .collect();
    match named.as_slice() {
        [] => format!("A Fonso wants to use {service}."),
        many if many.len() > NAMED_ASKERS => {
            let names: Vec<_> = many[..NAMED_ASKERS]
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            format!(
                "{} and {} more want to use {service}.",
                names.join(", "),
                many.len() - NAMED_ASKERS
            )
        }
        some => {
            let wishes: Vec<_> = some
                .iter()
                .map(|(name, tool)| format!("{name} wants to use {tool}"))
                .collect();
            format!("{} in {service}.", wishes.join(", and "))
        }
    }
}

/// The filing for an open request. Filing it again changes the open card.
pub fn request_body(request: &AccessRequest, labels: &BTreeMap<String, String>) -> Value {
    let service = bounded_label(&request.service, 80).unwrap_or_else(|| "The service".into());
    let one = request.missing.len() == 1;
    let wish = wish(request, &service, labels);
    let decision =
        format!("You decide on {service}'s own page, and only there a permission is added.");
    let prompt = if request.signed_in_without {
        format!(
            "You signed in at {service}, but {} {} ticked there yet. {wish} {decision}",
            listed_scopes(&request.missing, "`"),
            if one { "isn't" } else { "aren't" },
        )
    } else {
        format!("{wish} The sign-in doesn't allow that yet. {decision}")
    };
    json!({
        "kind": "consent",
        "dedup_key": format!("access:{}", request.connection_id),
        // Approvals wants to know what a card is about, and replaces the open
        // card when this changes. So only the connection stands here.
        "scope": {"connection_id": request.connection_id},
        "title": format!("{service} needs more access"),
        "prompt": prompt,
        "facts": [
            {"label": "Missing", "value": listed_scopes(&request.missing, "")},
            {"label": "Counts for", "value": format!("Every Fonso that may use {service}")},
            {"label": "On that page", "value": format!(
                "Tick the missing {}; {service} may not do it by itself",
                if one { "permission" } else { "permissions" })},
        ],
        "sign_in": {
            "label": "Add access…",
            "provider": "mcp",
            "id": request.credential_id,
            "resource": request.resource,
            "scopes": request.challenged,
        },
        "options": [
            {"id": NOT_NOW, "label": "Not now", "effect": "decline"},
            {"id": DONT_ASK, "label": "Don't ask again", "effect": "decline",
             "detail": "Fonsos then see only the tools that this sign-in allows."},
        ],
        "default": NOT_NOW,
        "urgency": "normal",
        "on_expiry": "deny",
        "material_damage": false,
        "late_execution": "notify_only",
        "target": {"kind": "service", "label": service},
    })
}

/// Whether Approvals accepts a card for this sign-in. Another address or id
/// than its rules allow would only be refused on every try.
pub fn card_accepts(credential_id: &str, resource: &str) -> bool {
    let address = reqwest::Url::parse(resource).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    });
    address
        && credential_id.starts_with(crate::storage::access_requests::MCP_SIGN_IN_PREFIX)
        && !prefix_within_chars(credential_id, 200).1
        && credential_id.bytes().all(|byte| byte.is_ascii_graphic())
        && !prefix_within_chars(resource, 2048).1
        && resource
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
}

fn card_state(record: &Value, card_id: &str) -> Result<SignInCardState, ElicitationCallError> {
    if record["elicitation_id"] != card_id {
        return Err(ElicitationCallError::Transport);
    }
    match (
        record["state"].as_str(),
        record["answered_choice_id"].as_str(),
    ) {
        (Some("pending"), None) => Ok(SignInCardState::Open),
        (Some("answered"), Some(NOT_NOW)) => Ok(SignInCardState::NotNow),
        (Some("answered"), Some(DONT_ASK)) => Ok(SignInCardState::DontAsk),
        (Some("withdrawn" | "expired"), None) => Ok(SignInCardState::Ended),
        _ => Err(ElicitationCallError::Transport),
    }
}

/// Approvals answers `elicitation_not_owner` for an id it never had or has
/// forgotten altogether, and `elicitation_not_found` for one whose card is gone.
fn card_unknown(error: &ElicitationCallError) -> bool {
    matches!(
        error.code(),
        "elicitation_not_found" | "elicitation_not_owner"
    )
}

impl ConsentCards {
    pub fn supports_sign_in(&self) -> bool {
        self.route.module_provides("cingulate", CAPABILITY)
    }

    pub fn takes_access_notices(&self) -> bool {
        self.route
            .module_provides(crate::github::PREFRONTAL_MODULE_ID, NOTICES_CAPABILITY)
    }

    /// File the request's card, or change the one that is open.
    pub fn file_sign_in(&self, request: &AccessRequest) -> Result<String, ElicitationCallError> {
        let agents: Vec<_> = request
            .askers
            .iter()
            .take(NAMED_ASKERS)
            .map(|asker| asker.agent_id.as_str())
            .collect();
        let labels = self
            .fleet_labels
            .as_ref()
            .map(|lookup| lookup(&agents))
            .unwrap_or_default();
        let reply = self.route.call_unscoped(
            CONSENT_REQUEST,
            request_body(request, &labels),
            CONTROL_RPC_TIMEOUT,
        )?;
        reply["elicitation_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .ok_or(ElicitationCallError::Transport)
    }

    pub fn sign_in_card(&self, card_id: &str) -> Result<SignInCardState, ElicitationCallError> {
        self.sign_in_call(CONSENT_GET, json!({"elicitation_id": card_id}), card_id)
    }

    /// Close the card. When the person was faster, the reply holds that answer.
    pub fn close_sign_in(
        &self,
        card_id: &str,
        reason: Option<&str>,
    ) -> Result<SignInCardState, ElicitationCallError> {
        let mut params = json!({"elicitation_id": card_id});
        if let Some(reason) = reason {
            params["reason"] = json!(reason);
        }
        self.sign_in_call(CONSENT_WITHDRAW, params, card_id)
    }

    fn sign_in_call(
        &self,
        operation: &str,
        params: Value,
        card_id: &str,
    ) -> Result<SignInCardState, ElicitationCallError> {
        match self
            .route
            .call_unscoped(operation, params, CONTROL_RPC_TIMEOUT)
        {
            Ok(record) => card_state(&record, card_id),
            Err(error) if card_unknown(&error) => Ok(SignInCardState::Ended),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::access_requests::AccessAsker;

    fn set(scopes: impl IntoIterator<Item = impl Into<String>>) -> BTreeSet<String> {
        scopes.into_iter().map(Into::into).collect()
    }

    fn request(askers: &[(&str, &str)], missing: BTreeSet<String>) -> AccessRequest {
        AccessRequest {
            connection_id: "plugin-cortexkit__cloudflare".into(),
            request_id: "access-1".into(),
            credential_id: "oauth:mcp:mcp.cloudflare.com-08594bff".into(),
            resource: "https://mcp.cloudflare.com/mcp".into(),
            signed_in_at_ms: None,
            challenged: &missing | &set(["account:read"]),
            missing,
            signed_in_without: false,
            card_id: None,
            revision: 1,
            sent_revision: 0,
            askers: askers
                .iter()
                .map(|(agent, tool)| AccessAsker {
                    agent_id: (*agent).into(),
                    grant_instance: "instance".into(),
                    tool: (*tool).into(),
                    permissions: BTreeSet::new(),
                })
                .collect(),
            service: "Cloudflare".into(),
            bound_credential_id: None,
        }
    }

    fn labels() -> BTreeMap<String, String> {
        ["PLEX", "ALF", "CUE", "ADA", "BOB"]
            .map(|name| (name.to_lowercase(), name.to_owned()))
            .into()
    }

    #[test]
    fn the_prompt_names_who_asked_for_what() {
        let prompt = |request: &AccessRequest| {
            request_body(request, &labels())["prompt"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let rest = "You decide on Cloudflare's own page, and only there a permission is added.";
        let missing = set(["workers:write"]);
        let mut one = request(&[("plex", "Execute")], missing.clone());
        assert_eq!(
            prompt(&one),
            format!("PLEX wants to use “Execute” in Cloudflare. The sign-in doesn't allow that yet. {rest}")
        );
        one.signed_in_without = true;
        assert_eq!(
            prompt(&one),
            format!("You signed in at Cloudflare, but `workers:write` isn't ticked there yet. PLEX wants to use “Execute” in Cloudflare. {rest}")
        );
        let two = request(&[("plex", "Execute"), ("alf", "Say “hi”")], missing.clone());
        assert!(prompt(&two).starts_with(
            "PLEX wants to use “Execute”, and ALF wants to use “Say 'hi'” in Cloudflare. "
        ));
        let five = ["plex", "alf", "cue", "ada", "bob"].map(|agent| (agent, "Execute"));
        assert!(prompt(&request(&five, missing.clone()))
            .starts_with("PLEX, ALF, CUE and 2 more want to use Cloudflare. "));
        assert!(prompt(&request(&[("unknown-id", "Execute")], missing))
            .starts_with("A Fonso (unknown-id) wants to use “Execute” in Cloudflare. "));
    }

    #[test]
    fn a_long_list_of_permissions_is_shortened_visibly() {
        assert_eq!(listed_scopes(&set(["a"]), ""), "a");
        assert_eq!(listed_scopes(&set(["a", "b"]), "`"), "`a` and `b`");
        assert_eq!(listed_scopes(&set(["a", "b", "c"]), ""), "a, b and c");
        let many = set((0..200).map(|n| format!("scope:{n:03}")));
        let listed = listed_scopes(&many, "");
        assert!(listed.ends_with(" more") && listed.chars().count() <= LISTED_CHARS + 16);
        let shown = listed.matches("scope:").count();
        assert!(listed.ends_with(&format!(" and {} more", 200 - shown)));
        let wide = set(["x".repeat(256), "y".repeat(256)]);
        assert_eq!(
            listed_scopes(&wide, ""),
            format!("{} and 1 more", "x".repeat(256))
        );
    }

    #[test]
    fn only_a_sign_in_that_approvals_takes_gets_a_card() {
        let id = "oauth:mcp:mcp.example.test";
        assert!(card_accepts(id, "https://mcp.example.test/mcp?x=1"));
        for (id, resource) in [
            ("oauth:google-workspace", "https://mcp.example.test/mcp"),
            ("oauth:mcp:a b", "https://mcp.example.test/mcp"),
            (id, "http://127.0.0.1:8080/mcp"),
            (id, "https://me@mcp.example.test/mcp"),
            (id, "https://mcp.example.test/mcp#top"),
            (id, "https://mcp.example.test/é"),
            (id, "mcp.example.test"),
        ] {
            assert!(!card_accepts(id, resource), "{id} {resource}");
        }
        assert!(!card_accepts(
            &format!("oauth:mcp:{}", "x".repeat(191)),
            "https://a.test/"
        ));
    }
}
