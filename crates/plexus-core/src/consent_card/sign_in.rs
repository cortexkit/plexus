//! The card that asks a person for more access at a plugin's service.
//!
//! Its button opens the service's sign-in; both answers are declines, so
//! nothing on the card gives anybody anything. That is why Approvals lets the
//! text of an open card change in place. The card belongs to Service
//! Connections' own route, never to a Fonso's: a second Fonso must reach the
//! same card, and any of them being gone must not keep it from being closed.

use super::*;
use crate::scope_labels::scope_words;
use crate::storage::access_requests::{AccessRequest, CardSignIn};
use crate::storage::target_rules::RuleHolder;
use crate::text::{bounded_label, prefix_within_chars};
use std::collections::BTreeSet;

/// What Approvals declares once it can show a card with a sign-in button.
pub const CAPABILITY: &str = "consent-sign-in/v1";
/// What it declares once that button can also open a sign-in at Google or Slack.
pub const HOSTED_CAPABILITY: &str = "consent-sign-in/v2";
/// What it declares once such a card can show which Fonso asked.
pub const ASKED_BY_CAPABILITY: &str = "consent-sign-in-asked-by/v1";
/// What Agent Coordination declares once it can tell a Fonso how its request
/// for more access ended.
pub const NOTICES_CAPABILITY: &str = "plugin-access-requests/v1";

const NOT_NOW: &str = "not_now";
const DONT_ASK: &str = "dont_ask";
/// The longest list of permissions in a fact, and in the prompt's sentence.
const LISTED_CHARS: usize = 300;
/// How many of the other Fonsos the card names before it only counts them.
const NAMED_WAITING: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInCardState {
    Open,
    NotNow,
    DontAsk,
    /// Closed without an answer.
    Ended,
}

/// The names of permissions in one sentence, see [`listed`].
pub fn listed_scopes(scopes: &BTreeSet<String>) -> String {
    listed(scopes.iter().cloned().collect())
}

/// Permissions of `provider` in plain words. Several are quoted, because the
/// words of one can have commas and an "and" of their own.
pub fn listed_words(provider: &str, scopes: &BTreeSet<String>) -> String {
    let words = scopes
        .iter()
        .map(|scope| scope_words(Some(provider), scope));
    if scopes.len() == 1 {
        words.collect()
    } else {
        listed(words.map(|words| format!("“{words}”")).collect())
    }
}

/// The page's words for the tools, each once and in the quotes that a person
/// expects around a button's text. They can hold an "or" of their own.
fn quoted_words(request: &AccessRequest) -> BTreeSet<String> {
    let tools = request.wanted.values();
    tools.map(|tool| format!("“{}”", tool.words)).collect()
}

/// Names separated by commas, with the rest counted when they don't fit:
/// "a, b and 12 more". The first name is always whole.
fn listed(names: Vec<String>) -> String {
    let count = names.len();
    let mut shown: Vec<String> = Vec::new();
    let mut chars = 0;
    for name in names {
        chars += name.chars().count() + 2;
        if !shown.is_empty() && chars > LISTED_CHARS {
            break;
        }
        shown.push(name);
    }
    let more = count - shown.len();
    if more > 0 {
        return format!("{} and {more} more", shown.join(", "));
    }
    match shown.pop() {
        Some(last) if !shown.is_empty() => format!("{} and {last}", shown.join(", ")),
        last => last.unwrap_or_default(),
    }
}

/// One name per line for a fact, with the rest counted when there are too many.
fn lines(names: impl IntoIterator<Item = String>) -> String {
    let names: Vec<_> = names.into_iter().collect();
    let mut chars = 0;
    let fit = names
        .iter()
        .take_while(|name| {
            chars += name.chars().count() + 1;
            chars <= LISTED_CHARS
        })
        .count()
        .max(1);
    let mut shown: Vec<_> = names.iter().take(fit).cloned().collect();
    if names.len() > shown.len() {
        shown.push(format!("and {} more", names.len() - shown.len()));
    }
    shown.join("\n")
}

/// `service` is already a bounded label. Its quotes would end the quoted tool
/// name beside it, so a tool's title loses them.
fn quoted(tool: &str) -> String {
    let tool = bounded_label(tool, 60).unwrap_or_else(|| "a tool".into());
    format!("“{}”", tool.replace(['“', '”', '"'], "'"))
}

fn asker_name(agent_id: &str, labels: &BTreeMap<String, String>) -> String {
    RuleHolder::Agent(agent_id.into())
        .local_label(labels.get(agent_id).map(String::as_str))
        .and_then(|label| bounded_label(&label, 80))
        .unwrap_or_else(|| "a Fonso".into())
}

/// What the first Fonso wants. The others stand in a fact of their own.
fn wish(request: &AccessRequest, service: &str, labels: &BTreeMap<String, String>) -> String {
    let Some(first) = request.askers.first() else {
        return format!("A Fonso wants to use {service}.");
    };
    let name = asker_name(&first.agent_id, labels);
    let name = name
        .strip_prefix("a Fonso")
        .map_or(name.clone(), |rest| format!("A Fonso{rest}"));
    format!("{name} wants to use {} in {service}.", quoted(&first.tool))
}

/// The Fonsos beside the first one that ran into the same.
fn also_waiting(request: &AccessRequest, labels: &BTreeMap<String, String>) -> Option<String> {
    let others = request
        .askers
        .get(1..)
        .filter(|others| !others.is_empty())?;
    let mut names: Vec<_> = others
        .iter()
        .take(NAMED_WAITING)
        .map(|asker| asker_name(&asker.agent_id, labels))
        .collect();
    let more = others.len() - names.len();
    if more > 0 {
        return Some(format!("{} and {more} more", names.join(", ")));
    }
    let last = names.pop()?;
    Some(if names.is_empty() {
        last
    } else {
        format!("{} and {last}", names.join(", "))
    })
}

/// What "Don't ask again" does, the same at every service.
const AFTER_DONT_ASK: &str = "\"Don't ask again\" counts for every Fonso. Tools that need this then leave their lists until you turn asking on again on the plugin's page.";

/// What one kind of sign-in puts on the card. The rest is the same for all.
struct CardParts {
    title: String,
    prompt: String,
    /// One permission per line, in words where we have any.
    missing: String,
    on_that_page: String,
    sign_in: Value,
}

/// A sign-in at Google or Slack: the person knows neither the names of the
/// permissions nor that several plugins share the sign-in. The vault adds what
/// is already granted, so the card names only what is missing.
fn hosted_parts(
    request: &AccessRequest,
    kind: CardSignIn,
    host: &str,
    service: &str,
    wish: &str,
) -> CardParts {
    let provider = kind.provider();
    // Google's page has a box for each permission. Slack's lists them all and
    // is allowed as a whole.
    let (given, on_that_page) = if kind == CardSignIn::Google {
        (
            "ticked",
            "Tick the box for each permission; Google may not do it by itself",
        )
    } else {
        ("allowed", "Choose “Allow”")
    };
    let decision =
        format!("You decide on {host}'s own page, and only there a permission is added.");
    let missing = listed_words(provider, &request.missing);
    let missing_lines = lines(
        request
            .missing
            .iter()
            .map(|scope| scope_words(Some(provider), scope)),
    );
    let prompt = if request.signed_in_without {
        let (words, isnt) = if request.missing.len() == 1 {
            (format!("“{missing}”"), "isn't")
        } else {
            (missing.clone(), "aren't")
        };
        format!("You signed in at {host}, but {words} {isnt} {given} there yet. {wish} {decision}")
    } else {
        format!("{wish} Your {host} sign-in doesn't allow that yet. {decision}")
    };
    CardParts {
        title: if service == host {
            format!("{service} needs another permission")
        } else {
            format!("{service} needs permission at {host}")
        },
        prompt,
        missing: missing_lines,
        on_that_page: on_that_page.into(),
        sign_in: json!({
            "label": "Add permission…",
            "provider": provider,
            "id": request.credential_id,
            "scopes": request.missing,
        }),
    }
}

fn legacy_key(request_id: &str) -> String {
    format!("access:{request_id}")
}

/// A restored store can have forgotten the request, but not the connection.
fn connection_key(connection_id: &str) -> String {
    format!("access:connection:{connection_id}")
}

fn belongs_to_filing(
    record: &Value,
    request_id: &str,
    connection_id: &str,
    created_at_ms: Option<i64>,
) -> bool {
    if let Some(since) = created_at_ms {
        if !record["created_at_ms"]
            .as_i64()
            .is_some_and(|at| at >= since)
        {
            return false;
        }
    }
    record["dedup_key"] == legacy_key(request_id)
        || (created_at_ms.is_some()
            && record["dedup_key"] == connection_key(connection_id)
            && record["scope"]["connection_id"] == connection_id
            && record["scope"]["request_id"] == request_id)
}

/// The filing for an open request. Filing it again changes the open card.
/// `names_asker` says that Approvals can show which Fonso asked.
pub fn request_body(
    request: &AccessRequest,
    labels: &BTreeMap<String, String>,
    names_asker: bool,
) -> Value {
    let service = bounded_label(&request.service, 80).unwrap_or_else(|| "The service".into());
    let wish = wish(request, &service, labels);
    let hosted = CardSignIn::of(&request.credential_id).and_then(|kind| Some((kind, kind.host()?)));
    let parts = match hosted {
        Some((kind, host)) => hosted_parts(request, kind, host, &service, &wish),
        None => mcp_parts(request, &service, &wish),
    };
    let mut facts = vec![
        json!({"label": "Missing", "value": parts.missing}),
        json!({"label": "Counts for", "value": format!("Every Fonso that may use {service}")}),
        json!({"label": "On that page", "value": parts.on_that_page}),
    ];
    if let Some(others) = also_waiting(request, labels) {
        facts.push(json!({"label": "Also waiting", "value": others}));
    }
    let mut body = json!({
        "kind": "consent",
        "dedup_key": connection_key(&request.connection_id),
        // A new request replaces an open card about the same connection. The
        // request id lets a retry find only the card it actually filed.
        "scope": {"connection_id": request.connection_id, "request_id": request.request_id},
        "title": parts.title,
        "prompt": parts.prompt,
        "facts": facts,
        "sign_in": parts.sign_in,
        "options": [
            {"id": NOT_NOW, "label": "Not now", "effect": "decline"},
            {"id": DONT_ASK, "label": "Don't ask again", "effect": "decline",
             "detail": AFTER_DONT_ASK},
        ],
        "default": NOT_NOW,
        "urgency": "normal",
        "on_expiry": "deny",
        "material_damage": false,
        "late_execution": "notify_only",
        "target": {"kind": "service", "label": service},
    });
    // Only for showing: the card stays Service Connections' own.
    if let Some(first) = request.askers.first().filter(|_| names_asker) {
        body["asked_by"] = json!({"agent_id": first.agent_id});
    }
    body
}

/// A general MCP sign-in at the service itself.
fn mcp_parts(request: &AccessRequest, service: &str, wish: &str) -> CardParts {
    let lacking = request.lacking();
    let one = lacking.len() == 1;
    let words = quoted_words(request);
    let decision =
        format!("You decide on {service}'s own page, and only there a permission is added.");
    // Permissions and tools are looked for at different times after a sign-in,
    // so each is named only once it is known not to be there.
    let mut not_ticked: Vec<String> = Vec::new();
    if request.signed_in_without {
        not_ticked.extend(request.missing.iter().map(|scope| format!("`{scope}`")));
    }
    if request.listed_without {
        not_ticked.extend(words.iter().cloned());
    }
    let prompt = if not_ticked.is_empty() {
        format!("{wish} The sign-in doesn't allow that yet. {decision}")
    } else {
        let isnt = if not_ticked.len() == 1 {
            "isn't"
        } else {
            "aren't"
        };
        format!(
            "You signed in at {service}, but {} {isnt} ticked there yet. {wish} {decision}",
            listed(not_ticked),
        )
    };
    let missing = lines(lacking.iter().cloned());
    let on_that_page = if request.wanted.is_empty() {
        format!(
            "Tick the missing {}; {service} may not do it by itself",
            if one { "permission" } else { "permissions" }
        )
    } else {
        // A service that hides tools starts its page anew, so ticking only
        // what is new there would take away the rest.
        let what = if one {
            format!("“{missing}”")
        } else {
            "what is missing".into()
        };
        format!("Tick {what}, and again what you allowed before. The page may not remember it.")
    };
    CardParts {
        title: format!("{service} needs more access"),
        prompt,
        missing,
        on_that_page,
        sign_in: json!({
            "label": "Add access…",
            "provider": "mcp",
            "id": request.credential_id,
            "resource": request.resource,
            "scopes": request.challenged,
        }),
    }
}

/// Whether Approvals accepts a card for `missing` at this sign-in at Google or
/// Slack.
pub fn hosted_card_accepts(credential_id: &str, missing: &BTreeSet<String>) -> bool {
    CardSignIn::of(credential_id).is_some_and(|kind| kind.host().is_some() && kind.fits(missing))
        && !prefix_within_chars(credential_id, 200).1
        && credential_id.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether Approvals accepts a card for this general MCP sign-in. Another
/// address or id than its rules allow would only be refused on every try.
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
    /// Whether Approvals can show the button for this vault credential.
    pub fn supports_sign_in(&self, credential_id: &str) -> bool {
        let capability = match CardSignIn::of(credential_id) {
            Some(CardSignIn::Mcp) => CAPABILITY,
            Some(CardSignIn::Google | CardSignIn::Slack) => HOSTED_CAPABILITY,
            None => return false,
        };
        self.route.module_provides("cingulate", capability)
    }

    pub fn takes_access_notices(&self) -> bool {
        self.route
            .module_provides(crate::github::PREFRONTAL_MODULE_ID, NOTICES_CAPABILITY)
    }

    /// File the request's card, or change the one that is open.
    pub fn file_sign_in(
        &self,
        store: &PlexusStore,
        request: &AccessRequest,
    ) -> Result<String, ElicitationCallError> {
        let agents: Vec<_> = request
            .askers
            .iter()
            .take(1 + NAMED_WAITING)
            .map(|asker| asker.agent_id.as_str())
            .collect();
        let labels = self
            .fleet_labels
            .as_ref()
            .map(|lookup| lookup(&agents))
            .unwrap_or_default();
        let approvals = self.approvals_now();
        let names_asker = approvals.provides(ASKED_BY_CAPABILITY);
        let mut body = request_body(request, &labels, names_asker);
        super::add_logo(&approvals, &mut body, store, &request.connection_id);
        let reply = self
            .route
            .call_unscoped(CONSENT_REQUEST, body, CONTROL_RPC_TIMEOUT)?;
        reply["elicitation_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .ok_or(ElicitationCallError::Transport)
    }

    /// The card of a request whose filing got no answer, whatever became of it. None when
    /// Approvals has none, or can't look for one.
    pub fn find_sign_in_card(
        &self,
        request_id: &str,
        connection_id: &str,
        created_at_ms: Option<i64>,
    ) -> Result<Option<String>, ElicitationCallError> {
        let approvals = self.approvals_now();
        if !approvals.provides(CAPABILITY) && !approvals.provides(HOSTED_CAPABILITY) {
            // A restarting Approvals declares nothing for a moment.
            return Err(ElicitationCallError::NotSent);
        }
        if !approvals.provides(GET_BY_KEY_CAPABILITY) {
            return Ok(None);
        }
        let current = created_at_ms.map(|_| connection_key(connection_id));
        for key in current
            .into_iter()
            .chain(std::iter::once(legacy_key(request_id)))
        {
            let params = json!({"dedup_key": key});
            match self
                .route
                .call_unscoped(CONSENT_GET, params, CONTROL_RPC_TIMEOUT)
            {
                Ok(record)
                    if belongs_to_filing(&record, request_id, connection_id, created_at_ms) =>
                {
                    return record["elicitation_id"]
                        .as_str()
                        .filter(|id| !id.is_empty())
                        .map(|id| Some(id.to_owned()))
                        .ok_or(ElicitationCallError::Transport);
                }
                Ok(_) => {}
                Err(error) if card_unknown(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub fn sign_in_card(
        &self,
        request: &AccessRequest,
        card_id: &str,
    ) -> Result<SignInCardState, ElicitationCallError> {
        let params = json!({"elicitation_id": card_id});
        match self
            .route
            .call_unscoped(CONSENT_GET, params, CONTROL_RPC_TIMEOUT)
        {
            Ok(record)
                if belongs_to_filing(
                    &record,
                    &request.request_id,
                    &request.connection_id,
                    Some(request.created_at_ms),
                ) =>
            {
                card_state(&record, card_id)
            }
            Ok(_) => Ok(SignInCardState::Ended),
            Err(error) if card_unknown(&error) => Ok(SignInCardState::Ended),
            Err(error) => Err(error),
        }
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
    use crate::storage::access_requests::{AccessAsker, WantedTool};

    fn set(scopes: impl IntoIterator<Item = impl Into<String>>) -> BTreeSet<String> {
        scopes.into_iter().map(Into::into).collect()
    }

    fn request(askers: &[(&str, &str)], missing: BTreeSet<String>) -> AccessRequest {
        AccessRequest {
            connection_id: "plugin-cortexkit__cloudflare".into(),
            request_id: "access-1".into(),
            created_at_ms: 10,
            credential_id: "oauth:mcp:mcp.cloudflare.com-08594bff".into(),
            resource: "https://mcp.cloudflare.com/mcp".into(),
            signed_in_at_ms: None,
            challenged: &missing | &set(["account:read"]),
            missing,
            signed_in_without: false,
            wanted: BTreeMap::new(),
            wanted_signed_in_at_ms: None,
            listed_without: false,
            card_id: None,
            revision: 1,
            sent_revision: 0,
            unanswered_filing: false,
            askers: askers
                .iter()
                .map(|(agent, tool)| AccessAsker {
                    agent_id: (*agent).into(),
                    grant_instance: "instance".into(),
                    tool: (*tool).into(),
                    permissions: BTreeSet::new(),
                    notice_id: "access-1".into(),
                })
                .collect(),
            service: "Cloudflare".into(),
            bound_credential_id: None,
        }
    }

    fn labels() -> BTreeMap<String, String> {
        ["Cedar", "Birch", "CUE", "ADA", "BOB"]
            .map(|name| (name.to_lowercase(), name.to_owned()))
            .into()
    }

    #[test]
    fn a_connection_key_lookup_still_has_to_match_the_request_and_its_time() {
        let mut record = json!({
            "dedup_key": connection_key("notion"),
            "scope": {"connection_id": "notion", "request_id": "new"},
            "created_at_ms": 19,
            "state": "answered",
        });
        assert!(!belongs_to_filing(&record, "new", "notion", Some(20)));
        record["created_at_ms"] = json!(20);
        assert!(!belongs_to_filing(&record, "old", "notion", Some(10)));
        assert!(belongs_to_filing(&record, "new", "notion", Some(20)));
        record["dedup_key"] = json!(legacy_key("old"));
        record["scope"] = json!({"connection_id": "notion"});
        assert!(belongs_to_filing(&record, "old", "notion", Some(10)));
    }

    #[test]
    fn the_prompt_names_who_asked_for_what() {
        let prompt = |request: &AccessRequest| {
            request_body(request, &labels(), false)["prompt"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let rest = "You decide on Cloudflare's own page, and only there a permission is added.";
        let missing = set(["workers:write"]);
        let mut one = request(&[("cedar", "Execute")], missing.clone());
        assert_eq!(
            prompt(&one),
            format!("Cedar wants to use “Execute” in Cloudflare. The sign-in doesn't allow that yet. {rest}")
        );
        one.signed_in_without = true;
        assert_eq!(
            prompt(&one),
            format!("You signed in at Cloudflare, but `workers:write` isn't ticked there yet. Cedar wants to use “Execute” in Cloudflare. {rest}")
        );
        let quotes = request(
            &[("birch", "Say “hi”"), ("cedar", "Execute")],
            missing.clone(),
        );
        assert!(prompt(&quotes).starts_with("Birch wants to use “Say 'hi'” in Cloudflare. "));
        assert!(prompt(&request(&[("unknown-id", "Execute")], missing))
            .starts_with("A Fonso (unknown-id) wants to use “Execute” in Cloudflare. "));
    }

    /// The card's head has room for one Fonso, so the others are a fact.
    #[test]
    fn the_first_fonso_is_shown_and_the_others_wait_with_it() {
        let missing = set(["workers:write"]);
        let mut waiting = Vec::new();
        for (count, names_asker) in [(1, true), (2, true), (3, false), (4, true), (5, true)] {
            let askers: Vec<_> = ["cedar", "birch", "cue", "ada", "unknown-id"][..count]
                .iter()
                .map(|agent| (*agent, "Execute"))
                .collect();
            let body = request_body(&request(&askers, missing.clone()), &labels(), names_asker);
            let shown = names_asker.then(|| json!({"agent_id": "cedar"}));
            assert_eq!(body.get("asked_by"), shown.as_ref());
            assert!(body["prompt"].as_str().unwrap().starts_with("Cedar wants"));
            waiting.push(
                body["facts"]
                    .get(3)
                    .map(|fact| (fact["label"].clone(), fact["value"].clone())),
            );
        }
        let also = |names: &str| Some((json!("Also waiting"), json!(names)));
        assert_eq!(
            waiting,
            [
                None,
                also("Birch"),
                also("Birch and CUE"),
                also("Birch, CUE and ADA"),
                also("Birch, CUE, ADA and 1 more"),
            ]
        );
    }

    /// Every sentence about a tool that the service hides, alone and beside a
    /// permission. What a sign-in lacks is named once it is known, not before.
    #[test]
    fn the_card_says_what_to_tick_in_the_pages_words() {
        let tool = |words: &str| WantedTool {
            words: words.into(),
            scopes: set(["event:write"]),
        };
        let text = |request: &AccessRequest| {
            let body = request_body(request, &labels(), false);
            let prompt = body["prompt"].as_str().unwrap();
            (
                prompt.split(" Cedar ").next().unwrap().to_owned(),
                body["facts"][0]["value"].as_str().unwrap().to_owned(),
                body["facts"][2]["value"].as_str().unwrap().to_owned(),
            )
        };
        let mut card = request(&[("cedar", "Update issue")], BTreeSet::new());
        card.wanted
            .insert("update_issue".into(), tool("Triage Issues"));
        let (prompt, missing, page) = text(&card);
        assert!(prompt.starts_with(
            "Cedar wants to use “Update issue” in Cloudflare. The sign-in doesn't allow that yet. "
        ));
        assert_eq!(missing, "Triage Issues");
        assert_eq!(page, "Tick “Triage Issues”, and again what you allowed before. The page may not remember it.");
        card.listed_without = true;
        let (prompt, ..) = text(&card);
        assert_eq!(
            prompt,
            "You signed in at Cloudflare, but “Triage Issues” isn't ticked there yet."
        );

        // A second tool behind the same choice changes nothing to read.
        card.wanted
            .insert("link_issue".into(), tool("Triage Issues"));
        assert_eq!(text(&card).1, "Triage Issues");
        card.wanted.insert("get_doc".into(), tool("Docs or Seer"));
        card.missing = set(["workers:write"]);
        let (prompt, missing, page) = text(&card);
        assert_eq!(
            prompt,
            "You signed in at Cloudflare, but “Docs or Seer” and “Triage Issues” aren't ticked there yet."
        );
        assert_eq!(missing, "Docs or Seer\nTriage Issues\nworkers:write");
        assert_eq!(
            page,
            "Tick what is missing, and again what you allowed before. The page may not remember it."
        );
        card.signed_in_without = true;
        card.listed_without = false;
        assert_eq!(
            text(&card).0,
            "You signed in at Cloudflare, but `workers:write` isn't ticked there yet."
        );
    }

    #[test]
    fn a_long_list_of_permissions_is_shortened_visibly() {
        let list = |names: &[&str]| listed(names.iter().map(|name| (*name).into()).collect());
        assert_eq!(list(&["a"]), "a");
        assert_eq!(list(&["a", "b"]), "a and b");
        assert_eq!(list(&["a", "b", "c"]), "a, b and c");
        assert_eq!(lines(set(["a", "b"])), "a\nb");
        let many = set((0..200).map(|n| format!("scope:{n:03}")));
        for (text, between) in [
            (listed(many.iter().cloned().collect()), " "),
            (lines(many), "\n"),
        ] {
            assert!(text.chars().count() <= LISTED_CHARS + 16);
            let shown = text.matches("scope:").count();
            assert!(shown > 10);
            assert!(text.ends_with(&format!("{between}and {} more", 200 - shown)));
        }
        let wide = set(["x".repeat(400), "y".repeat(256)]);
        assert_eq!(lines(wide), format!("{}\nand 1 more", "x".repeat(400)));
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

    #[test]
    fn a_card_for_google_or_slack_holds_at_most_64_permissions() {
        let names = |count: usize| set((0..count).map(|n| format!("scope:{n:03}")));
        for id in ["oauth:google-workspace", "oauth:slack:team"] {
            assert!(hosted_card_accepts(id, &names(64)));
            assert!(!hosted_card_accepts(id, &names(65)));
            assert!(!hosted_card_accepts(id, &names(0)));
        }
        for id in ["oauth:mcp:mcp.example.test", "oauth:notion", "apikey:slack"] {
            assert!(!hosted_card_accepts(id, &names(1)), "{id}");
        }
    }
}
