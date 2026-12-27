//! The card that asks a person for more access at a plugin's service.
//!
//! Its button opens the service's sign-in; both answers are declines, so
//! nothing on the card gives anybody anything. That is why Approvals lets the
//! text of an open card change in place. The card belongs to Service
//! Connections' own route, never to a Fonso's: a second Fonso must reach the
//! same card, and any of them being gone must not keep it from being closed.

use super::*;
use crate::card_words::{Names, PermissionHow, Permissions, MAX_LISTED};
use crate::scope_labels::{scope_words, PermissionWord};
use crate::storage::access_requests::{AccessRequest, CardSignIn};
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

/// Keep as many whole names as fit, always keeping the first one.
fn fit_names(names: impl IntoIterator<Item = String>, separator_chars: usize) -> Names {
    let names: Vec<_> = names.into_iter().collect();
    let mut chars = 0;
    let fit = names
        .iter()
        .take_while(|name| {
            chars += name.chars().count() + separator_chars;
            chars <= LISTED_CHARS
        })
        .count()
        .max(1);
    Names {
        total: names.len() as u64,
        shown: names.into_iter().take(fit).collect(),
    }
}

fn missing_lines(names: Names) -> Say {
    // When not all names fit, reserve the final line for the remaining count.
    let limit = if names.total > 32 { 31 } else { 32 };
    let shown = names.shown.len().min(limit);
    let count = names.total - shown as u64;
    let lines = names.shown.into_iter().take(shown).map(Say::as_written);
    let more = (count > 0).then(|| Phrase::AndMore { count }.into());
    Say::list("lines", lines.chain(more))
}

/// `service` is already a bounded label. Its quotes would end the quoted tool
/// name beside it, so a tool's title loses them.
fn tool_name(tool: &str) -> String {
    let tool = bounded_label(tool, 60).unwrap_or_else(|| "a tool".into());
    tool.replace(['“', '”', '"'], "'")
}

fn asker_name(agent_id: &str, labels: &BTreeMap<String, String>) -> Option<String> {
    labels
        .get(agent_id)
        .and_then(|label| bounded_label(label, 80))
}

/// What the first Fonso wants. The others stand in a fact of their own.
fn wish(request: &AccessRequest, plugin: &Thing, labels: &BTreeMap<String, String>) -> Phrase {
    let plugin = plugin.clone();
    let Some(first) = request.askers.first() else {
        return Phrase::AFonsoWantsPlugin { plugin };
    };
    let tool = tool_name(&first.tool);
    match asker_name(&first.agent_id, labels) {
        Some(name) => Phrase::WantsToUseTool {
            fonso: Thing::new(&first.agent_id, name),
            tool,
            plugin,
        },
        None => Phrase::AFonsoWantsTool { tool, plugin },
    }
}

/// The Fonsos beside the first one that ran into the same.
fn also_waiting(request: &AccessRequest, labels: &BTreeMap<String, String>) -> Option<Phrase> {
    let others = request
        .askers
        .get(1..)
        .filter(|others| !others.is_empty())?;
    let shown: Vec<_> = others
        .iter()
        .take(NAMED_WAITING)
        .filter_map(|asker| asker_name(&asker.agent_id, labels))
        .collect();
    let total = others.len() as u64;
    Some(if shown.is_empty() {
        Phrase::WaitingCount { count: total }
    } else {
        Phrase::WaitingFonsos {
            fonsos: Names { shown, total },
        }
    })
}

/// What one kind of sign-in puts on the card. The rest is the same for all.
struct CardParts {
    title: Phrase,
    prompt: Say,
    missing: Say,
    on_that_page: Phrase,
    button: Phrase,
    sign_in: Value,
}

/// A sign-in at Google or Slack: the person knows neither the names of the
/// permissions nor that several plugins share the sign-in. The vault adds what
/// is already granted, so the card names only what is missing.
fn hosted_parts(
    request: &AccessRequest,
    kind: CardSignIn,
    host: &str,
    plugin: Thing,
    wish: Phrase,
) -> CardParts {
    let provider = kind.provider();
    // Google's page has a box for each permission. Slack's lists them all and
    // is allowed as a whole.
    let service = host.to_owned();
    let (how, on_that_page) = if kind == CardSignIn::Google {
        (
            PermissionHow::Tick,
            Phrase::TickEachBox {
                service: service.clone(),
            },
        )
    } else {
        (PermissionHow::Allow, Phrase::ChooseAllow)
    };
    let decision = Phrase::YouDecideThere {
        service: service.clone(),
    };
    let mut shown: Vec<_> = request
        .missing
        .iter()
        .map(|scope| PermissionWord::new(Some(provider), scope))
        .collect();
    let all_known = shown.iter().all(|word| word.code.is_some());
    let total = shown.len() as u64;
    let mut chars = 0;
    let fit = shown
        .iter()
        .take_while(|word| {
            chars += word.label.chars().count() + 4;
            chars <= LISTED_CHARS
        })
        .count()
        .clamp(1, MAX_LISTED);
    shown.truncate(fit);
    let permissions = Permissions { shown, total };
    let prompt = if request.signed_in_without && !request.missing.is_empty() {
        [
            Phrase::SignedInWithoutPermissions {
                service: service.clone(),
                permissions: permissions.clone(),
                how,
            },
            wish,
            decision,
        ]
    } else {
        [
            wish,
            Phrase::YourSignInLacksIt {
                service: service.clone(),
            },
            decision,
        ]
    };
    let mut missing = Say::from(Phrase::MissingPermissions { permissions });
    if !all_known {
        missing.words = None;
    }
    CardParts {
        title: if plugin.name == host {
            Phrase::NeedsAnotherPermission { plugin }
        } else {
            Phrase::NeedsPermissionAt { plugin, service }
        },
        prompt: Say::sentences(prompt.map(Say::from)),
        missing,
        on_that_page,
        button: Phrase::AddPermission,
        sign_in: json!({
            "provider": provider,
            "id": request.credential_id,
            "scopes": request.missing,
        }),
    }
}

/// One card for each connection. A store restored from a backup can have forgotten the request
/// that a card was filed for, but it still knows the connection.
fn card_key(connection_id: &str) -> String {
    format!("access:{connection_id}")
}

/// Whether the card is about this connection and isn't older than the request.
fn is_about(record: &Value, connection_id: &str, created_at_ms: i64) -> bool {
    record["dedup_key"] == card_key(connection_id)
        && record["scope"]["connection_id"] == connection_id
        && record["created_at_ms"]
            .as_i64()
            .is_some_and(|at| at >= created_at_ms)
}

/// The filing for an open request. Filing it again changes the open card.
/// `names_asker` says that Approvals can show which Fonso asked.
pub fn request_body(
    request: &AccessRequest,
    labels: &BTreeMap<String, String>,
    names_asker: bool,
) -> Value {
    build_card(request, labels, names_asker, "").body
}

pub(super) fn build_card(
    request: &AccessRequest,
    labels: &BTreeMap<String, String>,
    names_asker: bool,
    plugin_id: &str,
) -> CardBody {
    let plugin = Thing::new(
        plugin_id,
        bounded_label(&request.service, 80).unwrap_or_else(|| "The service".into()),
    );
    let wish = wish(request, &plugin, labels);
    let hosted = CardSignIn::of(&request.credential_id).and_then(|kind| Some((kind, kind.host()?)));
    let parts = match hosted {
        Some((kind, host)) => hosted_parts(request, kind, host, plugin.clone(), wish),
        None => mcp_parts(request, plugin.clone(), wish),
    };
    let mut card = CardBody::new(json!({
        "kind": "consent",
        "dedup_key": card_key(&request.connection_id),
        // A new request replaces an open card about the same connection. The
        // request id lets a retry find only the card it actually filed.
        "scope": {"connection_id": request.connection_id, "request_id": request.request_id},
        "facts": [],
        "sign_in": parts.sign_in,
        "options": [],
        "default": NOT_NOW,
        "urgency": "normal",
        "on_expiry": "deny",
        "material_damage": false,
        "late_execution": "notify_only",
        "target": {"kind": "service"},
    }));
    card.text("title", parts.title);
    card.text("prompt", parts.prompt);
    card.fact(Phrase::Missing, parts.missing);
    card.fact(
        Phrase::CountsFor,
        Phrase::EveryFonsoWith {
            plugin: plugin.clone(),
        },
    );
    card.fact(Phrase::OnThatPage, parts.on_that_page);
    if let Some(others) = also_waiting(request, labels) {
        card.fact(Phrase::AlsoWaiting, others);
    }
    card.label("sign_in", parts.button);
    card.label("target", Say::as_written(plugin.name));
    card.option(CardOption::new(
        json!({"id": NOT_NOW, "effect": "decline"}),
        Phrase::NotNow,
    ));
    let mut decline = CardOption::new(
        json!({"id": DONT_ASK, "effect": "decline"}),
        Phrase::DoNotAskAgain,
    );
    decline.detail = Some(Phrase::AfterDoNotAsk.into());
    card.option(decline);
    // Only for showing: the card stays Service Connections' own.
    if let Some(first) = request.askers.first().filter(|_| names_asker) {
        card.body["asked_by"] = json!({"agent_id": first.agent_id});
    }
    card
}

/// A general MCP sign-in at the service itself.
fn mcp_parts(request: &AccessRequest, plugin: Thing, wish: Phrase) -> CardParts {
    let lacking = request.lacking();
    let service = plugin.name.clone();
    let decision = Phrase::YouDecideThere {
        service: service.clone(),
    };
    // Permissions and tools are looked for at different times after a sign-in,
    // so each is named only once it is known not to be there.
    let not_ticked = request
        .missing
        .iter()
        .filter(|_| request.signed_in_without)
        .cloned()
        .chain(
            request
                .wanted
                .values()
                .filter(|_| request.listed_without)
                .map(|tool| tool.words.clone())
                .collect::<BTreeSet<_>>(),
        )
        .collect::<Vec<_>>();
    let prompt = if not_ticked.is_empty() {
        [wish, Phrase::SignInLacksIt, decision]
    } else {
        let mut not_ticked_yet = fit_names(not_ticked, 2);
        not_ticked_yet.shown.truncate(MAX_LISTED);
        [
            Phrase::SignedInWithout {
                service: service.clone(),
                missing: not_ticked_yet,
            },
            wish,
            decision,
        ]
    };
    let missing = fit_names(lacking.iter().cloned(), 1);
    let on_that_page = if request.wanted.is_empty() {
        Phrase::TickTheMissing {
            service,
            count: lacking.len() as u64,
        }
    } else {
        // A service that hides tools starts its page anew, so ticking only
        // what is new there would take away the rest.
        if lacking.len() == 1 {
            Phrase::TickAgain {
                missing: missing.shown[0].clone(),
            }
        } else {
            Phrase::TickAllAgain
        }
    };
    CardParts {
        title: Phrase::NeedsMoreAccess { plugin },
        prompt: Say::sentences(prompt.map(Say::from)),
        missing: missing_lines(missing),
        on_that_page,
        button: Phrase::AddAccess,
        sign_in: json!({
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
        let plugin = if approvals.provides(WORDS_CAPABILITY) {
            store
                .catalog_package_of(&request.connection_id)
                .or_else(|| {
                    store
                        .connection(crate::permissions::RULE_OWNER, &request.connection_id)
                        .ok()
                        .flatten()
                        .map(|connection| connection.app_key)
                })
        } else {
            None
        };
        let mut card = build_card(
            request,
            &labels,
            names_asker,
            plugin.as_deref().unwrap_or(""),
        );
        super::add_logo(&approvals, &mut card.body, store, &request.connection_id);
        let body = card.with_words(plugin.is_some());
        let reply = file_with_words_fallback(body, |body| {
            self.route
                .call_unscoped(CONSENT_REQUEST, body, CONTROL_RPC_TIMEOUT)
        })?;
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
        created_at_ms: i64,
    ) -> Result<Option<String>, ElicitationCallError> {
        let approvals = self.approvals_now();
        if !approvals.provides(CAPABILITY) && !approvals.provides(HOSTED_CAPABILITY) {
            // A restarting Approvals declares nothing for a moment.
            return Err(ElicitationCallError::NotSent);
        }
        if !approvals.provides(GET_BY_KEY_CAPABILITY) {
            return Ok(None);
        }
        let params = json!({"dedup_key": card_key(connection_id)});
        match self
            .route
            .call_unscoped(CONSENT_GET, params, CONTROL_RPC_TIMEOUT)
        {
            // The newest card of the connection can be one that an earlier request filed.
            Ok(record)
                if is_about(&record, connection_id, created_at_ms)
                    && record["scope"]["request_id"] == request_id =>
            {
                record["elicitation_id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(|id| Some(id.to_owned()))
                    .ok_or(ElicitationCallError::Transport)
            }
            Ok(_) => Ok(None),
            Err(error) if card_unknown(&error) => Ok(None),
            Err(error) => Err(error),
        }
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
                if is_about(&record, &request.connection_id, request.created_at_ms)
                    // Version 0.1.0 didn't write whose card it is.
                    && record["scope"]
                        .get("request_id")
                        .is_none_or(|id| *id == request.request_id) =>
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
            format!("You signed in at Cloudflare, but this isn't ticked there yet: workers:write. Cedar wants to use “Execute” in Cloudflare. {rest}")
        );
        let quotes = request(
            &[("birch", "Say “hi”"), ("cedar", "Execute")],
            missing.clone(),
        );
        assert!(prompt(&quotes).starts_with("Birch wants to use “Say 'hi'” in Cloudflare. "));
        assert!(prompt(&request(&[("unknown-id", "Execute")], missing))
            .starts_with("A Fonso wants to use “Execute” in Cloudflare. "));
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
            "You signed in at Cloudflare, but this isn't ticked there yet: Triage Issues."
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
            "You signed in at Cloudflare, but this isn't ticked there yet: Docs or Seer and Triage Issues."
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
            "You signed in at Cloudflare, but this isn't ticked there yet: workers:write."
        );
    }

    #[test]
    fn a_long_list_of_permissions_is_shortened_visibly() {
        let list = |names: &[&str]| listed(names.iter().map(|name| (*name).into()).collect());
        let lines = |names| missing_lines(fit_names(names, 1)).english;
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

    /// Many short names would fit by their length, but one phrase takes only 20 of them.
    #[test]
    fn many_short_permissions_leave_the_card_its_words() {
        let mut card = request(
            &[("cedar", "Execute")],
            (0..32).map(|n| format!("s{n:02}")).collect(),
        );
        card.signed_in_without = true;
        let body =
            build_card(&card, &labels(), false, "@cortexkit/plugin-cloudflare").with_words(true);
        let prompt = body["prompt"].as_str().unwrap().split(". ").next().unwrap();
        assert!(prompt.ends_with("s18, s19 and 12 more"), "{prompt}");
        let missing = &body["words"]["prompt"]["of"][0]["values"]["missing"];
        assert_eq!(missing["names"].as_array().unwrap().len(), 20);
        assert_eq!(missing["total"], 32);
    }

    #[test]
    fn missing_lines_reserve_a_part_for_the_count() {
        let names = || (0..40).map(|n| format!("s{n:02}"));
        let exact = missing_lines(fit_names(names().take(32), 1));
        assert!(exact.english.ends_with("\ns31"));
        let overflow = missing_lines(fit_names(names(), 1));
        assert!(overflow.english.ends_with("\ns30\nand 9 more"));
        let words = overflow.words.expect("the missing lines fit");
        let words = serde_json::to_value(words).unwrap();
        assert_eq!(words["join"], "lines");
        assert_eq!(words["of"].as_array().unwrap().len(), 32);
        assert_eq!(words["of"][30], json!({"written": "s30"}));
        assert_eq!(
            words["of"][31],
            json!({"code": "and_more", "module": "plexus", "values":{"count":9}})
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
