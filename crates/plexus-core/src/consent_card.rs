//! Approval cards served by the Cingulate consent module for held tool calls.
//! Requester and subject identity come only from the session scope stamped by
//! the subc daemon on the route, never from card content.
//! The requester wire is pinned under the module's cingulate-consent-requester
//! fixtures. Plexus never answers a card on the user's behalf.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cortexkit_fleet_guard::Tap;
use serde_json::{json, Value};

use crate::card_words::{Phrase, Say, Thing};
use crate::scope::CallScope;
use crate::secret_input::contains_secret_input;
use crate::storage::history_reports::ReportKind;
use crate::storage::PlexusStore;

pub const CONTROL_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub const CONSENT_REQUEST: &str = "consent.request";
const EVERYDAY_CARD_CAPABILITY: &str = "card-check-setting/v1";
const WORDS_CAPABILITY: &str = "card-words/v1";
/// Approvals measures the JSON request, including `method` and `params`.
const APPROVALS_REQUEST_BYTES: usize = 1_310_720;
pub(crate) const CARD_PRESENCE_CAPABILITY: &str = "consent-card-picks/v1";
/// What Approvals declares once `target.id` may name the service's plugin.
const TARGET_ID_CAPABILITY: &str = "card-target-id/v1";
/// What Approvals declares once an ordinary card may carry permissions that a person signs for
/// several computers.
const OPTION_GRANT_CAPABILITY: &str = "option-grant/v1";
const CARD_CHECK: &str = "consent.card_check";
/// What Approvals declares once a signed permission may be handed to it with the names of what
/// it is about, for its history.
const PUBLISH_NAMES_CAPABILITY: &str = "fleet-record-publish-names/v1";
/// Connected Devices has a "Don't allow" signed and carries it to the other computers.
const SHARED_DENY_CAPABILITY: &str = "fleet-deny/v1";
/// Connected Devices takes a name with the question for all records and repeats it once they
/// were delivered.
const NAMED_RESYNC_CAPABILITY: &str = "fleet-resync-request/v1";
/// Every step that takes in a shared permission waits for this answer, so it can't take long.
const CARD_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// The longest `target.id` that Approvals takes.
const TARGET_ID_BYTES: usize = 214;
pub const CONSENT_GET: &str = "consent.get";
/// What Approvals declares once `consent.get` can find a card by the key that it was filed with.
pub const GET_BY_KEY_CAPABILITY: &str = "consent-get-by-key/v1";
pub const CONSENT_AWAIT: &str = "consent.await";
pub const CONSENT_DETACH: &str = "consent.detach";
pub const CONSENT_WITHDRAW: &str = "consent.withdraw";
pub const CONSENT_REPORT_EXECUTION: &str = "consent.report_execution";
/// Broca cuts calls at 120 seconds. Detach must commit before the caller gives
/// up, or a later answer reaches neither the held call nor the agent.
pub const HELD_CALL_BUDGET: Duration = Duration::from_secs(110);
const AWAIT_MAX_MS: u64 = 120_000;
const AWAIT_ROUTE_DEADLINE: Duration = Duration::from_secs(30);
const AWAIT_REPLY_RESERVE: Duration = Duration::from_secs(1);

/// The option ids on local approval cards. Get and await identify the
/// chosen option by `answered_choice_id`, never by label.
pub const OPTION_APPROVE: &str = "approve";
pub(crate) const OPTION_DENY: &str = "deny";

/// The execution outcomes `consent.report_execution` accepts.
const EXECUTED: &str = "executed";
pub const APPROVED_NOT_EXECUTED: &str = "approved_not_executed";
pub(crate) const OUTCOME_UNKNOWN: &str = "outcome_unknown";

/// Written as the `decider` of a request decided on its card, followed by the
/// card's id. It tells a request the user approved on their phone apart from
/// one the operator approved through the `requests` tool.
pub const CONSENT_CARD_DECIDER_PREFIX: &str = "consent_card:";

/// The longest card lifetime Cingulate accepts (24 hours).
const MAX_EXPIRES_IN_MS: i64 = 86_400_000;

/// Why an elicitation operation produced no reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitationCallError {
    /// Cingulate answered with a coded refusal, such as
    /// `consent_unavailable` or `elicitation_not_owner`.
    Refused { code: String, message: String },
    /// The request never left Plexus.
    NotSent,
    /// The request was sent but no answer arrived.
    OutcomeUnknown,
    /// The reply could not be read.
    Transport,
}

impl ElicitationCallError {
    /// The code a log line names: Cingulate's own code for a refusal.
    pub fn code(&self) -> &str {
        match self {
            Self::Refused { code, .. } => code,
            Self::NotSent => "consent_route_not_sent",
            Self::OutcomeUnknown => "consent_route_outcome_unknown",
            Self::Transport => "consent_route_unreadable",
        }
    }
}

/// What one reading of a module's entry at the daemon says about its capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Declared {
    /// Everything that the running, verified module declares.
    Read(Vec<String>),
    /// The daemon gave no answer, or has no running, verified entry of the
    /// module. Nobody knows what the module can do, so this must never count as
    /// "it can't do that" where a check of the person would be left out.
    Unread,
    /// The route can only answer the single questions of [`ElicitationRoute`].
    Separately,
}

/// Calls Cingulate either under a held call's daemon scope or as Plexus itself.
/// A failed scoped call must never fall back to the unscoped route.
pub trait ElicitationRoute: Send + Sync {
    fn supports_card_presence(&self) -> bool {
        false
    }

    /// Whether Approvals advertises `transient-preview/v1`. A route that cannot
    /// tell answers false, so a call whose text Approvals must not store is
    /// refused instead of filed.
    fn supports_transient_preview(&self) -> bool {
        false
    }

    fn supports_transient_preview_once(&self) -> bool {
        false
    }

    /// Whether Approvals advertises `option-presence/v1`: one option of a card
    /// can require the person's check without the others requiring it.
    fn supports_option_presence(&self) -> bool {
        false
    }

    /// Everything the running, verified module declares now, in one reading.
    fn declared_by(&self, _module_id: &str) -> Declared {
        Declared::Separately
    }

    /// Whether the running, verified module declares `capability` now. A route
    /// that cannot tell answers false, so nothing is sent that the module may
    /// not understand.
    fn module_provides(&self, _module_id: &str, _capability: &str) -> bool {
        false
    }

    fn call_unscoped(
        &self,
        _operation: &str,
        _params: Value,
        _timeout: Duration,
    ) -> Result<Value, ElicitationCallError> {
        Err(ElicitationCallError::NotSent)
    }
    fn call_scoped(
        &self,
        scope: &CallScope,
        operation: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ElicitationCallError>;
}

/// What the user is asked to judge about one call held for approval.
#[derive(Debug, Clone)]
pub struct ParkedApproval<'a> {
    /// The approval row id, echoed as the card's `requester_ref`.
    pub request_id: &'a str,
    pub dedup_key: &'a str,
    /// The action's reviewed catalog title, or plain words made from its name.
    pub action_label: &'a str,
    /// The service's catalog name (the app manifest's `name`).
    pub service_label: &'a str,
    /// The action's catalog risk: `read`, `write` or `destructive`.
    pub risk: &'a str,
    /// The arguments the action will be sent with.
    pub args: &'a Value,
    /// What the card shows of those arguments. It's always filed as
    /// `transient_preview`, which Approvals keeps in memory only and drops when
    /// the card settles.
    pub preview: &'a CardPreview,
    /// Whether Approvals reads `complete` on a temporary preview.
    pub reads_complete: bool,
    /// Plexus's JCS (RFC 8785) SHA-256 of those arguments, as stored on the
    /// request.
    pub args_digest: &'a str,
    /// How long the request has left before it expires.
    pub expires_in_ms: i64,
    /// The call sends an email, and `preview` shows that email.
    pub(crate) email: bool,
    /// Local Gmail sends name their connection and computer for the apps. Other
    /// cards, and sends whose machine id is not known yet, leave this unset.
    pub(crate) email_scope: Option<email::EmailScope<'a>>,
}

/// The `consent.request` body for one call held for approval.
///
/// Every field is built from what the user must judge: what will be done, on
/// which service, with which arguments. No credential is rendered, and the body as a whole never names a secret-looking
/// key (`contains_secret_input` holds false for it).
pub fn consent_request_body(parked: &ParkedApproval<'_>) -> Value {
    local_request_body(
        parked,
        "",
        local_options::once_options(parked.email),
        false,
        false,
    )
    .body
}

fn local_request_body(
    parked: &ParkedApproval<'_>,
    plugin_id: &str,
    options: Vec<CardOption>,
    use_plugin_fact: bool,
    service_asked: bool,
) -> CardBody {
    let (tool, plugin_name) = card_names(parked.action_label, parked.service_label);
    let plugin = Thing::new(plugin_id, plugin_name);
    let (consequence, effect) = match parked.risk {
        "read" => (
            Phrase::ReadsOnly {
                plugin: plugin.clone(),
            },
            Phrase::EffectReads,
        ),
        "destructive" => (
            Phrase::CanDeleteData {
                plugin: plugin.clone(),
            },
            Phrase::EffectDeletes,
        ),
        "unclassified" => (
            Phrase::MayChangeData {
                plugin: plugin.clone(),
            },
            Phrase::EffectUnknown,
        ),
        _ => (
            Phrase::ChangesData {
                plugin: plugin.clone(),
            },
            Phrase::EffectChanges,
        ),
    };
    let mut card = CardBody::new(request_shell(parked, OPTION_DENY));
    let scoped_email = parked.email && parked.email_scope.is_some();
    if let Some(scope) = parked.email_scope.filter(|_| scoped_email) {
        card.text(
            "title",
            Phrase::SendEmailWith {
                plugin: plugin.clone(),
            },
        );
        card.text(
            "prompt",
            Phrase::SendThisEmailWith {
                plugin: plugin.clone(),
            },
        );
        card.body["scope"] = scope.wire();
    } else {
        card.text(
            "title",
            Phrase::ToolOnPlugin {
                tool: tool.clone(),
                plugin: plugin.clone(),
            },
        );
        let once = if parked.preview.cut {
            Phrase::AllowToolOnceCut {
                tool: tool.clone(),
                plugin: plugin.clone(),
            }
        } else {
            Phrase::AllowToolOnce {
                tool: tool.clone(),
                plugin: plugin.clone(),
            }
        };
        let question = std::iter::once(once)
            .chain(parked.preview.withheld.then_some(Phrase::SecretIsHidden))
            .chain(std::iter::once(consequence))
            .chain(service_asked.then_some(Phrase::ServiceAsksToo {
                plugin: plugin.clone(),
            }));
        card.text("prompt", Say::sentences(question.map(Say::from)));
        let action = if use_plugin_fact {
            let mut quoted = plugin.clone();
            quoted.name = quoted.name.replace('“', "‘").replace('”', "’");
            Phrase::UsePluginFor {
                plugin: quoted,
                tool: tool.clone(),
            }
            .into()
        } else {
            Say::as_written(tool.clone())
        };
        card.fact(Phrase::Action, action);
        card.fact(Phrase::Effect, effect);
    }
    if scoped_email && service_asked {
        let question = Say::sentences([
            Phrase::SendThisEmailWith {
                plugin: plugin.clone(),
            }
            .into(),
            Phrase::ServiceAsksToo {
                plugin: plugin.clone(),
            }
            .into(),
        ]);
        card.text("prompt", question);
    }
    if parked.email && parked.args.get("includeSignature") == Some(&Value::Bool(false)) {
        card.fact(Phrase::Signature, Phrase::NoneAdded);
    }
    for option in options {
        card.option(option);
    }
    card.body["target"] = json!({"kind": "service"});
    card.label("target", Say::as_written(plugin.name.clone()));
    card.label("transient_preview", parked.preview.heading(&tool, plugin));
    if !parked.preview.notes.is_empty() {
        card.words.record(
            "preview_notes",
            parked
                .preview
                .notes
                .iter()
                .map(|note| note.words.clone())
                .collect::<Option<Vec<_>>>(),
        );
    }
    card
}

fn card_names(tool: &str, plugin: &str) -> (String, String) {
    let tool = crate::text::bounded_label(tool, 100).unwrap_or_else(|| "action".into());
    let plugin = crate::text::bounded_label(plugin, 90).unwrap_or_else(|| "connection".into());
    (tool, plugin)
}

#[path = "consent_card/local_options.rs"]
mod local_options;
pub(crate) use local_options::{local_request_wire_bound, standing_rule_options, Place};
#[path = "consent_card/preview.rs"]
pub mod preview;
pub use preview::CardPreview;
pub(crate) mod email;
pub mod keep;
pub(crate) mod own_cards;
pub mod sign_in;
#[cfg(feature = "test-support")]
pub mod word_samples;

/// Requester members shared by local and federated cards. Their prompt and
/// choices differ, but expiry, call previews and presentation rules do not.
pub(crate) fn request_body(
    parked: &ParkedApproval<'_>,
    prompt: &str,
    options: Value,
    default: &str,
) -> Value {
    let mut body = request_shell(parked, default);
    body["title"] = json!(Phrase::ToolOnPlugin {
        tool: parked.action_label.into(),
        plugin: Thing::new("", parked.service_label),
    }
    .english());
    body["prompt"] = json!(prompt);
    body["options"] = options;
    body["target"] = json!({"kind": "service", "label": parked.service_label});
    body["facts"] = json!([
            {"label": "Action", "value": parked.action_label},
            {"label": "Effect", "value": match parked.risk {
                "read" => "Reads only",
                "destructive" => "Can delete data",
                "unclassified" => "Not known",
                _ => "Changes data",
            }},
    ]);
    if parked.email {
        email::apply(
            &mut body,
            parked.args,
            parked
                .email_scope
                .map(|scope| (scope, parked.service_label)),
        );
    }
    body
}

fn request_shell(parked: &ParkedApproval<'_>, default: &str) -> Value {
    // Never the member `preview`: Approvals would store that text.
    let mut preview = parked.preview.to_wire();
    if parked.reads_complete && parked.preview.shows_everything() {
        preview["complete"] = Value::Bool(true);
    }
    json!({
        "kind": "consent", "default": default, "urgency": "normal", "on_expiry": "deny",
        "material_damage": parked.risk != "read", "late_execution": "notify_only",
        "expires_in_ms": parked.expires_in_ms.clamp(1, MAX_EXPIRES_IN_MS),
        "requester_ref": parked.request_id, "dedup_key": parked.dedup_key,
        "args_digest": parked.args_digest, "facts": [], "options": [], "transient_preview": preview,
    })
}

struct CardOption {
    body: Value,
    label: Say,
    local_label: Option<Say>,
    detail: Option<Say>,
}

impl CardOption {
    fn new(body: Value, label: impl Into<Say>) -> Self {
        Self {
            body,
            label: label.into(),
            local_label: None,
            detail: None,
        }
    }

    fn into_body(self) -> Value {
        self.parts().0
    }

    fn parts(self) -> (Value, Vec<(&'static str, Say)>) {
        let texts: Vec<_> = std::iter::once(("label", self.label))
            .chain(self.local_label.map(|say| ("local_label", say)))
            .chain(self.detail.map(|say| ("detail", say)))
            .collect();
        let mut body = self.body;
        for (field, say) in &texts {
            body[*field] = json!(say.english);
        }
        (body, texts)
    }
}

struct CardBody {
    body: Value,
    words: CardWords,
}

impl CardBody {
    fn new(body: Value) -> Self {
        Self {
            body,
            words: CardWords(Some(json!({}))),
        }
    }

    fn text(&mut self, field: &str, say: impl Into<Say>) {
        let say = say.into();
        self.body[field] = json!(say.english);
        if !say.english.is_empty() {
            self.words.record(field, say.words);
        }
    }

    fn label(&mut self, field: &str, say: impl Into<Say>) {
        let say = say.into();
        self.body[field]["label"] = json!(say.english);
        if !say.english.is_empty() {
            self.words
                .record(field, say.words.map(|label| json!({"label": label})));
        }
    }

    fn fact(&mut self, label: impl Into<Say>, value: impl Into<Say>) {
        let (label, value) = (label.into(), value.into());
        self.body["facts"]
            .as_array_mut()
            .expect("card facts")
            .push(json!({"label": label.english, "value": value.english}));
        if let Some(words) = self.words.0.as_mut() {
            if let Some(fact) = Self::fields([("label", label), ("value", value)]) {
                if words.get("facts").is_none() {
                    words["facts"] = json!([]);
                }
                words["facts"]
                    .as_array_mut()
                    .expect("fact words")
                    .push(fact);
            } else {
                self.words.0 = None;
            }
        }
    }

    fn option(&mut self, option: CardOption) {
        let (body, texts) = option.parts();
        let id = body["id"].as_str().expect("option id").to_owned();
        self.body["options"]
            .as_array_mut()
            .expect("card options")
            .push(body);
        if let Some(words) = self.words.0.as_mut() {
            if let Some(option) = Self::fields(texts) {
                words["options"][id] = option;
            } else {
                self.words.0 = None;
            }
        }
    }

    fn fields(fields: impl IntoIterator<Item = (&'static str, Say)>) -> Option<Value> {
        let mut words = json!({});
        for (field, say) in fields {
            if !say.english.is_empty() {
                words[field] = json!(say.words?);
            }
        }
        Some(words)
    }

    fn with_words(mut self, enabled: bool) -> Value {
        if enabled {
            self.words.attach(&mut self.body, APPROVALS_REQUEST_BYTES);
        }
        self.body
    }
}

struct CardWords(Option<Value>);

impl CardWords {
    fn record(&mut self, field: &str, value: Option<impl serde::Serialize>) {
        if let Some(words) = self.0.as_mut() {
            if let Some(value) = value {
                words[field] = json!(value);
            } else {
                self.0 = None;
            }
        }
    }

    fn attach(self, body: &mut Value, wire_limit: usize) {
        let Some(words) = self.0.filter(|words| json_len(words) <= 262_144) else {
            return;
        };
        body["words"] = words;
        if json_len(&json!({"method": CONSENT_REQUEST, "params": body})) > wire_limit
            || contains_secret_input(body)
        {
            body.as_object_mut().expect("card body").remove("words");
        }
    }
}

fn json_len(json: &Value) -> usize {
    serde_json::to_vec(json)
        .expect("card JSON serializes")
        .len()
}

fn file_with_words_fallback(
    mut body: Value,
    send: impl Fn(Value) -> Result<Value, ElicitationCallError>,
) -> Result<Value, ElicitationCallError> {
    if body.get("words").is_none() {
        return send(body);
    }
    match send(body.clone()) {
        Err(ElicitationCallError::Refused { code, .. })
            if matches!(
                code.as_str(),
                "elicitation_invalid_request" | "elicitation_request_too_large"
            ) =>
        {
            // These refusals leave no card to find or withdraw. Don't retry a
            // failed route or any other outcome that might have filed a card.
            tracing::warn!(target: "consent", code = %code, "Approvals refused a card with words; retrying without them");
            body.as_object_mut().expect("card body").remove("words");
            send(body)
        }
        result => result,
    }
}

/// The app display name shared by local and federated cards: the manifest's
/// nonblank, trimmed name, falling back to the app key.
pub(crate) fn service_label(store: &PlexusStore, app_key: &str) -> String {
    store
        .cached_manifest(app_key)
        .ok()
        .and_then(|manifest| {
            let name = manifest.name.trim();
            (!name.is_empty()).then(|| name.to_owned())
        })
        .unwrap_or_else(|| app_key.to_string())
}

/// The card request has no string limit of its own. Its serialized size is
/// bounded by the daemon's maximum frame body, including the method and params,
/// JSON escaping, and card metadata, so the full request must be measured.
pub fn consent_request_wire_len(parked: &ParkedApproval<'_>) -> usize {
    serde_json::to_vec(&json!({"method": CONSENT_REQUEST, "params": consent_request_body(parked)}))
        .expect("consent body is serializable JSON")
        .len()
}

/// The requester for approval cards, which keep the scope of the call they
/// hold.
pub struct ConsentCards {
    route: Arc<dyn ElicitationRoute>,
    fleet_labels: Option<Arc<FleetLabels>>,
}

type FleetLabels = dyn Fn(&[&str]) -> BTreeMap<String, String> + Send + Sync;

/// What Approvals declares, for all questions of one step on the way to a card.
/// It's read when the first question comes, and only once: every reading is a
/// call to the daemon that the person's card waits for. Only a reading that
/// failed is repeated, and only once.
///
/// Make a new one for each step. Approvals can be restarted or replaced between
/// the offer, its card and the answer, so an older reading decides nothing.
pub(crate) struct ApprovalsNow<'a> {
    route: &'a dyn ElicitationRoute,
    declared: std::cell::OnceCell<Declared>,
}

impl ApprovalsNow<'_> {
    fn declared(&self) -> &Declared {
        self.declared
            .get_or_init(|| match self.route.declared_by("cingulate") {
                Declared::Unread => self.route.declared_by("cingulate"),
                read => read,
            })
    }

    /// Without a reading every answer is no. That leaves out or refuses whatever
    /// needs the capability. A caller for whom "no" loosens something asks
    /// [`Self::unread`], too.
    fn answer(&self, capability: &str, ask: impl FnOnce(&dyn ElicitationRoute) -> bool) -> bool {
        match self.declared() {
            Declared::Read(declared) => declared.iter().any(|known| known == capability),
            Declared::Unread => false,
            Declared::Separately => ask(self.route),
        }
    }

    pub(crate) fn unread(&self) -> bool {
        *self.declared() == Declared::Unread
    }

    fn provides(&self, capability: &str) -> bool {
        self.answer(capability, |route| {
            route.module_provides("cingulate", capability)
        })
    }

    fn supports_card_presence(&self) -> bool {
        self.answer(CARD_PRESENCE_CAPABILITY, |route| {
            route.supports_card_presence()
        })
    }

    fn supports_transient_preview(&self) -> bool {
        self.answer(preview::CAPABILITY, |route| {
            route.supports_transient_preview()
        })
    }

    pub(crate) fn supports_transient_preview_once(&self) -> bool {
        self.answer(email::CAPABILITY, |route| {
            route.supports_transient_preview_once()
        })
    }

    pub(crate) fn supports_option_presence(&self) -> bool {
        self.answer(email::OPTION_PRESENCE_CAPABILITY, |route| {
            route.supports_option_presence()
        })
    }

    /// Whether an ordinary card may carry permissions for the person to sign.
    pub(crate) fn takes_grants(&self) -> bool {
        self.provides(OPTION_GRANT_CAPABILITY)
    }

    /// The capability Approvals lacks now to show a text without storing it, or
    /// None when a card with a temporary preview can be filed. "Send" on a mail
    /// card counts once, which takes a capability of its own.
    pub(crate) fn missing_for_temporary_preview(&self, email: bool) -> Option<&'static str> {
        let (supported, capability) = if email {
            (self.supports_transient_preview_once(), email::CAPABILITY)
        } else {
            (self.supports_transient_preview(), preview::CAPABILITY)
        };
        (!supported).then_some(capability)
    }
}

impl ConsentCards {
    pub fn new(route: Arc<dyn ElicitationRoute>) -> Self {
        Self {
            route,
            fleet_labels: None,
        }
    }

    /// Supply display names from the module's fleet service. Labels do not
    /// participate in identity checks or in the payload replayed by an answer.
    pub fn with_fleet_labels(
        mut self,
        lookup: impl Fn(&[&str]) -> BTreeMap<String, String> + Send + Sync + 'static,
    ) -> Self {
        self.fleet_labels = Some(Arc::new(lookup));
        self
    }

    /// The Fonsos' names, as far as they're known, by agent id.
    pub fn fonso_names(
        &self,
        agents: &std::collections::BTreeSet<String>,
    ) -> BTreeMap<String, String> {
        let agents: Vec<_> = agents.iter().map(String::as_str).collect();
        match &self.fleet_labels {
            Some(lookup) if !agents.is_empty() => lookup(&agents),
            _ => BTreeMap::new(),
        }
    }

    pub fn available_scope(scope: Option<&CallScope>) -> bool {
        scope.is_some_and(|scope| {
            scope.flow_id.is_none()
                && ((scope.acting_agent().is_some()
                    && matches!(scope.kind.as_deref(), Some("head" | "ephemeral")))
                    || (crate::github::is_prefrontal(&scope.owner)
                        && scope.kind.as_deref() == Some("worker")
                        && scope.parent.is_some()))
        })
    }

    pub(crate) fn approvals_now(&self) -> ApprovalsNow<'_> {
        ApprovalsNow {
            route: &*self.route,
            declared: std::cell::OnceCell::new(),
        }
    }

    /// Unknown while Approvals has no verified running entry.
    pub fn can_record_history(&self, kind: ReportKind) -> Option<bool> {
        let needed = match kind {
            ReportKind::Removed => "history-removals/v1",
            ReportKind::Given => "history-given/v1",
        };
        match self.route.declared_by("cingulate") {
            Declared::Read(caps) => Some(caps.iter().any(|cap| cap == needed)),
            Declared::Unread | Declared::Separately => None,
        }
    }

    pub fn report_history(
        &self,
        kind: ReportKind,
        params: Value,
    ) -> Result<Value, ElicitationCallError> {
        let method = match kind {
            ReportKind::Removed => "permissions.report_removed",
            ReportKind::Given => "permissions.report_given",
        };
        self.route
            .call_unscoped(method, params, std::time::Duration::from_secs(5))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn file(
        &self,
        approvals: &ApprovalsNow<'_>,
        store: &PlexusStore,
        principal: &str,
        connection_id: &str,
        scope: &CallScope,
        parked: &ParkedApproval<'_>,
        offer: &crate::storage::target_rules::RuleOffer,
    ) -> Result<String, ElicitationCallError> {
        let labels = self
            .fleet_labels
            .as_ref()
            .and_then(|lookup| offer.holder.agent_id().map(|agent| lookup(&[agent])));
        let plugin_id = approvals
            .provides(WORDS_CAPABILITY)
            .then(|| {
                store.catalog_package_of(connection_id).or_else(|| {
                    store
                        .connection(principal, connection_id)
                        .ok()
                        .flatten()
                        .map(|connection| connection.app_key)
                })
            })
            .flatten();
        let mut card = local_options::offered_request_body(
            parked,
            offer,
            labels.as_ref(),
            plugin_id.as_deref().unwrap_or(""),
        );
        if contains_secret_input(&card.body) {
            return Err(ElicitationCallError::Refused {
                code: "consent_card_secret_field".into(),
                message: "the card body names a secret-looking field".into(),
            });
        }
        local_options::add_record(&mut card.body, offer);
        add_card_check(approvals, &mut card.body);
        add_logo(approvals, &mut card.body, store, connection_id);
        let body = card.with_words(plugin_id.is_some());
        let reply = file_with_words_fallback(body, |body| {
            self.route
                .call_scoped(scope, CONSENT_REQUEST, body, CONTROL_RPC_TIMEOUT)
        })?;
        let id = reply
            .get("elicitation_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or(ElicitationCallError::Transport)?
            .to_string();
        store
            .card_filed(principal, parked.request_id, &id, scope)
            .map_err(|_| ElicitationCallError::Transport)?;
        Ok(id)
    }

    pub fn get(&self, scope: &CallScope, id: &str) -> Result<Value, ElicitationCallError> {
        self.route.call_scoped(
            scope,
            CONSENT_GET,
            json!({"elicitation_id": id}),
            CONTROL_RPC_TIMEOUT,
        )
    }

    pub(crate) fn file_federated(
        &self,
        approvals: &ApprovalsNow<'_>,
        scope: &CallScope,
        mut body: Value,
    ) -> Result<String, ElicitationCallError> {
        if contains_secret_input(&body) {
            return Err(ElicitationCallError::Transport);
        }
        add_card_check(approvals, &mut body);
        let reply = self
            .route
            .call_scoped(scope, CONSENT_REQUEST, body, CONTROL_RPC_TIMEOUT)?;
        reply["elicitation_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .ok_or(ElicitationCallError::Transport)
    }

    /// Whether an ordinary card may carry permissions for the person to sign.
    pub fn takes_grants(&self) -> bool {
        self.approvals_now().takes_grants()
    }

    /// Whether a tap of the person is enough on this computer for an everyday permission.
    ///
    /// The person can change it at any time, so ask for each decision and never decide by an
    /// older answer. It can take a second, so don't ask inside a transaction of the store.
    pub fn tap(&self) -> Tap {
        // A module that doesn't run declares nothing, and then nobody has to wait for it.
        if !self
            .route
            .module_provides("cingulate", EVERYDAY_CARD_CAPABILITY)
        {
            return Tap::Unknown;
        }
        let reply = self
            .route
            .call_unscoped(CARD_CHECK, json!({}), CARD_CHECK_TIMEOUT);
        match reply.as_ref().map(|reply| reply["card_check"].as_str()) {
            Ok(Some("tap")) => Tap::Allowed,
            Ok(Some("tap_and_check")) => Tap::NeedsCheck,
            _ => Tap::Unknown,
        }
    }

    pub fn takes_names_of_grants(&self) -> bool {
        self.route
            .module_provides("cingulate", PUBLISH_NAMES_CAPABILITY)
    }

    /// Whether a person can sign on the Permissions page, which Approvals serves: to lift a
    /// shared "Don't allow", or to confirm a permission that was given with a tap.
    pub fn can_sign_on_the_page(&self) -> bool {
        self.route
            .module_provides("cingulate", crate::permissions::SIGNING_CAPABILITY)
    }

    /// Whether a "Don't allow" said on this computer can reach the others: an older Connected
    /// Devices can't have it signed. Nobody could then take it back either, because Approvals
    /// needs the signed record for that.
    pub fn can_sign_shared_denies(&self) -> bool {
        self.route
            .module_provides("callosum", SHARED_DENY_CAPABILITY)
    }

    /// Whether the question for all shared records may have a name. An older Connected Devices
    /// refuses a call with a field that it doesn't know.
    pub fn names_resync(&self) -> bool {
        self.connected_devices_provides(NAMED_RESYNC_CAPABILITY)
    }

    /// A capability advertised by Connected Devices in the daemon's catalog.
    pub fn connected_devices_provides(&self, capability: &str) -> bool {
        self.route.module_provides("callosum", capability)
    }

    /// Reserve time to tell Cingulate the tool call is no longer waiting, so
    /// later settlements notify the agent. A timed-out await returning pending
    /// is never an approval.
    pub fn wait_until(
        &self,
        scope: &CallScope,
        id: &str,
        deadline: Instant,
    ) -> Result<Value, ElicitationCallError> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = remaining
                .saturating_sub(CONTROL_RPC_TIMEOUT)
                .min(Duration::from_millis(AWAIT_MAX_MS))
                .min(AWAIT_ROUTE_DEADLINE - AWAIT_REPLY_RESERVE);
            if wait.as_millis() == 0 {
                return self.route.call_scoped(
                    scope,
                    CONSENT_DETACH,
                    json!({"elicitation_id": id}),
                    CONTROL_RPC_TIMEOUT.min(remaining),
                );
            }
            let started = Instant::now();
            let record = match self.route.call_scoped(
                scope,
                CONSENT_AWAIT,
                json!({"elicitation_id": id, "timeout_ms": wait.as_millis() as u64}),
                wait + AWAIT_REPLY_RESERVE,
            ) {
                Ok(record) => record,
                // A broken await ends the held wait too. Mark the card detached
                // before returning so Cingulate sends later answers as notices.
                Err(_) => {
                    return self.route.call_scoped(
                        scope,
                        CONSENT_DETACH,
                        json!({"elicitation_id": id}),
                        CONTROL_RPC_TIMEOUT.min(deadline.saturating_duration_since(Instant::now())),
                    )
                }
            };
            if record.get("state").and_then(Value::as_str) != Some("pending") {
                return Ok(record);
            }
            // A peer may answer pending without honoring its long-poll timeout.
            // Pace those replies without spending the time reserved for detach.
            let pause = Duration::from_millis(250)
                .saturating_sub(started.elapsed())
                .min(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .saturating_sub(CONTROL_RPC_TIMEOUT),
                );
            std::thread::sleep(pause);
        }
    }
}

/// Name the plugin, so that an app can show its logo. It's the full name
/// from the Catalog: another publisher's plugin may be called the same, and
/// must not come with a known service's logo.
fn add_logo(
    approvals: &ApprovalsNow<'_>,
    body: &mut Value,
    store: &PlexusStore,
    connection_id: &str,
) {
    let package = store
        .catalog_package_of(connection_id)
        .filter(|package| package.len() <= TARGET_ID_BYTES)
        .filter(|_| approvals.provides(TARGET_ID_CAPABILITY));
    if let Some(package) = package {
        body["target"]["id"] = Value::String(package);
    }
}

fn add_card_check(approvals: &ApprovalsNow<'_>, body: &mut Value) {
    if body["kind"] != "consent" || body.get("sign_in").is_some() {
        return;
    }
    if approvals.provides(EVERYDAY_CARD_CAPABILITY) {
        body["everyday"] = Value::Bool(true);
    } else if approvals.supports_card_presence() || approvals.unread() {
        // Older Approvals can't read the person's choice, so require a check.
        // The same goes when nobody knows what Approvals can do: the person may
        // have chosen a check, and every version takes this member.
        body["require_presence"] = Value::Bool(true);
    } else {
        static WARN_ONCE: std::sync::Once = std::sync::Once::new();
        WARN_ONCE.call_once(|| {
            tracing::warn!(
                target: "governance",
                "Cingulate did not advertise consent-card-picks/v1; filing approval cards without a presence check"
            );
        });
    }
}

/// Whether a requester read shows that the person declined the card.
pub(crate) fn declined(record: &Value) -> bool {
    record["state"] == "answered" && record["answered_choice_id"] == OPTION_DENY
}

/// The only `withdrawn_reason` Approvals sends on requester reads: it restarted
/// while the card was pending and no longer holds the card's temporary preview.
pub const PREVIEW_UNAVAILABLE: &str = "preview_unavailable";

/// Whether a requester read shows a card Approvals withdrew because it lost
/// the card's temporary preview in a restart.
pub fn withdrawn_for_lost_preview(record: &Value) -> bool {
    record.get("state").and_then(Value::as_str) == Some("withdrawn")
        && record.get("withdrawn_reason").and_then(Value::as_str) == Some(PREVIEW_UNAVAILABLE)
}

/// Whether a requester read records exactly the temporary preview Plexus built
/// for the held arguments. A missing digest never matches: the person may have
/// approved a card whose content nobody can vouch for.
pub fn preview_digest_matches(record: &Value, expected: &str) -> bool {
    record.get("preview_digest").and_then(Value::as_str) == Some(expected)
}

/// Completed outcomes take precedence because TransportResponse::success sets
/// transmission to Sent. Other outcomes use the transport classification;
/// VendorFailed with any state except Failed is treated as uncertain.
pub(crate) fn execution_from_dispatch(
    dispatch: &crate::governance::DispatchOutcome,
) -> &'static str {
    use crate::governance::TransportOutcome;
    use crate::transport::TransmissionState;
    if matches!(dispatch.outcome, TransportOutcome::Completed { .. }) {
        return EXECUTED;
    }
    if matches!(dispatch.outcome, TransportOutcome::VendorFailed { .. })
        && dispatch.transmission != TransmissionState::Sent
    {
        return OUTCOME_UNKNOWN;
    }
    match dispatch.transmission {
        TransmissionState::Sent | TransmissionState::NotSent => APPROVED_NOT_EXECUTED,
        TransmissionState::OutcomeUnknown => OUTCOME_UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn translation_retry_does_not_repeat_other_failures() {
        use super::*;
        use std::cell::Cell;

        let invalid = || ElicitationCallError::Refused {
            code: "elicitation_invalid_request".into(),
            message: "invalid request".into(),
        };
        let denied = ElicitationCallError::Refused {
            code: "elicitation_not_owner".into(),
            message: "not the owner".into(),
        };
        for (body, first, attempts) in [
            (json!({"title": "Cedar"}), invalid(), 1),
            (json!({"words": {}}), denied, 1),
            (
                json!({"words": {}}),
                ElicitationCallError::OutcomeUnknown,
                1,
            ),
            (json!({"words": {}}), invalid(), 2),
        ] {
            let calls = Cell::new(0);
            let result = file_with_words_fallback(body, |_| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Err(first.clone())
                } else {
                    Err(denial_after_retry())
                }
            });
            assert_eq!(calls.get(), attempts);
            assert_eq!(
                result,
                Err(if attempts == 1 {
                    first
                } else {
                    denial_after_retry()
                })
            );
        }
    }

    fn denial_after_retry() -> super::ElicitationCallError {
        super::ElicitationCallError::Refused {
            code: "elicitation_request_too_large".into(),
            message: "does not fit without words either".into(),
        }
    }
    use super::*;

    fn report(
        transmission: crate::transport::TransmissionState,
        outcome: crate::governance::TransportOutcome,
    ) -> &'static str {
        execution_from_dispatch(&crate::governance::DispatchOutcome {
            read_retry_override: None,
            saved_email_rule: None,
            reservation_id: "reservation".into(),
            reconciliation: None,
            transmission,
            retryability: crate::transport::Retryability::Terminal,
            retry_after_ms: None,
            error_signal: None,
            rejected_query: None,
            service_message: None,
            scope_challenge: None,
            unknown_cause: None,
            outcome,
        })
    }

    #[test]
    fn pre_send_refusal_is_reported_not_executed() {
        assert_eq!(
            report(
                crate::transport::TransmissionState::NotSent,
                crate::governance::TransportOutcome::NotSent {
                    code: "scope_ended".into(),
                    message: "scope ended".into()
                }
            ),
            "approved_not_executed"
        );
    }
    #[test]
    fn definite_vendor_failure_is_reported_not_executed() {
        assert_eq!(
            report(
                crate::transport::TransmissionState::Sent,
                crate::governance::TransportOutcome::VendorFailed {
                    code: "422".into(),
                    message: "definite refusal".into()
                }
            ),
            "approved_not_executed"
        );
    }
    #[test]
    fn uncertain_transmission_is_reported_unknown() {
        assert_eq!(
            report(
                crate::transport::TransmissionState::OutcomeUnknown,
                crate::governance::TransportOutcome::OutcomeUnknown
            ),
            "outcome_unknown"
        );
    }
    #[test]
    fn completed_outcome_is_reported_executed_with_definitively_sent_transmission() {
        assert_eq!(
            report(
                crate::transport::TransmissionState::Sent,
                crate::governance::TransportOutcome::Completed {
                    response: Some(json!({}))
                }
            ),
            "executed"
        );
    }
    #[test]
    fn inconsistent_vendor_failure_is_reported_unknown() {
        for state in [
            crate::transport::TransmissionState::NotSent,
            crate::transport::TransmissionState::OutcomeUnknown,
        ] {
            assert_eq!(
                report(
                    state,
                    crate::governance::TransportOutcome::VendorFailed {
                        code: "failure".into(),
                        message: "inconsistent transmission".into()
                    }
                ),
                "outcome_unknown"
            );
        }
    }

    fn scope() -> CallScope {
        CallScope {
            owner: "reserved:prefrontal".into(),
            scope_ref: "head".into(),
            scope_epoch: 7,
            kind: Some("head".into()),
            parent: None,
            parent_state: None,
            agent_id: Some("agent".into()),
            flow_id: None,
            delegates: true,
            owner_authorized: true,
        }
    }

    #[test]
    fn worker_card_scopes_require_the_current_prefrontal_owner() {
        let mut worker = scope();
        worker.kind = Some("worker".into());
        worker.parent = Some("head".into());
        assert!(ConsentCards::available_scope(Some(&worker)));
        for owner in [
            "reserved:prefrontal-core",
            "reserved:prefrontal-evil",
            "reserved:xprefrontal",
        ] {
            worker.owner = owner.into();
            assert!(!ConsentCards::available_scope(Some(&worker)), "{owner}");
        }
        worker.owner = "reserved:prefrontal".into();
        worker.parent = None;
        assert!(!ConsentCards::available_scope(Some(&worker)));
        worker.parent = Some("head".into());
        worker.flow_id = Some("flow".into());
        assert!(!ConsentCards::available_scope(Some(&worker)));
    }

    #[test]
    fn immediate_pending_replies_are_paced() {
        struct Immediate(std::sync::Mutex<Vec<Instant>>);
        impl ElicitationRoute for Immediate {
            fn call_scoped(
                &self,
                _: &CallScope,
                operation: &str,
                _: Value,
                _: Duration,
            ) -> Result<Value, ElicitationCallError> {
                assert_eq!(operation, CONSENT_AWAIT);
                let mut calls = self.0.lock().unwrap();
                calls.push(Instant::now());
                Ok(json!({"state": if calls.len()==1 { "pending" } else { "answered" }}))
            }
        }
        let route = Arc::new(Immediate(std::sync::Mutex::new(Vec::new())));
        let reply = ConsentCards::new(route.clone())
            .wait_until(&scope(), "card", Instant::now() + Duration::from_secs(10))
            .unwrap();
        assert_eq!(reply["state"], "answered");
        let calls = route.0.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[1].duration_since(calls[0]) >= Duration::from_millis(240));
    }

    #[test]
    fn pending_waits_detach_before_the_held_budget_ends() {
        struct Pending(std::sync::Mutex<Vec<String>>);
        impl ElicitationRoute for Pending {
            fn call_scoped(
                &self,
                _: &CallScope,
                op: &str,
                params: Value,
                timeout: Duration,
            ) -> Result<Value, ElicitationCallError> {
                self.0.lock().unwrap().push(op.into());
                if op == CONSENT_AWAIT {
                    let wait = params["timeout_ms"].as_u64().unwrap();
                    assert!(wait <= AWAIT_MAX_MS);
                    assert!(Duration::from_millis(wait) < timeout);
                    std::thread::sleep(Duration::from_millis(wait));
                }
                if op == CONSENT_DETACH {
                    // A detach needs time to commit and return its response;
                    // an instantaneous fake would not exercise the reserve.
                    assert!(
                        timeout >= Duration::from_millis(30),
                        "detach has insufficient reply budget"
                    );
                    std::thread::sleep(Duration::from_millis(30));
                }
                Ok(json!({"state":"pending", "detached": op == CONSENT_DETACH}))
            }
        }
        let route = Arc::new(Pending(std::sync::Mutex::new(Vec::new())));
        let cards = ConsentCards::new(route.clone());
        let start = Instant::now();
        let deadline = start + CONTROL_RPC_TIMEOUT + Duration::from_millis(30);
        let reply = cards.wait_until(&scope(), "card", deadline).unwrap();
        assert_eq!(reply["detached"], true);
        assert!(
            Instant::now() < deadline,
            "detach missed the caller's deadline"
        );
        let calls = route.0.lock().unwrap();
        assert!(calls.iter().any(|op| op == CONSENT_AWAIT));
        assert_eq!(calls.last().unwrap(), CONSENT_DETACH);
        assert_eq!(HELD_CALL_BUDGET, Duration::from_secs(110));
    }

    #[test]
    fn a_settled_detach_reply_is_returned_instead_of_pending() {
        struct Settled;
        impl ElicitationRoute for Settled {
            fn call_scoped(
                &self,
                _: &CallScope,
                op: &str,
                _: Value,
                _: Duration,
            ) -> Result<Value, ElicitationCallError> {
                assert_eq!(op, CONSENT_DETACH);
                Ok(json!({"state":"answered", "answered_choice_id":"approve"}))
            }
        }
        let reply = ConsentCards::new(Arc::new(Settled))
            .wait_until(&scope(), "card", Instant::now() + CONTROL_RPC_TIMEOUT)
            .unwrap();
        assert_eq!(reply["state"], "answered");
    }

    fn shown(args: &Value) -> CardPreview {
        CardPreview::build(preview::LABEL, args, &[]).unwrap()
    }

    fn body(args: &Value, risk: &str) -> Value {
        consent_request_body(&parked(args, &shown(args), risk))
    }

    fn parked<'a>(args: &'a Value, preview: &'a CardPreview, risk: &'a str) -> ParkedApproval<'a> {
        ParkedApproval {
            preview,
            reads_complete: false,
            email: false,
            email_scope: None,
            request_id: "req-1",
            dedup_key: "reserved:broca:call-1",
            action_label: "Send message",
            service_label: "Slack",
            risk,
            args,
            args_digest: "sha256:00",
            expires_in_ms: 300_000,
        }
    }

    #[test]
    fn a_secret_named_argument_never_reaches_the_card() {
        let args = json!({
            "channel": "#general",
            "api_token": "tok-value-1",
            "auth": {"password": "pw-value-2"},
            "items": [{"client_secret": "sec-value-3"}],
            "text": "hello",
        });
        let body = body(&args, "write");
        let rendered = body.to_string();
        for secret in ["tok-value-1", "pw-value-2", "sec-value-3"] {
            assert!(!rendered.contains(secret), "{secret} leaked: {rendered}");
        }
        assert!(!contains_secret_input(&body), "{body}");
        let text = body["transient_preview"]["text"].as_str().unwrap();
        assert!(text.contains("channel: #general"), "{text}");
        assert!(text.contains("api_token: [withheld]"), "{text}");
        // What stands beside a secret stays readable.
        assert!(
            text.contains(r#"auth: {"password":"[withheld]"}"#),
            "{text}"
        );
        assert!(
            text.contains(r#"items: [{"client_secret":"[withheld]"}]"#),
            "{text}"
        );
    }

    /// A word shaped like a credential is withheld from the card even under an
    /// innocent argument name, and only that word. The call itself is not
    /// refused for it.
    #[test]
    fn a_token_shaped_value_under_an_innocent_name_never_reaches_the_card() {
        let token = format!("ghp_{}", "Z".repeat(36));
        let args = json!({
            "channel": "#general",
            "text": format!("use {token} for the deploy"),
        });
        let body = body(&args, "write");
        assert!(!body.to_string().contains(&token), "the token leaked");
        assert_eq!(
            body["transient_preview"]["text"],
            "channel: #general\ntext: use [withheld] for the deploy"
        );
        assert!(
            !contains_secret_input(&args),
            "the call carrying it is not refused"
        );
    }

    #[test]
    fn the_card_shows_every_argument_to_its_last_character() {
        let sql = format!("{}; DROP TABLE orders", "SELECT 1 ".repeat(40));
        let long = "x".repeat(300);
        let args = json!({"query": sql, "a": long, "b": long, "c": long,
            "to": long, "visibility": "public"});
        let body = body(&args, "write");
        let text = body["transient_preview"]["text"].as_str().unwrap();
        for (name, value) in args.as_object().unwrap() {
            let line = format!("{name}: {}", value.as_str().unwrap());
            assert!(text.contains(&line), "{name} is not shown in full");
        }
        assert_eq!(
            body["prompt"],
            "Allow Send message to run once on Slack with what is shown here? This tool changes data in Slack."
        );
    }

    #[test]
    fn a_card_that_shows_only_a_part_says_so() {
        let args = json!({"body": "x".repeat(200_000)});
        let preview = shown(&args);
        let mut card = parked(&args, &preview, "write");
        card.reads_complete = true;
        let body = consent_request_body(&card);
        assert!(body["transient_preview"].get("complete").is_none());
        let text = body["transient_preview"]["text"].as_str().unwrap();
        assert_eq!(text.len(), preview::TEXT_MAX_BYTES);
        assert!(text.starts_with("Not everything is shown here, only the first 82 KB of 200 KB. All of it is sent.\n\nbody: x"));
        assert_eq!(
            body["prompt"],
            "Allow Send message to run once on Slack? Not everything that will be sent is shown here, because it's too long. This tool changes data in Slack."
        );
    }

    #[test]
    fn a_card_that_hides_a_credential_says_that_it_will_be_sent() {
        let args = json!({"body": "rotate ckh_0123456789abcdef"});
        assert_eq!(
            body(&args, "write")["prompt"],
            "Allow Send message to run once on Slack with what is shown here? Something that looks like a password or key will be sent. It's only hidden here. This tool changes data in Slack."
        );
    }

    #[test]
    fn only_a_preview_without_gaps_is_filed_as_complete() {
        for (args, reads_complete, complete) in [
            (json!({"body": "hello"}), true, Some(true)),
            (json!({"body": "hello"}), false, None),
            (json!({"body": "ckh_0123456789abcdef"}), true, None),
        ] {
            let preview = shown(&args);
            let mut card = parked(&args, &preview, "write");
            card.reads_complete = reads_complete;
            let body = consent_request_body(&card);
            let filed = body["transient_preview"].get("complete");
            assert_eq!(filed.and_then(Value::as_bool), complete, "{args}");
        }
    }

    #[test]
    fn gmail_scope_is_part_of_the_measured_wire_body() {
        let args = json!({"to": ["recipient@example.com"]});
        let preview = CardPreview {
            label: "Email".into(),
            text: "From: sender@example.com\nTo: recipient@example.com\nSubject: \n\n".into(),
            cut: false,
            withheld: false,
            notes: Vec::new(),
            earlier_text: None,
        };
        let mut unscoped = parked(&args, &preview, "write");
        unscoped.reads_complete = true;
        unscoped.email = true;
        let mut expected = consent_request_body(&unscoped);
        assert!(expected.get("scope").is_none());

        let scope = json!({
            "operation": "gmail.send",
            "connection_id": "gmail-work",
            "computer": "computer-1",
        });
        let mut scoped = unscoped.clone();
        scoped.email_scope = Some(email::EmailScope {
            connection_id: "gmail-work",
            computer: "computer-1",
        });
        assert_eq!(consent_request_body(&scoped)["scope"], scope);
        expected["scope"] = scope;
        expected["prompt"] = json!("Send this email with Slack?");
        expected["title"] = json!("Send email with Slack");
        expected["facts"] = json!([]);
        assert_eq!(consent_request_body(&scoped), expected);
        let wire_len = |body: Value| {
            serde_json::to_vec(&json!({"method": CONSENT_REQUEST, "params": body}))
                .unwrap()
                .len()
        };
        assert_eq!(
            consent_request_wire_len(&scoped),
            wire_len(expected.clone())
        );

        let offer = crate::storage::target_rules::RuleOffer::once(
            crate::storage::target_rules::LocalRuleHolder::Module,
            &crate::storage::target_rules::Declaration::default(),
        );
        // The longest members that filing may still add.
        expected["require_presence"] = json!(true);
        expected["target"]["id"] = json!("x".repeat(TARGET_ID_BYTES));
        assert_eq!(
            local_request_wire_bound(&scoped, &offer),
            wire_len(expected)
        );
    }

    /// The person may have chosen to verify it's them for each approval. When nobody
    /// can say what Approvals does with that choice, the card must not leave the
    /// check out. Only an Approvals that really declares nothing gets such a card.
    #[test]
    fn a_card_asks_for_a_check_when_approvals_could_not_be_read() {
        struct Says(Declared);
        impl ElicitationRoute for Says {
            fn declared_by(&self, _: &str) -> Declared {
                self.0.clone()
            }
            fn call_scoped(
                &self,
                _: &CallScope,
                operation: &str,
                _: Value,
                _: Duration,
            ) -> Result<Value, ElicitationCallError> {
                panic!("unexpected call {operation}")
            }
        }
        for (declared, expected) in [
            (
                Declared::Unread,
                json!({"kind": "consent", "require_presence": true}),
            ),
            (
                Declared::Read(vec![EVERYDAY_CARD_CAPABILITY.into()]),
                json!({"kind": "consent", "everyday": true}),
            ),
            (Declared::Read(Vec::new()), json!({"kind": "consent"})),
        ] {
            let cards = ConsentCards::new(Arc::new(Says(declared)));
            let mut body = json!({"kind": "consent"});
            add_card_check(&cards.approvals_now(), &mut body);
            assert_eq!(body, expected);
        }
    }

    #[test]
    fn material_damage_follows_risk() {
        let args = json!({});
        for (risk, damage) in [
            ("read", false),
            ("write", true),
            ("unclassified", true),
            ("destructive", true),
        ] {
            assert_eq!(body(&args, risk)["material_damage"], damage, "{risk}");
        }
    }

    #[test]
    fn effect_fact_uses_plain_words_and_defaults_to_changes_data() {
        let args = json!({});
        for (risk, effect) in [
            ("read", "Reads only"),
            ("write", "Changes data"),
            ("destructive", "Can delete data"),
            ("unclassified", "Not known"),
            ("unrecognized", "Changes data"),
        ] {
            assert_eq!(
                body(&args, risk)["facts"][1],
                json!({"label":"Effect","value":effect}),
                "{risk}"
            );
        }
    }

    #[test]
    fn identity_is_absent_from_the_body() {
        let args = json!({"text": "hello"});
        let body = body(&args, "write");
        for field in [
            "principal",
            "subject",
            "agent_id",
            "owner",
            "requester",
            "session_ref",
            "parent_session_ref",
        ] {
            assert!(
                body.get(field).is_none(),
                "identity field {field} in {body}"
            );
        }
        assert_eq!(body["requester_ref"], "req-1");
        assert_eq!(body["dedup_key"], "reserved:broca:call-1");
    }

    #[test]
    fn credential_handle_values_are_redacted_under_ordinary_argument_names() {
        let value = "ckh_0123456789abcdef";
        for key in ["handle", "body", "actor", "note"] {
            let args = json!({key: value});
            assert!(
                !crate::secret_input::contains_secret_input(&args),
                "ordinary key refused"
            );
            assert_eq!(shown(&args).text, format!("{key}: [withheld]"));
        }
        assert!(crate::secret_input::contains_secret_input(
            &json!({"credential_handle": "x"})
        ));
    }

    /// Catches a label that is cut after "on this computer" was added to it: the person would then
    /// believe that the choice counts everywhere.
    #[test]
    fn a_long_label_keeps_the_words_that_say_where_the_choice_counts() {
        use crate::manifest::{ActionWords, TargetKind};
        use crate::storage::target_rules::{Declaration, LocalRuleHolder, Reach, RuleOffer};

        let declaration = Declaration {
            targets: Some(Vec::new()),
            words: Some(ActionWords {
                to: format!("open {} at", "pages ".repeat(20)),
                does: "opens pages".into(),
            }),
            ..Default::default()
        };
        let host = crate::targets::Target {
            kind: TargetKind::WebHost,
            value: format!("{}.{}.example.com", "a".repeat(60), "b".repeat(60)),
        };
        let mut offer = RuleOffer::once(LocalRuleHolder::new(Some("agent")), &declaration)
            .local_card("direct", "pages", "open", std::iter::once(&host));
        offer.choices.insert(
            crate::storage::target_rules::ALWAYS_ACTION.into(),
            Vec::new(),
        );
        let labels = |offer: &RuleOffer| -> Vec<String> {
            standing_rule_options(offer, &"Cedar ".repeat(30), "open pages")
                .iter()
                .map(|option| option["label"].as_str().unwrap().to_owned())
                .collect()
        };
        let before = labels(&offer);
        offer.reach = Some(Reach::default());
        let after = labels(&offer);
        assert_eq!((before.len(), after.len()), (3, 3));
        for label in &before {
            assert!(!label.contains("on this computer"), "{label}");
        }
        for label in &after {
            assert!(label.ends_with(" on this computer"), "{label}");
            assert!(label.chars().count() <= 200, "{label}");
        }
        assert!(after[1].contains("and its subdomains"), "{}", after[1]);
    }
}
