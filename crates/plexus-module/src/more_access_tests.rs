//! The whole way from a refused call to a new sign-in, through the real MCP
//! transport, tool route, vault reconciliation and store. The stand-ins for
//! Approvals and the vault answer with the bytes that those programs recorded.
//!
//! The samples in `tests/fixtures/plugin-more-access-v1` come from these runs.
//! Set `PLEXUS_REGENERATE_MORE_ACCESS_FIXTURES=1` to write them again.

use super::*;
use crate::call_mode_tests::{bind_route, call_request};
use crate::catalog_consumer::activation::vault::Reconcile;
use crate::test_http::FixedRequestServer;
use plexus_core::consent_card::sign_in::{
    ASKED_BY_CAPABILITY, CAPABILITY, HOSTED_CAPABILITY, NOTICES_CAPABILITY,
};
use plexus_core::consent_card::{
    ElicitationRoute, CONSENT_GET, CONSENT_REQUEST, CONSENT_WITHDRAW, GET_BY_KEY_CAPABILITY,
};
use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer};
use plexus_core::mcp_remote::McpRemoteTransport;
use plexus_core::storage::access_requests::DECLINED_FOR_MS;
use plexus_core::storage::catalog_plugins::{
    InstallPicks, PluginCapability, PluginPackageAccess, ReviewedPlugin,
};
use plexus_core::storage::{now_ms, plexus_store_descriptor};
use plexus_core::test_scratch::Scratch;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

/// The tools that a service leaves out of its list.
#[path = "more_access_hidden_tests.rs"]
mod hidden;

/// Plugins that declare the permissions they need, at Google and Slack.
#[path = "more_access_declared_tests.rs"]
mod declared;

const PACKAGE: &str = "@cortexkit/plugin-cloudflare";
const CONNECTION: &str = "plugin-cortexkit__cloudflare";
const SIGN_IN: &str = "oauth:mcp:mcp.example.test";
const RESOURCE: &str = "https://mcp.example.test/team/mcp";
const CEDAR: &str = "agent-cedar";
const BIRCH: &str = "agent-birch";
const EXECUTE: &str = "cloudflare_execute";
const SEARCH: &str = "cloudflare_search";
const EVERYDAY: &str = "card-check-setting/v1";
const TARGET_ID: &str = "card-target-id/v1";
/// All that the newest Approvals and Agent Coordination declare.
const DECLARED: &[&str] = &[
    CAPABILITY,
    HOSTED_CAPABILITY,
    ASKED_BY_CAPABILITY,
    EVERYDAY,
    TARGET_ID,
    NOTICES_CAPABILITY,
    GET_BY_KEY_CAPABILITY,
];

fn fixtures(folder: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder)
}

fn sample(folder: &str, file: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixtures(folder).join(file)).unwrap()).unwrap()
}

fn set(scopes: &[&str]) -> BTreeSet<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

/// A recorded `credential.list_scoped` result inside the reply envelope, with
/// the `read` permission Service Connections holds beside the recorded `list`.
fn listing(case: &str, when: &str) -> Value {
    let mut result = sample("mcp-more-access-v1", "cases.json")["cases"][case][when]
        ["credential.list_scoped"]
        .clone();
    result["grant_tuples"] = json!([
        {"operation":"list","selector_kind":"category","selector":"connector"},
        {"operation":"read","selector_kind":"category","selector":"connector"},
    ]);
    json!({"result": result})
}

struct Vault(Mutex<Value>, Mutex<Option<SlowAnswer>>);

/// Makes the vault's next answer wait: it says when it was asked, and answers
/// when the test lets it.
struct SlowAnswer {
    asked: std::sync::mpsc::Sender<()>,
    answer: std::sync::mpsc::Receiver<()>,
}

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        let slow = self.1.lock().unwrap().take();
        if let Some(slow) = slow {
            slow.asked.send(()).unwrap();
            let _ = slow.answer.recv_timeout(crate::bounded::HANG_GUARD);
        }
        Ok(self.0.lock().unwrap().clone())
    }
}

/// Approvals' rules for a filing with `sign_in`, from its contract. A test
/// checks them against every refusal that Approvals recorded.
fn filing_refusal(filing: &Value) -> Option<String> {
    let sign_in = &filing["sign_in"];
    if let Some(asked_by) = filing.get("asked_by") {
        if sign_in.is_null() {
            return Some("asked_by is only for a card with sign_in".into());
        }
        let members = asked_by.as_object().map_or(0, |object| object.len());
        let Some(agent) = asked_by["agent_id"].as_str().filter(|_| members == 1) else {
            return Some("asked_by must be an object with exactly agent_id, a string".into());
        };
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"_-".contains(&byte);
        if !(1..=128).contains(&agent.len()) || !agent.bytes().all(allowed) {
            return Some("asked_by.agent_id must be 1 to 128 letters, digits, _ or -".into());
        }
    }
    if filing["kind"] != "consent" {
        return Some("sign_in requires consent kind".into());
    }
    if !filing["scope"].is_object() && !filing["args_digest"].is_string() {
        return Some("provide args_digest or scope".into());
    }
    let options = filing["options"].as_array().unwrap();
    let member = [
        "card_picks",
        "picks_digest",
        "transient_preview",
        "preview_digest",
        "everyday",
        "require_presence",
        "applies_to",
    ]
    .into_iter()
    .find(|member| filing.get(member).is_some())
    .or_else(|| {
        options
            .iter()
            .any(|option| option.get("require_presence").is_some())
            .then_some("options[].require_presence")
    });
    if let Some(member) = member {
        return Some(format!("sign_in cannot be combined with {member}"));
    }
    if options.iter().any(|option| option["effect"] != "decline") {
        return Some("sign_in requires every options[].effect to be decline".into());
    }
    let text = |member: &str| sign_in[member].as_str().unwrap_or_default();
    // The vault knows where a sign-in at Google or Slack lives.
    let hosted = ["google-workspace", "slack"].contains(&text("provider"));
    if hosted && sign_in.get("resource").is_some() {
        return Some("sign_in.resource is only for provider mcp".into());
    }
    let (members, refusal): (&[&str], _) = if hosted {
        (
            &["id", "label", "provider", "scopes"],
            "sign_in must be an object with exactly label, provider, id and scopes, plus resource for mcp",
        )
    } else {
        (
            &["id", "label", "provider", "resource", "scopes"],
            "sign_in must be an object with exactly label, provider, id, resource and scopes",
        )
    };
    if !sign_in
        .as_object()
        .is_some_and(|object| object.keys().eq(members))
    {
        return Some(refusal.into());
    }
    let label = text("label");
    if label.trim().is_empty() || label.chars().count() > 64 || label.contains(char::is_control) {
        return Some(
            "sign_in.label must be 1 to 64 characters, nonblank and without control characters"
                .into(),
        );
    }
    if !hosted && text("provider") != "mcp" {
        return Some("sign_in.provider must be mcp".into());
    }
    let id = text("id");
    let own = format!("oauth:{}", text("provider"));
    let label = id.strip_prefix(&own);
    let form = if hosted {
        label.is_some_and(|rest| rest.is_empty() || (rest.starts_with(':') && rest.len() > 1))
    } else {
        id.starts_with("oauth:mcp:")
    };
    if !form || id.len() > 200 || !id.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Some(if hosted {
            format!("sign_in.id must be {own} or {own}:<label> with a nonempty label, at most 200 printable ASCII characters without space")
        } else {
            "sign_in.id must start with oauth:mcp: and be at most 200 printable ASCII characters without space".into()
        });
    }
    let resource = if hosted { RESOURCE } else { text("resource") };
    let host = resource
        .strip_prefix("https://")
        .map(|rest| rest.split(['/', '?']).next().unwrap_or_default());
    if host.is_none_or(|host| host.is_empty() || host.contains('@'))
        || resource.len() > 2048
        || resource.contains(['#', '\\'])
        || !resource.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Some("sign_in.resource must be an absolute https URL with a host, at most 2048 printable ASCII characters, without user info or fragment".into());
    }
    let scopes: Option<Vec<&str>> = sign_in["scopes"]
        .as_array()
        .and_then(|scopes| scopes.iter().map(Value::as_str).collect());
    let most = if hosted { 64 } else { 512 };
    let Some(scopes) = scopes.filter(|scopes| (1..=most).contains(&scopes.len())) else {
        return Some(format!(
            "sign_in.scopes must be an array of 1 to {most} strings"
        ));
    };
    let token = |scope: &&str| {
        (1..=256).contains(&scope.len())
            && scope
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\'))
    };
    if !scopes.iter().all(token) {
        return Some(
            "sign_in.scopes entries must be 1 to 256 characters of RFC 6749's scope-token".into(),
        );
    }
    if scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len() {
        return Some("sign_in.scopes entries must be different".into());
    }
    (scopes.iter().map(|scope| scope.len()).sum::<usize>() > 16_384)
        .then(|| "sign_in.scopes must be at most 16384 bytes together".into())
}

#[derive(Default)]
struct Desk {
    capabilities: BTreeSet<&'static str>,
    away: bool,
    /// Take the next filing, but let its answer get lost.
    loses_answer: bool,
    cards: Vec<Value>,
    calls: Vec<(String, Value)>,
}

/// A stand-in for Approvals, and for what Agent Coordination declares. A card
/// it holds has the members of the card in Approvals' own recorded sample,
/// overwritten by what was filed.
#[derive(Default)]
struct Approvals(Mutex<Desk>);

impl Approvals {
    fn declare(&self, capabilities: &[&'static str]) {
        self.0.lock().unwrap().capabilities = capabilities.iter().copied().collect();
    }

    fn away(&self, away: bool) {
        self.0.lock().unwrap().away = away;
    }

    fn lose_the_next_answer(&self) {
        self.0.lock().unwrap().loses_answer = true;
    }

    fn answer(&self, card: usize, choice: &str) {
        let recorded = sample(
            "consent-sign-in-v1",
            if choice == "not_now" {
                "answered-not-now.json"
            } else {
                "answered-dont-ask.json"
            },
        );
        let recorded = &recorded["requester_get"]["reply"]["result"];
        assert_eq!(recorded["answered_choice_id"], choice);
        let card = &mut self.0.lock().unwrap().cards[card];
        assert_eq!(card["state"], "pending");
        for member in [
            "state",
            "answered_choice_id",
            "answered_at_ms",
            "answered_device",
        ] {
            card[member] = recorded[member].clone();
        }
    }

    fn forget(&self) {
        self.0.lock().unwrap().cards.clear();
    }

    fn cards(&self) -> Vec<Value> {
        self.0.lock().unwrap().cards.clone()
    }

    fn states(&self) -> Vec<String> {
        let cards = self.cards();
        cards
            .iter()
            .map(|card| card["state"].as_str().unwrap().to_owned())
            .collect()
    }

    /// The parameters of every call of `operation` so far.
    fn calls(&self, operation: &str) -> Vec<Value> {
        let desk = self.0.lock().unwrap();
        desk.calls
            .iter()
            .filter(|(name, _)| name == operation)
            .map(|(_, params)| params.clone())
            .collect()
    }
}

fn refuse(code: &str, message: &str) -> Result<Value, ElicitationCallError> {
    Err(ElicitationCallError::Refused {
        code: code.into(),
        message: message.into(),
    })
}

impl ElicitationRoute for Approvals {
    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        _: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        panic!("{operation} must come from Service Connections' own route");
    }

    fn module_provides(&self, module_id: &str, capability: &str) -> bool {
        let desk = self.0.lock().unwrap();
        let module = if capability == NOTICES_CAPABILITY {
            "prefrontal"
        } else {
            "cingulate"
        };
        module_id == module && !desk.away && desk.capabilities.contains(capability)
    }

    fn call_unscoped(
        &self,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        let mut desk = self.0.lock().unwrap();
        if desk.away {
            return Err(ElicitationCallError::NotSent);
        }
        desk.calls.push((operation.into(), params.clone()));
        if operation == CONSENT_REQUEST {
            let needed = if params["sign_in"]["provider"] == "mcp" {
                CAPABILITY
            } else {
                HOSTED_CAPABILITY
            };
            assert!(desk.capabilities.contains(needed), "{needed}");
            assert_eq!(
                params.get("asked_by").is_some(),
                desk.capabilities.contains(ASKED_BY_CAPABILITY)
            );
            if let Some(message) = filing_refusal(&params) {
                return refuse("elicitation_invalid_request", &message);
            }
            let same = |card: &&mut Value| {
                card["state"] == "pending"
                    && [
                        "dedup_key",
                        "options",
                        "target",
                        "scope",
                        "urgency",
                        "default",
                    ]
                    .iter()
                    .all(|member| card[*member] == params[*member])
            };
            if let Some(card) = desk.cards.iter_mut().find(same) {
                for member in ["title", "prompt", "facts", "sign_in", "asked_by"] {
                    card[member] = params[member].clone();
                }
                return Ok(json!({"elicitation_id": card["elicitation_id"]}));
            }
            if let Some(old) = desk
                .cards
                .iter_mut()
                .find(|card| card["state"] == "pending" && card["dedup_key"] == params["dedup_key"])
            {
                old["state"] = json!("withdrawn");
            }
            let mut card = sample("consent-sign-in-v1", "filed.json")["requester_get"]["reply"]
                ["result"]
                .clone();
            for (member, value) in params.as_object().unwrap() {
                card[member] = value.clone();
            }
            let id = format!("el_{}", desk.cards.len() + 1);
            card["elicitation_id"] = json!(id);
            card["created_at_ms"] = json!(plexus_core::now_ms());
            desk.cards.push(card);
            if std::mem::take(&mut desk.loses_answer) {
                return Err(ElicitationCallError::OutcomeUnknown);
            }
            return Ok(json!({"elicitation_id": id}));
        }
        if let Some(key) = params.get("dedup_key") {
            assert_eq!(operation, CONSENT_GET);
            let mut newest_first = desk.cards.iter().rev();
            return match newest_first.find(|card| card["dedup_key"] == *key) {
                Some(card) => Ok(card.clone()),
                None => refuse("elicitation_not_owner", "not the requester of this card"),
            };
        }
        let id = params["elicitation_id"].clone();
        let Some(card) = desk
            .cards
            .iter_mut()
            .find(|card| card["elicitation_id"] == id)
        else {
            return refuse("elicitation_not_owner", "not the requester of this card");
        };
        if operation == CONSENT_WITHDRAW && card["state"] == "pending" {
            card["state"] = json!("withdrawn");
            if let Some(reason) = params.get("reason") {
                assert_eq!(*reason, "access_added");
                card["withdrawn_reason"] = reason.clone();
            }
        } else {
            assert!([CONSENT_GET, CONSENT_WITHDRAW].contains(&operation));
        }
        Ok(card.clone())
    }
}

/// The service's part: which permissions its sign-in has, and which a tool
/// needs. One that hides tools also has a list, which changes with the sign-in.
#[derive(Default)]
struct Service {
    listed: BTreeSet<String>,
    /// Refuse the next readings of the list.
    list_fails: bool,
    /// Where the answer to the next reading of the list goes, instead of out.
    holds_list: Option<std::sync::mpsc::Sender<HeldAnswer>>,
    list_reads: usize,
    /// The names of the tools that were really called.
    called: Vec<String>,
    granted: BTreeSet<String>,
    needs: BTreeMap<String, BTreeSet<String>>,
    /// Refuse in the tool's result instead of with a status.
    in_result: bool,
    /// Refuse although nothing is missing.
    role: bool,
    /// The `WWW-Authenticate` value of a refusal, instead of one that names
    /// what the tool needs and what is granted.
    challenge: Option<String>,
}

/// An answer that the service has ready and doesn't send yet.
struct HeldAnswer {
    socket: std::net::TcpStream,
    answer: String,
}

impl HeldAnswer {
    fn send(mut self) {
        self.socket.write_all(self.answer.as_bytes()).unwrap();
    }
}

impl Service {
    fn reply(&mut self, rpc: &Value) -> (u16, String, Value) {
        let result = |result: Value| json!({"jsonrpc":"2.0","id":rpc["id"],"result":result});
        let text = |text: &str| json!([{"type":"text","text":text}]);
        match rpc["method"].as_str().unwrap() {
            "server/discover" => (400, String::new(), json!({})),
            "initialize" => (200, String::new(), result(json!({}))),
            "notifications/initialized" => (202, String::new(), json!({})),
            "tools/list" => {
                self.list_reads += 1;
                if self.list_fails {
                    return (
                        500,
                        String::new(),
                        json!({"error":"private vendor wording"}),
                    );
                }
                let tools: Vec<_> = self.listed.iter().map(|name| json!({
                    "name": name, "description": "private vendor wording",
                    "inputSchema": {"type":"object","properties":{}},
                    "annotations": {"readOnlyHint": name.starts_with("search") || name.starts_with("get")},
                })).collect();
                (200, String::new(), result(json!({"tools":tools})))
            }
            "tools/call" => {
                let name = rpc["params"]["name"].as_str().unwrap();
                self.called.push(name.to_owned());
                let nothing = BTreeSet::new();
                let needs = self.needs.get(name).unwrap_or(&nothing);
                if needs.is_subset(&self.granted) && !self.role {
                    return (200, String::new(), result(json!({"content":text("done")})));
                }
                let named: Vec<String> = needs.union(&self.granted).cloned().collect();
                let challenge = self.challenge.clone().unwrap_or_else(|| format!(
                    r#"Bearer realm="mcp", error="insufficient_scope", scope="{}", error_description="private vendor wording""#,
                    named.join(" ")
                ));
                if self.in_result {
                    return (
                        200,
                        String::new(),
                        result(
                            json!({"isError":true,"content":text("private vendor wording"),
                            "_meta":{"mcp/www_authenticate":[challenge]}}),
                        ),
                    );
                }
                (
                    403,
                    format!("WWW-Authenticate: {challenge}\r\n"),
                    json!({"error":"private vendor wording"}),
                )
            }
            other => panic!("unexpected method {other}"),
        }
    }
}

struct Rig {
    connection: &'static str,
    _scratch: Scratch,
    path: String,
    endpoint: String,
    _server: FixedRequestServer,
    service: Arc<Mutex<Service>>,
    approvals: Arc<Approvals>,
    vault: Arc<Vault>,
    state: Arc<ModuleState>,
    follow: Follow,
    published: Mutex<Vec<(AccessNotice, Value)>>,
}

fn module(
    path: &str,
    endpoint: &str,
    approvals: &Arc<Approvals>,
    vault: &Arc<Vault>,
) -> Arc<ModuleState> {
    let store =
        Arc::new(plexus_core::test_scratch::open_store(&plexus_store_descriptor(path)).unwrap());
    let mut runtime = ModuleRuntime::with_stub_credentials_and_mcp_transport(
        store,
        Arc::new(StubCredentialSource::with_default_success(
            b"access-token".to_vec(),
        )),
        Arc::new(McpRemoteTransport::default()),
        Some(endpoint.into()),
    );
    runtime.vault_peer = Some(vault.clone());
    let names = BTreeMap::from([
        (CEDAR.to_owned(), "Cedar".to_owned()),
        (BIRCH.to_owned(), "Birch".to_owned()),
    ]);
    let cards = ConsentCards::new(approvals.clone()).with_fleet_labels(move |_| names.clone());
    runtime.engine = runtime.engine.with_consent_cards(Arc::new(cards));
    Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime,
    })
}

fn install(store: &PlexusStore, profile: Option<&str>) {
    let auth = match profile {
        Some(profile) => json!({"mode":"oauth","oauth":{"profile_id":profile}}),
        None => json!({"mode":"none"}),
    };
    let bindings = if profile.is_some() {
        json!([{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}])
    } else {
        json!([])
    };
    let action = |name: &str| json!({"name":name,"risk":"read","input_schema":{"type":"object","properties":{}}});
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":"cortexkit__cloudflare", "name":"Cloudflare",
        "description":"Plugin fixture", "tier":"S2", "reuse_path":"mcp_direct",
        "reuse_rationale":"Local fixture", "transport":{"kind":"mcp_remote","url":RESOURCE},
        "auth":auth, "credential_bindings":bindings,
        "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
        "actions_baseline":[action("execute"), action("search")],
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    }))
    .unwrap();
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: "plugin:cortexkit.cloudflare/v1".into(),
            title: "Cloudflare".into(),
            summary: "Manages what runs at Cloudflare.".into(),
            guide: "Work with Cloudflare.".into(),
        },
        tool_names: [EXECUTE, SEARCH].map(String::from).into(),
        picks: Some(InstallPicks {
            review_id: "review".into(),
            agent_ids: [CEDAR, BIRCH].map(String::from).into(),
        }),
    };
    let plugin = ReviewedPlugin {
        package: PACKAGE.into(),
        version: "1.0.0".into(),
        manifest_sha256: "cloudflare:1.0.0".into(),
        archive_sha256: "archive".into(),
        key_provider: None,
        scopes: Default::default(),
        manifest,
    };
    let applied = store
        .apply_catalog_plugins_with_access(
            "install",
            &[plugin],
            &Default::default(),
            &BTreeMap::from([(PACKAGE.to_owned(), access)]),
        )
        .unwrap();
    assert_eq!(applied.changed_connections, [CONNECTION]);
}

impl Rig {
    /// An installed plugin whose sign-in has what the recorded case began with.
    fn new(case: &str) -> Self {
        let rig = Self::without_plugin(listing(case, "listings_before"));
        install(rig.state.store(), Some("mcp"));
        rig.list();
        rig
    }

    fn without_plugin(listing: Value) -> Self {
        let service = Arc::new(Mutex::new(Service::default()));
        let answering = service.clone();
        let (endpoint, server) = FixedRequestServer::start_writing(
            usize::MAX,
            "more-access",
            crate::bounded::HANG_GUARD,
            move |_, request, socket| {
                let rpc: Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                let mut service = answering.lock().unwrap();
                let (status, headers, body) = service.reply(&rpc);
                let body = body.to_string();
                let answer = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let holds = (rpc["method"] == "tools/list")
                    .then(|| service.holds_list.take())
                    .flatten();
                if let Some(held) = holds {
                    // The copy keeps the connection open after this returns.
                    let socket = socket.try_clone().unwrap();
                    held.send(HeldAnswer { socket, answer }).unwrap();
                } else {
                    let _ = socket.write_all(answer.as_bytes());
                }
            },
        );
        let approvals = Arc::new(Approvals::default());
        approvals.declare(DECLARED);
        let vault = Arc::new(Vault(Mutex::new(Value::Null), Mutex::default()));
        let scratch = Scratch::database("more-access");
        let path = scratch.to_str().unwrap().to_owned();
        let state = module(&path, &endpoint, &approvals, &vault);
        let rig = Self {
            connection: CONNECTION,
            _scratch: scratch,
            path,
            endpoint,
            _server: server,
            service,
            approvals,
            vault,
            state,
            follow: Follow::default(),
            published: Mutex::default(),
        };
        rig.set_vault(listing);
        rig
    }

    fn set_vault(&self, listing: Value) {
        self.service.lock().unwrap().granted = listing["result"]["credentials"][0]["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|scope| scope.as_str().unwrap().to_owned())
            .collect();
        *self.vault.0.lock().unwrap() = listing;
    }

    /// What the vault's notice starts: a complete listing, compared.
    fn list(&self) {
        // A new sign-in reads the service's list on this thread.
        blocking_section(|| {
            Reconcile::default()
                .reconcile(&self.state, Some(&*self.vault))
                .unwrap()
        });
        self.state.runtime.plugin_tools.replace(self.state.store());
    }

    /// The person signs in again, one minute after the last time.
    fn sign_in(&self, scopes: &[&str]) {
        let mut listing = self.vault.0.lock().unwrap().clone();
        let row = &mut listing["result"]["credentials"][0];
        row["scopes"] = json!(scopes);
        row["record_version"] = json!(row["record_version"].as_i64().unwrap() + 1);
        row["signed_in_at_ms"] = json!(row["signed_in_at_ms"].as_i64().unwrap_or(1) + 60_000);
        self.set_vault(listing);
        self.list();
    }

    fn needs(&self, tool: &str, scopes: &[&str]) {
        let mut service = self.service.lock().unwrap();
        service.needs.insert(tool.into(), set(scopes));
    }

    /// Stop this program and start it again on the same store.
    fn restart(&mut self) {
        // The store has one owner at a time, so the old one has to be gone.
        let between = crate::test_support::open_memory_store("more-access-between");
        self.state = Arc::new(ModuleState {
            health: Arc::new(crate::health::HealthState::new()),
            runtime: crate::runtime_for_test(Arc::new(between)),
        });
        self.state = module(&self.path, &self.endpoint, &self.approvals, &self.vault);
        self.follow = Follow::default();
        // As at a real start, before the vault's first listing.
        let connection = vec![self.connection.to_owned()];
        crate::catalog_consumer::activation::refresh_tools(&self.state, connection, false);
        self.list();
    }

    /// One turn of the task that follows the cards. A turn after `later` finds
    /// every retry due.
    async fn pass(&mut self, read: bool, later: i64) -> Option<Duration> {
        let published = &self.published;
        self.follow
            .pass(&self.state, read, now_ms() + later, |notice, body| {
                published
                    .lock()
                    .unwrap()
                    .push((notice, serde_json::from_slice(&body).unwrap()));
                async { Ok(()) }
            })
            .await
    }

    async fn call(&self, agent: &str, tool: &str) -> Value {
        self.call_on(run_of(agent), CallMode::Codemode, tool).await
    }

    async fn call_on(&self, scope: ScopeStamp, mode: CallMode, tool: &str) -> Value {
        let request = json!({"name":tool,"arguments":{}});
        self.request_on(scope, mode, &request).await
    }

    async fn request_on(&self, scope: ScopeStamp, mode: CallMode, request: &Value) -> Value {
        let routes = Arc::new(RouteBindings::new());
        let bind = bind_route(
            &self.state,
            &routes,
            principal("basal"),
            Some(scope),
            Some(mode),
        )
        .await;
        assert_eq!(bind.header.ty, FrameType::Response, "{:?}", bind.body);
        call_request(&self.state, &routes, request).await
    }

    /// The `card` value of a refused call.
    async fn refused(&self, agent: &str, tool: &str) -> String {
        let reply = self.call(agent, tool).await;
        assert_eq!(reply["errorCode"], "needs_more_access", "{reply}");
        reply["structuredContent"]["detail"]["card"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn published(&self) -> Vec<Value> {
        let published = std::mem::take(&mut *self.published.lock().unwrap());
        published.into_iter().map(|(_, body)| body).collect()
    }

    fn overview_row(&self) -> Value {
        let overview = self.state.store().connections_overview(1, false).unwrap();
        serde_json::to_value(overview).unwrap()["connections"][0].clone()
    }
}

/// A code program that this Fonso started.
fn run_of(agent: &str) -> ScopeStamp {
    ScopeStamp::new(
        principal("prefrontal"),
        "fixture-scope",
        1,
        ScopeKind::Ephemeral,
    )
    .with_owner_authorized(true)
    .with_attributes(
        ScopeAttributes::new()
            .with_agent_id(Some(agent.into()))
            .with_delegates(false)
            .with_run_id(Some("fixture-run".into())),
    )
}

/// A flow that acts as this Fonso.
fn flow_of(agent: &str) -> ScopeStamp {
    ScopeStamp::new(principal("basal"), "digest", 1, ScopeKind::Head)
        .with_owner_authorized(true)
        .with_attributes(
            ScopeAttributes::new()
                .with_agent_id(Some(agent.into()))
                .with_flow_id(Some("digest".into())),
        )
}

fn principal(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

/// What a sample can't keep: ids and times that each run draws anew.
fn stable(mut value: Value) -> Value {
    match &mut value {
        Value::Object(members) => {
            for (name, member) in members.iter_mut() {
                *member = match name.as_str() {
                    "request_id" => json!("access-0000000000000000"),
                    "grant_instance" => json!("0000000000000000"),
                    "reservation_id" => json!("reservation-example"),
                    "asked_at_ms" => json!(1_798_045_000_000_i64),
                    "month_starts_again_ms" => json!(1_798_761_600_000_i64),
                    "digest" => json!(format!("sha256:{}", "0".repeat(64))),
                    _ => stable(member.take()),
                };
            }
        }
        Value::Array(items) => {
            for item in items {
                *item = stable(item.take());
            }
        }
        _ => {}
    }
    value
}

/// Compare with the pinned sample, or write it when asked to.
fn pin(file: &str, value: Value) {
    pin_in("plugin-more-access-v1", file, value);
}

fn pin_in(folder: &str, file: &str, value: Value) {
    let folder = fixtures(folder);
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&stable(value)).unwrap()
    );
    if std::env::var("PLEXUS_REGENERATE_MORE_ACCESS_FIXTURES").as_deref() == Ok("1") {
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(file), bytes).unwrap();
        return;
    }
    let pinned = std::fs::read_to_string(folder.join(file)).unwrap();
    assert_eq!(bytes, pinned, "{file}");
}

fn filed(approvals: &Approvals) -> Value {
    let filing = approvals.calls(CONSENT_REQUEST).pop().unwrap();
    json!({"method": CONSENT_REQUEST, "params": filing})
}

fn closed(approvals: &Approvals) -> Value {
    let params = approvals.calls(CONSENT_WITHDRAW).pop().unwrap();
    json!({"method": CONSENT_WITHDRAW, "params": params})
}

/// The stand-in refuses what Approvals refuses, word for word, and takes what
/// it takes.
#[test]
fn the_stand_in_keeps_approvals_recorded_rules() {
    for (set, least) in [
        ("consent-sign-in-v1", 19),
        ("consent-sign-in-v2", 34),
        ("consent-sign-in-asked-by-v1", 9),
    ] {
        let refusals = sample(set, "refusals.json");
        let mut checked = 0;
        for (name, case) in refusals.as_object().unwrap() {
            if case["route"] == "requester" {
                assert_eq!(
                    filing_refusal(&case["params"]).as_deref(),
                    case["reply"]["error"]["message"].as_str(),
                    "{set} {name}"
                );
                checked += 1;
            }
        }
        assert!(checked >= least, "{set}: {checked}");
    }
    for (set, file, filing) in [
        ("consent-sign-in-v1", "change-in-place.json", "first_file"),
        ("consent-sign-in-v1", "change-in-place.json", "second_file"),
        ("consent-sign-in-v2", "change-in-place.json", "first_file"),
        ("consent-sign-in-v2", "change-in-place.json", "second_file"),
        ("consent-sign-in-v2", "slack-labelled.json", "file"),
        ("consent-sign-in-asked-by-v1", "filed.json", "file"),
        (
            "consent-sign-in-asked-by-v1",
            "passed-on.json",
            "first_file",
        ),
    ] {
        let recorded = sample(set, file);
        let params = &recorded[filing]["params"];
        assert!(params["sign_in"].is_object(), "{set} {file} {filing}");
        assert_eq!(filing_refusal(params), None, "{set} {file} {filing}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_card_follows_the_person_from_the_refusal_to_the_access() {
    let mut rig = Rig::new("more_access_saved_without_the_new_scope");
    rig.needs("execute", &["zones:read"]);
    assert_eq!(rig.overview_row()["ask_for_access"], true);

    let refusal = rig.call(CEDAR, EXECUTE).await;
    assert!(!refusal.to_string().contains("private vendor wording"));
    let error = &refusal["structuredContent"];
    assert_eq!(error["code"], "needs_more_access", "{refusal}");
    assert_eq!(error["message"], "Cloudflare needs more access for this: zones:read. The person was asked. You'll be told when it's there; don't repeat the call before that.");
    assert_eq!(error["transmission"], "failed");
    assert_eq!(error["retryable"], false);
    assert_eq!(
        error["detail"],
        json!({"connection_id":CONNECTION,"scopes":["zones:read"],"card":"filed"})
    );
    pin("refusal-filed.json", refusal);
    // The call didn't wait for Approvals.
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 0);
    let connection = rig.state.store().connection(OWNER, CONNECTION).unwrap();
    assert_eq!(connection.unwrap().status, "active");

    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    assert!(card["params"].get("everyday").is_none());
    assert!(card["params"].get("require_presence").is_none());
    assert_eq!(card["params"]["title"], "Cloudflare needs more access");
    assert_eq!(
        card["params"]["target"],
        json!({"kind": "service", "label": "Cloudflare", "id": "@cortexkit/plugin-cloudflare"})
    );
    let requests = rig.state.store().access_requests().unwrap();
    assert_eq!(card["params"]["dedup_key"], format!("access:{CONNECTION}"));
    assert_eq!(
        card["params"]["scope"]["request_id"],
        requests[0].request_id
    );
    assert_eq!(
        card["params"]["sign_in"],
        json!({"label":"Add access…","provider":"mcp","id":SIGN_IN,"resource":RESOURCE,
            "scopes":["account:read","user:read","workers:write","zones:read"]})
    );
    pin("card-filed.json", card);
    assert_eq!(rig.overview_row()["needs_access"]["card_id"], "el_1");
    assert_eq!(rig.pass(true, 0).await, Some(CARD_CHECK));

    // The recorded sign-in without the tick.
    rig.set_vault(listing(
        "more_access_saved_without_the_new_scope",
        "listings_after",
    ));
    rig.list();
    rig.pass(false, 0).await;
    let card = filed(&rig.approvals);
    let prompt = card["params"]["prompt"].as_str().unwrap();
    assert!(
        prompt.starts_with(
            "You signed in at Cloudflare, but this isn't ticked there yet: zones:read."
        ),
        "{prompt}"
    );
    pin("card-signed-in-without.json", card);
    assert_eq!(rig.approvals.states(), ["pending"], "the same card");
    assert_eq!(rig.published(), [] as [Value; 0]);

    // Birch meets the same refusal and one more, so Cedar is through first.
    rig.needs("search", &["zones:read", "dns:read"]);
    assert_eq!(rig.refused(BIRCH, SEARCH).await, "filed");
    rig.pass(false, 0).await;
    pin("card-extended.json", filed(&rig.approvals));
    rig.sign_in(&["account:read", "user:read", "workers:write", "zones:read"]);
    rig.pass(false, 0).await;
    let first = rig.published();
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0]["agent_id"], CEDAR);
    assert_eq!(first[0]["permissions"], json!(["zones:read"]));
    assert_eq!(first[0]["cause"], "access_added");
    assert_eq!(first[0]["state"], "granted");
    pin("event-access-added.json", event(&first[0]));
    assert_eq!(rig.approvals.states(), ["pending"], "Birch still waits");

    rig.sign_in(&[
        "account:read",
        "dns:read",
        "user:read",
        "workers:write",
        "zones:read",
    ]);
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    pin("card-closed-access-added.json", closed(&rig.approvals));
    let told = rig.published();
    let told = told.last().unwrap();
    assert_eq!(told["agent_id"], BIRCH);
    assert_eq!(told["permissions"], json!(["dns:read", "zones:read"]));
    assert_ne!(told["request_id"], first[0]["request_id"]);
    assert_eq!(rig.overview_row().get("needs_access"), None);
    let done = rig.call(CEDAR, EXECUTE).await;
    assert_eq!(done["isError"], false, "{done}");
    assert_eq!(rig.pass(true, 0).await, None, "nothing is left to do");
    assert_eq!(rig.approvals.calls(CONSENT_WITHDRAW).len(), 1);
    assert_eq!(rig.published(), [] as [Value; 0]);
}

fn event(body: &Value) -> Value {
    let headers: BTreeMap<_, _> =
        crate::bus::plugin_access_headers(body["agent_id"].as_str().unwrap(), PACKAGE)
            .unwrap()
            .into();
    json!({"event": plexus_core::event_key::PLUGIN_ACCESS_CHANGED, "version": 1,
        "headers": headers, "body": body})
}

/// Each step of the same way, with this program started anew before every one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_between_any_two_steps_loses_and_repeats_nothing() {
    let mut rig = Rig::new("more_access_saved_without_the_new_scope");
    rig.needs("execute", &["zones:read"]);
    assert_eq!(rig.refused(CEDAR, EXECUTE).await, "filed");
    rig.restart();
    rig.pass(true, 0).await;
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1);
    rig.sign_in(&["account:read", "user:read", "workers:write"]);
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 2);
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 2);

    // The sign-in with the tick arrives while Approvals is away.
    rig.approvals.away(true);
    rig.sign_in(&["account:read", "user:read", "workers:write", "zones:read"]);
    assert!(rig.pass(true, 0).await.is_some());
    rig.restart();
    rig.approvals.away(false);
    rig.pass(true, 0).await;
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.approvals.calls(CONSENT_WITHDRAW).len(), 1);
    assert_eq!(rig.published().len(), 1);
}

/// Approvals has the card, but its answer never came here, and the person
/// answered while this program was away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_on_a_card_whose_filing_reply_was_lost_counts() {
    for (choice, card) in [("dont_ask", "off"), ("not_now", "declined")] {
        let mut rig = Rig::new("more_access_added");
        rig.needs("execute", &["workers:write"]);
        rig.refused(CEDAR, EXECUTE).await;
        rig.approvals.lose_the_next_answer();
        rig.pass(false, 0).await;
        assert_eq!(rig.approvals.states(), ["pending"], "{choice}");
        assert_eq!(rig.overview_row().get("needs_access"), None, "{choice}");

        rig.approvals.answer(0, choice);
        rig.restart();
        rig.pass(false, 0).await;
        assert_eq!(
            rig.approvals.states(),
            ["answered"],
            "{choice}: no new card"
        );
        assert_eq!(rig.published()[0]["cause"], "access_declined", "{choice}");
        assert_eq!(rig.refused(CEDAR, EXECUTE).await, card);
        rig.pass(true, 0).await;
        assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1, "{choice}");
    }
}

/// The open card is found again and changed in place, not filed a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_card_whose_filing_reply_was_lost_is_followed() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.needs("search", &["dns:read"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.approvals.lose_the_next_answer();
    rig.pass(false, 0).await;
    rig.refused(BIRCH, SEARCH).await;
    rig.pass(false, 600_000).await;
    assert_eq!(rig.approvals.states(), ["pending"]);
    let scopes = &rig.approvals.cards()[0]["sign_in"]["scopes"];
    assert!(scopes.to_string().contains("dns:read"), "{scopes}");
    assert_eq!(rig.overview_row()["needs_access"]["card_id"], "el_1");
}

/// Version 0.1.0 filed cards under the same key, without the request's id in the scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_card_of_the_first_release_is_followed_and_then_replaced() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.needs("search", &["dns:read"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.pass(false, 0).await;
    {
        let mut desk = rig.approvals.0.lock().unwrap();
        let scope = desk.cards[0]["scope"].as_object_mut().unwrap();
        scope.remove("request_id").unwrap();
    }

    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states(), ["pending"], "it isn't filed again");
    rig.refused(BIRCH, SEARCH).await;
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn", "pending"]);
    let request = rig.state.store().access_requests().unwrap().remove(0);
    assert_eq!(request.card_id.as_deref(), Some("el_2"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_lost_from_the_store_leaves_only_one_open_sign_in_card() {
    for answered in [false, true] {
        let mut rig = Rig::new("more_access_added");
        rig.needs("execute", &["workers:write"]);
        rig.refused(CEDAR, EXECUTE).await;
        rig.pass(false, 0).await;
        let first = rig.state.store().access_requests().unwrap().remove(0);
        if answered {
            rig.approvals.answer(0, "dont_ask");
        }

        // The restored store predates the request; Approvals kept its card.
        let db = rusqlite::Connection::open(rig._scratch.path()).unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=ON; DELETE FROM access_requests; DELETE FROM access_card_closings;",
        )
        .unwrap();
        rig.restart();
        rig.refused(BIRCH, EXECUTE).await;
        rig.pass(false, 0).await;

        let second = rig.state.store().access_requests().unwrap().remove(0);
        let old = if answered { "answered" } else { "withdrawn" };
        assert_eq!(rig.approvals.states(), [old, "pending"]);
        assert_ne!(first.request_id, second.request_id);
        assert_eq!(second.card_id.as_deref(), Some("el_2"));
        assert_eq!(rig.overview_row()["ask_for_access"], true);
    }
}

/// The last Fonso that asked loses the plugin while nobody here knows the
/// card's id. The person must not be left with a card for nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_whose_filing_reply_was_lost_is_closed_with_its_request() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.approvals.lose_the_next_answer();
    rig.pass(false, 0).await;
    rig.state
        .store()
        .revoke_catalog_plugin_access(CEDAR, PACKAGE, "reserved:prefrontal")
        .unwrap();
    assert!(rig.state.store().access_requests().unwrap().is_empty());

    rig.approvals.away(true);
    assert!(rig.pass(false, 0).await.is_some(), "still to be looked for");
    rig.approvals.away(false);
    rig.restart();
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.pass(true, 0).await, None, "nothing is left to do");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_now_and_dont_ask_again_keep_new_cards_away() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.needs("search", &["dns:read"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.pass(false, 0).await;
    rig.approvals.answer(0, "not_now");
    rig.pass(true, 0).await;
    let told = rig.published();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0]["cause"], "access_declined");
    pin("event-access-declined.json", event(&told[0]));
    assert_eq!(rig.overview_row().get("needs_access"), None);
    let declined = rig.call(BIRCH, EXECUTE).await;
    assert_eq!(
        declined["structuredContent"]["detail"]["card"], "declined",
        "{declined}"
    );
    pin("refusal-declined.json", declined);
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states(), ["answered"], "no new card");

    // Something else may be asked for, and the person ends that for good.
    rig.restart();
    assert_eq!(rig.refused(BIRCH, SEARCH).await, "filed");
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["answered", "pending"]);
    rig.approvals.answer(1, "dont_ask");
    rig.restart();
    rig.pass(true, 0).await;
    assert_eq!(rig.published()[0]["cause"], "access_declined");
    assert_eq!(rig.overview_row()["ask_for_access"], false);
    let off = rig.call(BIRCH, SEARCH).await;
    assert_eq!(off["structuredContent"]["detail"]["card"], "off", "{off}");
    pin("refusal-off.json", off);
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states().len(), 2);

    let store = rig.state.store();
    assert!(store
        .set_ask_for_access(CONNECTION, true, now_ms())
        .unwrap());
    assert_eq!(rig.refused(BIRCH, SEARCH).await, "filed");
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["answered", "answered", "pending"]);
}

/// Catches an answer that nobody reads for a day after the clock was a day ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_card_is_read_after_a_clock_that_was_ahead() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.pass(false, 86_400_000).await;
    rig.approvals.answer(0, "not_now");
    rig.pass(false, 0).await;
    assert_eq!(rig.state.store().access_requests().unwrap(), []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_now_ends_after_a_day() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.pass(false, 0).await;
    rig.approvals.answer(0, "not_now");
    rig.pass(true, -DECLINED_FOR_MS - 1_000).await;
    assert_eq!(rig.refused(CEDAR, EXECUTE).await, "filed");
}

/// Two Fonsos that miss two permissions make one card, also when the first
/// filing hasn't gone out yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_fonsos_and_two_permissions_share_one_card() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.needs("search", &["dns:read"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.refused(BIRCH, SEARCH).await;
    rig.pass(false, 0).await;
    let filing = filed(&rig.approvals);
    assert_eq!(
        filing["params"]["facts"][0]["value"],
        "dns:read\nworkers:write"
    );
    assert!(filing["params"]["prompt"]
        .as_str()
        .unwrap()
        .starts_with("Cedar wants to use “Execute” in Cloudflare. "));
    assert_eq!(filing["params"]["asked_by"], json!({"agent_id": CEDAR}));
    assert_eq!(
        filing["params"]["facts"][3],
        json!({"label": "Also waiting", "value": "Birch"})
    );
    assert_eq!(rig.approvals.calls(CONSENT_REQUEST).len(), 1);
    // Only one of the two was ticked: the card stays and names the other
    // permission and the Fonso who waits for it.
    rig.sign_in(&["account:read", "user:read", "workers:write"]);
    rig.pass(false, 0).await;
    let filing = filed(&rig.approvals);
    assert_eq!(filing["params"]["facts"][0]["value"], "dns:read");
    let prompt = filing["params"]["prompt"].as_str().unwrap();
    assert!(prompt.contains("yet: dns:read. Birch wants to use “Search” in Cloudflare. "));
    assert_eq!(filing["params"]["asked_by"], json!({"agent_id": BIRCH}));
    assert_eq!(filing["params"]["facts"].as_array().unwrap().len(), 3);
    assert_eq!(rig.approvals.states(), ["pending"]);
    let told = rig.published();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["agent_id"], CEDAR);
}

/// The vault's recorded listings, each for a request that is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_persons_sign_in_moves_an_open_request() {
    let missing_in = |case: &str| match case {
        "more_access_added" | "more_access_on_an_old_record" => "workers:write",
        _ => "zones:read",
    };
    for (case, states, filings) in [
        ("more_access_added", "withdrawn", 1),
        ("more_access_on_an_old_record", "withdrawn", 1),
        ("more_access_saved_without_the_new_scope", "pending", 2),
        ("more_access_lost_an_old_scope", "pending", 1),
        ("refresh_without_scope", "pending", 1),
        ("refresh_naming_scope", "pending", 1),
    ] {
        let mut rig = Rig::new(case);
        rig.needs("execute", &[missing_in(case)]);
        assert_eq!(rig.refused(CEDAR, EXECUTE).await, "filed", "{case}");
        rig.pass(false, 0).await;
        rig.set_vault(listing(case, "listings_after"));
        rig.list();
        rig.pass(true, 0).await;
        assert_eq!(rig.approvals.states(), [states], "{case}");
        assert_eq!(
            rig.approvals.calls(CONSENT_REQUEST).len(),
            filings,
            "{case}"
        );
        assert_eq!(
            rig.published().len(),
            usize::from(states == "withdrawn"),
            "{case}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_or_plugin_that_goes_closes_the_card_without_a_reason() {
    for gone in ["sign-in", "plugin"] {
        let mut rig = Rig::new("more_access_added");
        rig.needs("execute", &["workers:write"]);
        rig.refused(CEDAR, EXECUTE).await;
        rig.pass(false, 0).await;
        if gone == "sign-in" {
            let mut listing = listing("more_access_added", "listings_before");
            listing["result"]["credentials"] = json!([]);
            *rig.vault.0.lock().unwrap() = listing;
            rig.list();
        } else {
            let removed =
                rig.state
                    .store()
                    .apply_catalog_plugins("uninstall", &[], &Default::default());
            assert_eq!(removed.unwrap(), [CONNECTION]);
        }
        rig.pass(false, 0).await;
        let cards = rig.approvals.cards();
        assert_eq!(cards[0]["state"], "withdrawn", "{gone}");
        assert_eq!(cards[0].get("withdrawn_reason"), None, "{gone}");
        assert_eq!(rig.published(), [] as [Value; 0], "{gone}");
        if gone == "plugin" {
            pin("card-closed.json", closed(&rig.approvals));
        }
    }
}

/// Approvals can be away, restart without its cards, or answer first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_card_survives_what_happens_to_approvals() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.refused(CEDAR, EXECUTE).await;
    rig.approvals.away(true);
    assert_eq!(
        rig.pass(false, 0).await,
        Some(Duration::from_millis(30_000))
    );
    rig.approvals.away(false);
    rig.pass(false, 0).await;
    assert_eq!(
        rig.approvals.states(),
        [] as [&str; 0],
        "not before the retry is due"
    );
    rig.pass(false, 31_000).await;
    assert_eq!(rig.approvals.states(), ["pending"]);

    // It forgot the card: the request is filed again, but not at once.
    rig.approvals.forget();
    rig.pass(true, 40_000).await;
    rig.pass(false, 41_000).await;
    assert_eq!(rig.approvals.states(), [] as [&str; 0]);
    rig.pass(false, 102_000).await;
    assert_eq!(rig.approvals.states(), ["pending"]);

    // "Don't ask again" was pressed just before the sign-in arrived.
    rig.approvals.answer(0, "dont_ask");
    rig.sign_in(&["account:read", "user:read", "workers:write"]);
    rig.pass(false, 110_000).await;
    assert_eq!(rig.approvals.states(), ["answered"]);
    assert_eq!(rig.published()[0]["cause"], "access_added");
    assert_eq!(rig.overview_row()["ask_for_access"], false);
}

/// Without the other programs' part everything stays silent, and what they are
/// owed is sent once they are ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_sent_to_a_program_that_doesnt_declare_it() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.approvals.declare(&[NOTICES_CAPABILITY]);
    assert_eq!(rig.refused(CEDAR, EXECUTE).await, "unavailable");
    assert_eq!(rig.pass(true, 0).await, None);
    assert!(rig.approvals.0.lock().unwrap().calls.is_empty());
    assert_eq!(rig.overview_row().get("needs_access"), None);

    rig.approvals.declare(&[CAPABILITY]);
    let refusal = rig.call(CEDAR, EXECUTE).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["detail"]["card"], "filed");
    assert!(
        !error["message"].as_str().unwrap().contains("be told"),
        "{error}"
    );
    rig.pass(false, 0).await;
    rig.sign_in(&["account:read", "user:read", "workers:write"]);
    assert!(rig.pass(false, 0).await.is_some());
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.published(), [] as [Value; 0]);
    rig.approvals.declare(&[CAPABILITY, NOTICES_CAPABILITY]);
    rig.pass(false, 31_000).await;
    assert_eq!(rig.published().len(), 1);
}

/// A row from before the vault recorded grants: everything the service named
/// is shown, and only a sign-in with a time of its own ends the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_row_without_scopes_shows_the_whole_challenge() {
    let mut rig = Rig::new("more_access_on_an_old_record");
    rig.needs("execute", &["user:read", "workers:write"]);
    let refusal = rig.call(CEDAR, EXECUTE).await;
    let detail = &refusal["structuredContent"]["detail"];
    assert_eq!(detail["scopes"], json!(["user:read", "workers:write"]));
    assert_eq!(detail["card"], "filed");
    rig.pass(false, 0).await;
    let mut listing = rig.vault.0.lock().unwrap().clone();
    listing["result"]["credentials"][0]["record_version"] = json!(9);
    *rig.vault.0.lock().unwrap() = listing.clone();
    rig.list();
    rig.pass(true, 0).await;
    assert_eq!(
        rig.approvals.states(),
        ["pending"],
        "a renewal changes nothing"
    );
    listing["result"]["credentials"][0]["signed_in_at_ms"] = json!(5);
    *rig.vault.0.lock().unwrap() = listing;
    rig.list();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
}

/// Catches a card that stays although the person signed in again, because the
/// sign-in before was dated by a clock that was a day ahead. An older list of the
/// vault has an earlier time as well, and must not end the card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_with_an_earlier_time_ends_the_request_and_an_older_list_doesnt() {
    let mut rig = Rig::new("more_access_added");
    let mut older = rig.vault.0.lock().unwrap().clone();
    let mut listing = older.clone();
    let time = &listing["result"]["credentials"][0]["signed_in_at_ms"];
    let time = time.as_i64().unwrap();
    // Without its permissions, a new sign-in would end the card.
    let row = older["result"]["credentials"][0].as_object_mut().unwrap();
    row.remove("scopes");
    listing["result"]["credentials"][0]["signed_in_at_ms"] = json!(time + 86_400_000);
    rig.set_vault(listing.clone());
    rig.needs("execute", &["workers:write"]);
    assert_eq!(rig.refused(CEDAR, EXECUTE).await, "filed");
    rig.pass(false, 0).await;

    for again in [Some(listing.clone()), None] {
        blocking_section(|| sign_ins_listed(&rig.state, &older, || again));
        rig.pass(true, 0).await;
        assert_eq!(rig.approvals.states(), ["pending"]);
    }

    let row = &mut listing["result"]["credentials"][0];
    row["signed_in_at_ms"] = json!(time + 1);
    row["scopes"] = json!(["account:read", "user:read", "workers:write"]);
    rig.set_vault(listing);
    rig.list();
    rig.pass(true, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    assert_eq!(rig.published().len(), 1);
}

/// The refusal in the tool's result counts like the one by status, a flow asks
/// nobody, and a refusal that names nothing new says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_is_not_asked_reads_why() {
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    rig.service.lock().unwrap().in_result = true;
    let refusal = rig.call_on(flow_of(CEDAR), CallMode::Flow, EXECUTE).await;
    let error = &refusal["structuredContent"];
    assert_eq!(error["code"], "needs_more_access", "{refusal}");
    assert_eq!(error["detail"]["card"], "unavailable");
    assert_eq!(error["message"], "Cloudflare needs more access for this: workers:write. Nobody was asked. The person can add it at Cloudflare; don't repeat the call before that.");
    pin("refusal-unavailable.json", refusal);
    assert_eq!(rig.pass(true, 0).await, None);
    assert_eq!(rig.refused(CEDAR, EXECUTE).await, "filed");

    rig.needs("search", &["account:read"]);
    {
        let mut service = rig.service.lock().unwrap();
        service.role = true;
        service.in_result = false;
    }
    let role = rig.call(CEDAR, SEARCH).await;
    assert_eq!(role["errorCode"], "http_403", "{role}");
    let error = &role["structuredContent"];
    assert_eq!(error["transmission"], "failed");
    assert_eq!(error["message"], "Cloudflare refused this although the sign-in has the permissions that it names. The cause is something else there, for example the person's role.");
    pin("refusal-not-a-permission.json", role);
}

/// A kind of sign-in that no card can open: the refusal names what is missing,
/// nobody is asked, and the page has no switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_kinds_of_sign_in_never_get_a_card() {
    let mut row =
        sample("google-workspace-identity-v1", "list-scoped.json")["reply"]["body"].clone();
    row["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["id"] == "oauth:notion");
    row["result"]["credentials"][0]["scopes"] = json!(["openid"]);
    let mut rig = Rig::without_plugin(row);
    rig.approvals
        .declare(&[CAPABILITY, HOSTED_CAPABILITY, NOTICES_CAPABILITY]);
    install(rig.state.store(), Some("notion"));
    rig.list();
    rig.needs("execute", &["openid", "drive"]);
    let refusal = rig.call(CEDAR, EXECUTE).await;
    assert_eq!(
        refusal["structuredContent"]["detail"],
        json!({"connection_id":CONNECTION,"scopes":["drive"],"card":"unavailable"}),
        "{refusal}"
    );
    assert_eq!(rig.pass(true, 0).await, None);
    let overview = rig.overview_row();
    assert_eq!(overview["credential"], "oauth:notion");
    assert_eq!(overview.get("ask_for_access"), None);
    let store = rig.state.store();
    assert!(!store.set_ask_for_access(CONNECTION, false, 1).unwrap());
}

/// The overview rows and the switch, as the desktop app and a phone get them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_apps_see_the_request_and_set_the_switch() {
    const SET: &str = "connections.ask_for_access.set";
    let mut rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    let desktop = crate::connections_app_tests::AppRoute::desktop(&rig.state).await;
    let overview = desktop.call("connections.overview", json!({})).await;
    pin("overview-nothing-open.json", overview.1);
    rig.refused(CEDAR, EXECUTE).await;
    rig.pass(false, 0).await;
    let overview = desktop.call("connections.overview", json!({})).await;
    pin("overview-open-request.json", overview.1);

    let params = json!({"connection_id":CONNECTION,"on":false});
    let (kind, off) = desktop.call(SET, params.clone()).await;
    assert_eq!(kind, FrameType::Response, "{off}");
    assert_eq!(
        off,
        json!({"connection_id":CONNECTION,"ask_for_access":false})
    );
    pin(
        "ask-for-access-set.json",
        json!({"request":{"method":SET,"params":params},"reply":off}),
    );
    rig.pass(false, 0).await;
    assert_eq!(rig.approvals.states(), ["withdrawn"]);
    let overview = desktop.call("connections.overview", json!({})).await;
    pin("overview-switched-off.json", overview.1);

    let on = json!({"connection_id":CONNECTION,"on":true});
    let phone = crate::connections_app_tests::AppRoute::phone(&rig.state, true).await;
    assert_eq!(phone.call(SET, on.clone()).await.0, FrameType::Response);
    assert_eq!(rig.overview_row()["ask_for_access"], true);
    let unproven = crate::connections_app_tests::AppRoute::phone(&rig.state, false).await;
    let (_, refused) = unproven.call(SET, on).await;
    assert_eq!(refused["code"], "caller_not_allowed", "{refused}");
    for (params, code) in [
        (
            json!({"connection_id":"plugin-other","on":true}),
            "unknown_connection",
        ),
        (json!({"connection_id":CONNECTION}), "invalid_request"),
    ] {
        let (_, refused) = desktop.call(SET, params).await;
        assert_eq!(refused["code"], code, "{refused}");
    }
}

/// A long list of permissions, a title and a summary never make a notice too
/// large for the bus.
#[test]
fn a_notice_fits_the_bus_and_names_at_most_twenty_permissions() {
    let notice = |permissions: BTreeSet<String>| AccessNotice {
        request_id: "access-1".into(),
        agent_id: CEDAR.into(),
        package: PACKAGE.into(),
        grant_instance: "instance".into(),
        added: false,
        permissions,
    };
    let short = notice((0..30).map(|n| format!("s{n:02}")).collect());
    let body = notice_body(
        &short,
        [("title", Some("Cloudflare")), ("summary", Some(" "))],
    );
    assert_eq!(body["permissions"].as_array().unwrap().len(), 20);
    assert_eq!(body["title"], "Cloudflare");
    assert_eq!(body.get("summary"), None);
    let long = notice((0..30).map(|n| format!("{n:0256}")).collect());
    let summary = "x".repeat(1_000);
    let body = notice_body(&long, [("title", None), ("summary", Some(&summary))]);
    assert!(body.to_string().len() <= crate::bus::PLUGIN_ACCESS_BODY_LIMIT);
    assert!(body["permissions"].as_array().unwrap().len() > 10);
    assert_eq!(body.get("summary"), None);
}

/// An event that says the card was answered wakes the task, which reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_task_files_follows_and_reports_by_itself() {
    let rig = Rig::new("more_access_added");
    rig.needs("execute", &["workers:write"]);
    let (stop, stopped) = mpsc::channel(1);
    let (send, mut sent) = mpsc::unbounded_channel();
    let task = spawn_with_publisher(rig.state.clone(), stopped, move |_, body| {
        let send = send.clone();
        async move { send.send(body).map_err(|_| "closed") }
    });
    rig.refused(CEDAR, EXECUTE).await;
    let filed = tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while rig.overview_row().get("needs_access").is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    filed.await.expect("the card is filed");
    rig.approvals.answer(0, "not_now");
    rig.state.runtime.access_card_settled.notify_one();
    let body = tokio::time::timeout(crate::bounded::HANG_GUARD, sent.recv())
        .await
        .expect("the answer is reported")
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["cause"], "access_declined");
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

/// The folder's list names every sample with its hash, and nothing else.
#[test]
fn every_sample_is_listed_in_sha256sums() {
    for folder in [
        "consent-sign-in-v1",
        "mcp-more-access-v1",
        "plugin-more-access-v1",
        "plugin-more-access-google-v1",
        "connections-missing-scopes-v1",
    ] {
        let folder = fixtures(folder);
        let mut sums = String::new();
        let mut files: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !["SHA256SUMS", "SOURCE.md"].contains(&name.as_str()))
            .collect();
        files.sort();
        for file in files {
            let hash = plexus_core::jcs::sha256_hex(&std::fs::read(folder.join(&file)).unwrap());
            sums.push_str(&format!("{hash}  {file}\n"));
        }
        let mut pinned: Vec<_> = std::fs::read_to_string(folder.join("SHA256SUMS"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        pinned.sort_by(|a, b| a[66..].cmp(&b[66..]));
        assert_eq!(pinned.join("\n") + "\n", sums, "{}", folder.display());
    }
}
