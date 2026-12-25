use super::*;
use plexus_core::consent_card::{ConsentCards, ElicitationCallError, ElicitationRoute};
use plexus_core::credentials::{CkcredCredentialSource, CkcredRouteError, CkcredRoutePeer};
use plexus_core::email::Recipients;
use plexus_core::scope::CallScope;
use plexus_core::storage::email_rules::{EmailRule, ReviewedAccount};
use plexus_core::storage::target_rules::{
    NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::{AuditActor, CatalogActionInput, GrantInput};
use plexus_core::{AuthorizationRequest, Denial, GovernanceEngine, MockResponse, MockTransport};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};

mod always_allow;
mod google_server;

const OWNER: &str = "direct";
const CONNECTION: &str = "gmail-work";
const SECOND_CONNECTION: &str = "gmail-personal";
const ACTION: &str = "send_message";
const AGENT: &str = "agent-mail";
const CREDENTIAL: &str = "oauth:google-workspace";
const ACCOUNT: &str = "fixture-google-subject";
const ADDRESS: &str = "fixture@example.test";
const UNVERIFIED: &str = "oauth:google-workspace:unverified";
const NOTION: &str = "oauth:notion";
const TO: &str = "zoe@example.com";
const COMPUTER: &str = "0123456789abcdef0123456789abcdef";

struct Vault {
    list_reply: Mutex<Value>,
    lose_verified_email_on_get: AtomicBool,
}

impl Vault {
    fn new() -> Self {
        let recording: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/google-workspace-identity-v1/list-scoped.json"
        ))
        .unwrap();
        assert_eq!(
            recording["request"],
            json!({"method":"credential.list_scoped","params":{}})
        );
        assert_eq!(recording["reply"]["frame"], "Response");
        Self {
            list_reply: Mutex::new(recording["reply"]["body"].clone()),
            lose_verified_email_on_get: false.into(),
        }
    }

    fn edit_row(&self, id: &str, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) {
        let mut reply = self.list_reply.lock().unwrap();
        let row = reply["result"]["credentials"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["id"] == id)
            .unwrap();
        edit(row.as_object_mut().unwrap());
    }

    fn change_account(&self, account_id: &str) {
        self.edit_row(CREDENTIAL, |row| {
            row.insert("account_id".into(), json!(account_id));
        });
    }
}

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        match method {
            "credential.list_scoped" => {
                assert_eq!(params, json!({}));
                Ok(self.list_reply.lock().unwrap().clone())
            }
            "credential.get_scoped" => {
                assert_eq!(params, json!({"credential_id": CREDENTIAL}));
                if self.lose_verified_email_on_get.load(Ordering::Relaxed) {
                    self.edit_row(CREDENTIAL, |row| {
                        row.remove("email");
                    });
                }
                Ok(
                    json!({"result":{"credential_id":CREDENTIAL, "payload":[42], "record_version":1}}),
                )
            }
            _ => panic!("unexpected vault call {method}"),
        }
    }
}

struct Cards {
    transient: bool,
    choice: &'static str,
    filed: Mutex<Vec<Value>>,
    on_await: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    lose_next_preview: AtomicBool,
    /// How many more reads find `option-presence/v1` advertised.
    option_presence_reads: AtomicUsize,
    on_option_presence_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    presence: Mutex<Option<&'static str>>,
}

impl ElicitationRoute for Cards {
    fn module_provides(&self, module: &str, capability: &str) -> bool {
        module == "cingulate"
            && ["card-check-setting/v1", "card-target-id/v1"].contains(&capability)
    }

    fn supports_option_presence(&self) -> bool {
        if let Some(callback) = self.on_option_presence_read.lock().unwrap().take() {
            callback();
        }
        self.option_presence_reads
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }

    fn supports_transient_preview(&self) -> bool {
        self.transient
    }

    fn supports_transient_preview_once(&self) -> bool {
        self.transient
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        method: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        let mut filed = self.filed.lock().unwrap();
        if method == "consent.request" {
            filed.push(params);
            return Ok(json!({"elicitation_id":format!("el_mail_{}", filed.len())}));
        }
        if let Some(callback) = self.on_await.lock().unwrap().take() {
            callback();
        }
        if method == "consent.await" && self.choice == "pending" {
            return Err(ElicitationCallError::NotSent);
        }
        let card = filed.last().unwrap();
        let mut reply = json!({"elicitation_id":params["elicitation_id"],"kind":"consent",
            "state":if self.choice == "pending" { "pending" } else { "answered" },
            "answered_choice_id":self.choice, "args_digest":card["args_digest"], "requester_ref":card["requester_ref"]});
        // The shape Approvals serves after an answer to an option with its own
        // check: top-level members, and no `once` in the options. An answer to
        // any other option carries no `presence`.
        if self.choice == "always_exact" {
            reply["answered_surface"] = json!("operator_app");
            reply["options"] = card["options"].clone();
            for option in reply["options"].as_array_mut().unwrap() {
                option.as_object_mut().unwrap().remove("once");
            }
            if let Some(presence) = *self.presence.lock().unwrap() {
                reply["presence"] = json!(presence);
            }
        }
        if let Some(preview) = card.get("transient_preview") {
            let content = json!({"label": preview["label"], "text": preview["text"]});
            reply["preview_digest"] = json!(plexus_core::jcs::sha256_hex(
                &plexus_core::jcs::canonicalize(&content).unwrap()
            ));
        }
        if method == "consent.await" && self.lose_next_preview.swap(false, Ordering::Relaxed) {
            reply["state"] = json!("withdrawn");
            reply["withdrawn_reason"] = json!("preview_unavailable");
            reply.as_object_mut().unwrap().remove("answered_choice_id");
        }
        Ok(reply)
    }
}

struct Fixture {
    rig: Rig,
    vault: Arc<Vault>,
    transport: Arc<MockTransport>,
    cards: Arc<Cards>,
    scratch: Scratch,
}

fn manifest() -> Value {
    json!({"schema_version":1, "key":"gmail", "name":"Gmail", "description":"Gmail send fixture",
        "tier":"S1", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture", "tools":"from_server",
        "transport":{"kind":"mcp_remote", "url":"https://example.test/mcp"},
        "auth":{"mode":"oauth", "oauth":{"profile_id":"google-workspace"}}, "credential_bindings":[{"key":"Authorization", "prefix":"Bearer ",
            "placement":"header","ref_role":"primary","required":true}],
        "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "actions_baseline":[
            {"name":ACTION,"risk":"write","ask_first":true,"email_send":true,
             "words":{"to":"send email to","does":"sends email"},
             "args_allowed":["to","cc","bcc","subject","body","includeSignature"],"args_fixed":{"includeSignature":false}},
            {"name":"reply","risk":"write","unavailable":"email_route_unverified"},
            {"name":"forward","risk":"write","unavailable":"email_route_unverified"},
            {"name":"inspect","risk":"read"}
        ],"defaults":{"ask_first_risk":["write"]},"availability":"ga"})
}

impl Fixture {
    fn new(transient: bool, choice: &'static str) -> Self {
        Self::new_with_computer(transient, choice, Some(COMPUTER))
    }

    fn new_with_computer(transient: bool, choice: &'static str, computer: Option<&str>) -> Self {
        let scratch = Scratch::database("email-send");
        let store = plexus_core::test_scratch::open_store(
            &plexus_core::storage::plexus_store_descriptor(scratch.to_str().unwrap()),
        )
        .unwrap();
        store
            .upsert_manifest("system", &plexus_core::ingest_value(manifest()).unwrap())
            .unwrap();
        store
            .insert_connection(OWNER, CONNECTION, "gmail", "active", &json!({}))
            .unwrap();
        bind_sender(&store, CREDENTIAL);
        for name in [ACTION, "reply", "forward", "inspect"] {
            let schema = json!({"type":"object", "required":["to"], "properties":{
                "to":{"type":"array","items":{"type":"string"}}, "cc":{"type":"array","items":{"type":"string"}},
                "bcc":{"type":"array","items":{"type":"string"}}, "subject":{"type":"string"}, "body":{"type":"string"},
                "includeSignature":{"type":"boolean"},"draftId":{"type":"string"}
            }});
            store
                .upsert_catalog_action(&CatalogActionInput {
                    connection_id: CONNECTION.into(),
                    principal: OWNER.into(),
                    name: name.into(),
                    title: None,
                    schema_hash: plexus_core::jcs::jcs_sha256(&schema).unwrap(),
                    schema,
                    risk: "write".into(),
                    severity: "S1".into(),
                    ask_first: true,
                    status: "active".into(),
                    quarantine_reason: None,
                    reconciliation: None,
                })
                .unwrap();
        }
        store
            .insert_grant(&GrantInput {
                grant_id: "email-module-grant".into(),
                principal: OWNER.into(),
                connection_id: CONNECTION.into(),
                grantee_principal: OWNER.into(),
                risk_ceiling: "write".into(),
                action_selectors: vec![ACTION.into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
        let db = rusqlite::Connection::open(scratch.path()).unwrap();
        db.execute(
            "UPDATE connections SET ceiling_risk='write', ceiling_selectors=?1 WHERE connection_id=?2",
            (json!([ACTION]).to_string(), CONNECTION),
        ).unwrap();
        db.execute("UPDATE catalog_actions SET tool_label='write', tool_label_source='manifest' WHERE connection_id=?1", [CONNECTION]).unwrap();
        let vault = Arc::new(Vault::new());
        let transport = Arc::new(MockTransport::default());
        transport.set_response(MockResponse::Success(json!({"id":"sent-mail"})));
        let cards = Arc::new(Cards {
            transient,
            choice,
            filed: Mutex::default(),
            on_await: Mutex::default(),
            lose_next_preview: false.into(),
            option_presence_reads: 0.into(),
            on_option_presence_read: Mutex::default(),
            presence: Mutex::default(),
        });
        let mut rig = Rig::with_store(store);
        let state = Arc::get_mut(&mut rig.state).unwrap();
        state.runtime.machine_id = computer.map(str::to_owned);
        state.runtime.engine = GovernanceEngine::new(
            state.runtime.store.clone(),
            Arc::new(CkcredCredentialSource::new(vault.clone()))
                as Arc<dyn plexus_core::credentials::CredentialSource>,
            transport.clone() as Arc<dyn plexus_core::Transport>,
        )
        .with_machine_id(computer.map(str::to_owned))
        .with_scope_reader(crate::consent_test_support::live_reader(scope()))
        .with_consent_cards(Arc::new(ConsentCards::new(cards.clone())));
        Self {
            rig,
            vault,
            transport,
            cards,
            scratch,
        }
    }

    fn store(&self) -> &PlexusStore {
        self.rig.state.store()
    }

    fn engine(&self) -> &crate::composition::FacadeEngine {
        &self.rig.state.runtime.engine
    }

    fn authorize(&self, args: Value) -> Result<plexus_core::Reservation, Denial> {
        self.engine().authorize(request(ACTION, args))
    }

    fn count(&self, table: &str) -> i64 {
        rusqlite::Connection::open(self.scratch.path())
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn add(&self, recipients: &Recipients, effect: RuleEffect) -> EmailRule {
        let sign_ins = self.engine().credential_source().email_sign_ins().unwrap();
        self.store()
            .add_email_rules(
                OWNER,
                &[ReviewedAccount {
                    connection_id: CONNECTION.into(),
                    credential_id: CREDENTIAL.into(),
                    account_id: ACCOUNT.into(),
                    address: ADDRESS.into(),
                }],
                &sign_ins,
                AGENT,
                recipients,
                effect,
                AuditActor {
                    kind: "direct",
                    principal: OWNER,
                },
                None,
            )
            .unwrap()
            .unwrap()
            .rules
            .remove(0)
    }

    fn allow_policy(&self) {
        use plexus_core::storage::PolicyInput;
        self.store()
            .insert_policy(&PolicyInput {
                policy_id: "allow-mail".into(),
                principal: OWNER.into(),
                connection_id: CONNECTION.into(),
                action_selector: ACTION.into(),
                effect: "allow".into(),
                expires_at: None,
            })
            .unwrap();
    }

    fn remove_send_tool_label(&self) {
        rusqlite::Connection::open(self.scratch.path())
            .unwrap()
            .execute(
                "UPDATE catalog_actions SET tool_label=NULL WHERE connection_id=?1 AND name=?2",
                (CONNECTION, ACTION),
            )
            .unwrap();
    }
}

fn bind_sender(store: &PlexusStore, id: &str) {
    let generation = store
        .connection(OWNER, CONNECTION)
        .unwrap()
        .unwrap()
        .generation;
    assert!(store
        .rebind_credential_reference(OWNER, CONNECTION, generation, id)
        .unwrap());
}

fn scope() -> CallScope {
    CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "scope-mail".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some(AGENT.into()),
        flow_id: None,
        delegates: true,
        owner_authorized: true,
    }
}

fn request(action: &str, args: Value) -> AuthorizationRequest {
    AuthorizationRequest::new(OWNER, CONNECTION, action, args).with_scope_attribution_only(scope())
}

fn args() -> Value {
    json!({"to":[TO], "cc":["sam@example.com"], "bcc":["lee@example.com"],
        "subject":"Status", "body":"First line.\nSecond line."})
}

fn expected_send_scope() -> Value {
    json!({"operation":"gmail.send", "connection_id":CONNECTION, "computer":COMPUTER})
}

#[test]
fn gmail_send_card_scope_requires_a_known_computer() {
    for computer in [Some(COMPUTER), None, Some(" \t")] {
        let f = Fixture::new_with_computer(true, "pending", computer);
        assert!(matches!(
            f.authorize(args()),
            Err(Denial::ActionRequestCreated { .. })
        ));
        let filed = f.cards.filed.lock().unwrap();
        assert_eq!(filed.len(), 1);
        assert_send_card(&filed[0]);
        if computer.is_some_and(|id| !id.trim().is_empty()) {
            assert_eq!(filed[0]["scope"], expected_send_scope());
        } else {
            assert!(filed[0].get("scope").is_none(), "{}", filed[0]);
        }
    }
}

#[test]
fn gmail_send_card_scope_survives_lost_preview_refiling() {
    let f = Fixture::new(true, "approve");
    f.cards.lose_next_preview.store(true, Ordering::Relaxed);
    let outcome = f
        .engine()
        .invoke_held(
            request(ACTION, args()),
            Instant::now() + Duration::from_secs(8),
        )
        .unwrap();
    assert_eq!(outcome.transmission, plexus_core::TransmissionState::Sent);
    let filed = f.cards.filed.lock().unwrap();
    assert_eq!(filed.len(), 2);
    for card in filed.iter() {
        assert_eq!(card["scope"], expected_send_scope());
    }
    for member in ["dedup_key", "args_digest", "transient_preview", "scope"] {
        assert_eq!(filed[0][member], filed[1][member], "{member}");
    }
}

fn assert_send_card(card: &Value) {
    let mut fixed = args();
    fixed["includeSignature"] = json!(false);
    assert_eq!(
        card["args_digest"],
        plexus_core::jcs::jcs_sha256(&fixed).unwrap()
    );
    let text = "From: fixture@example.test\nTo: zoe@example.com\nCc: sam@example.com\nBcc: lee@example.com\nSubject: Status\n\nFirst line.\nSecond line.";
    assert_eq!(
        card["transient_preview"],
        json!({"label":"Email","text":text,"complete":true})
    );
    assert!(card.get("preview").is_none());
    assert_eq!(
        card["options"],
        json!([
            {"id":"approve","label":"Send","effect":"grant","once":true},
            {"id":"deny","label":"Don't send","effect":"decline"}
        ])
    );
    assert_eq!(card["default"], "deny");
    let signature = json!({"label":"Signature","value":"None added"});
    if card.get("scope").is_some() {
        assert_eq!(card["prompt"], "Send this email with Gmail?");
        assert_eq!(card["title"], "Send email with Gmail");
        assert_eq!(card["facts"], json!([signature]));
    } else {
        assert_ne!(card["title"], "Send email with Gmail");
        assert!(card["facts"].as_array().unwrap().contains(&signature));
    }
}

fn assert_cingulate_contract(card: &Value, source: &str) {
    let vectors: Value = serde_json::from_str(source).unwrap();
    for reader in ["new_reader", "old_reader"] {
        let vector = &vectors[reader];
        let sampled = &vector["file"]["params"];
        let preview = &sampled["transient_preview"];
        // The requester can choose its own choice IDs; Cingulate echoes the
        // ID it was given. The shape and Send-once flags must match the sample.
        let mut options = sampled["options"].clone();
        options[0]["id"] = json!("approve");
        assert_eq!(card["options"], options);
        assert_eq!(card["default"], sampled["default"]);
        assert_eq!(card["transient_preview"]["complete"], preview["complete"]);
        for field in ["label", "text"] {
            assert!(card["transient_preview"][field].is_string());
        }
        let sampled_preview = plexus_core::consent_card::CardPreview {
            label: "Email".into(),
            text: preview["text"].as_str().unwrap().into(),
            cut: false,
            withheld: false,
        };
        assert_eq!(sampled_preview.label, preview["label"].as_str().unwrap());
        assert_eq!(
            sampled_preview.digest().unwrap(),
            vector["requester_get"]["reply"]["result"]["preview_digest"]
                .as_str()
                .unwrap()
        );
    }
}

/// A mail must never be in what Approvals stores. Without the ability to show it
/// for a while only, nobody can be asked, and nothing of the mail stays here.
#[test]
fn a_mail_is_refused_when_approvals_can_not_show_it_temporarily() {
    let f = Fixture::new(false, "approve");
    f.cards
        .option_presence_reads
        .store(usize::MAX, Ordering::Relaxed);
    let deadline = || Instant::now() + Duration::from_secs(2);
    // One recipient, so that the card could offer a lasting rule as well.
    let mail = || json!({"to":[TO], "subject":"Status", "body":"Mail text to keep out."});
    let refusal = f
        .engine()
        .invoke_held(request(ACTION, mail()), deadline())
        .unwrap_err();
    assert_eq!(refusal.reason_code(), "consent_unavailable");
    let reply = crate::replies::denial_response(&refusal);
    assert_eq!(reply["error"]["transmission"], "not_sent");
    assert_eq!(f.count("action_requests"), 1);
    assert_eq!(
        f.count("action_requests WHERE status='cancelled' AND args_snapshot='null'"),
        1
    );

    let refusal = f
        .engine()
        .invoke_held(always_allow::paired_request(mail()), deadline())
        .unwrap_err();
    assert_eq!(refusal.reason_code(), "consent_unavailable");

    assert!(f.cards.filed.lock().unwrap().is_empty());
    assert!(f.transport.requests().is_empty());
    assert_eq!(f.count("reservations"), 0);
    assert_eq!(f.count("email_rules"), 0);
}

#[test]
fn overrides_are_refused_by_field_on_non_server_listed_manifests() {
    let source = manifest();
    for (field, value) in [
        ("args_allowed", json!(["to"])),
        ("args_fixed", json!({"includeSignature":false})),
        ("email_send", json!(false)),
        ("unavailable", json!("email_route_unverified")),
    ] {
        let mut reviewed = source.clone();
        reviewed.as_object_mut().unwrap().remove("tools");
        reviewed["actions_baseline"] = json!([{"name":ACTION,"risk":"write"}]);
        reviewed["actions_baseline"][0][field] = value;
        let Err(error) = plexus_core::ingest_value(reviewed) else {
            panic!("accepted {field}");
        };
        assert!(error.to_string().contains(field), "{error}");
    }
    let mut unknown = source;
    unknown["actions_baseline"][0]["email_rule"] = json!(true);
    assert!(plexus_core::ingest_value(unknown).is_err());
}

#[test]
fn argument_guards_refuse_before_a_card_or_reservation_and_pin_signature_on_the_wire() {
    let f = Fixture::new(true, "approve");
    for (field, value) in [
        ("draftId", json!("draft-42")),
        ("includeSignature", json!(true)),
        ("other", json!(false)),
    ] {
        let mut supplied = args();
        supplied[field] = value;
        let refusal = f.authorize(supplied).unwrap_err();
        let body = crate::replies::denial_response(&refusal);
        assert_eq!(body["error"]["code"], "email_argument_unsupported");
        assert_eq!(body["error"]["field"], field);
        assert_eq!(body["error"]["transmission"], "not_sent");
    }
    for action in ["reply", "forward"] {
        let refusal = f.engine().authorize(request(action, args())).unwrap_err();
        let body = crate::replies::denial_response(&refusal);
        assert_eq!(body["error"]["code"], "email_route_unverified");
        assert_eq!(body["error"]["transmission"], "not_sent");
    }
    assert_eq!(f.count("action_requests"), 0);
    assert_eq!(f.count("reservations"), 0);
    assert!(f.cards.filed.lock().unwrap().is_empty());
    assert!(f.transport.requests().is_empty());

    for signature in [None, Some(false)] {
        let mut supplied = args();
        if let Some(signature) = signature {
            supplied["includeSignature"] = json!(signature);
            supplied["subject"] = json!("Explicit false");
        }
        let response = f
            .engine()
            .invoke_held(
                request(ACTION, supplied),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(
            response.transmission,
            plexus_core::TransmissionState::Sent,
            "{response:?}"
        );
    }
    let requests = f.transport.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|request| request.args["includeSignature"] == false));
    assert_send_card(&f.cards.filed.lock().unwrap()[0]);
}

#[test]
fn policy_allow_and_legacy_rules_do_not_skip_the_send_card() {
    let f = Fixture::new(true, "pending");
    f.allow_policy();
    for action in [ACTION, "*"] {
        f.store()
            .add_target_rule(
                OWNER,
                CONNECTION,
                &NewTargetRule {
                    holder: RuleHolder::Agent(AGENT.into()),
                    action: action.into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
    }
    assert!(matches!(
        f.authorize(args()),
        Err(Denial::ActionRequestCreated { .. })
    ));
    assert_send_card(&f.cards.filed.lock().unwrap()[0]);
    assert_eq!(f.count("reservations"), 0);
}

#[test]
fn email_policy_precedence_before_recording() {
    use plexus_core::storage::PolicyInput;
    for (wildcard, named, card) in [
        ("block", None, false),
        ("allow", Some("block"), false),
        ("block", Some("ask_first"), true),
    ] {
        let f = Fixture::new(true, "pending");
        for (selector, effect) in [("*", Some(wildcard)), (ACTION, named)] {
            if let Some(effect) = effect {
                f.store()
                    .insert_policy(&PolicyInput {
                        policy_id: format!("policy-{selector}"),
                        principal: OWNER.into(),
                        connection_id: CONNECTION.into(),
                        action_selector: selector.into(),
                        effect: effect.into(),
                        expires_at: None,
                    })
                    .unwrap();
            }
        }
        let denial = f.authorize(args()).unwrap_err();
        if card {
            assert!(
                matches!(denial, Denial::ActionRequestCreated { .. }),
                "{denial:?}"
            );
            assert_send_card(&f.cards.filed.lock().unwrap()[0]);
        } else {
            assert_eq!(denial.reason_code(), "policy_blocked", "{denial:?}");
            assert!(f.cards.filed.lock().unwrap().is_empty());
        }
    }
}

/// The service behind a catalog mail plugin changes its send tool. A send
/// that ran under an email rule before the change needs a card afterwards,
/// exactly as for a person without a rule, and a block rule stays.
#[test]
fn a_changed_send_tool_loses_its_email_allow_rules() {
    use plexus_core::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
    use plexus_core::storage::catalog_plugins::{PluginGrantOutcome, PLUGIN_CARRIER};
    let f = Fixture::new(true, "pending");
    let db = rusqlite::Connection::open(f.scratch.path()).unwrap();
    db.execute_batch(
        "UPDATE app_manifests SET plugin_package='@cortexkit/plugin-gmail' WHERE key='gmail';
         INSERT INTO catalog_plugin_installs
            (package,version,manifest_sha256,archive_sha256,key,connection_id,generation_id,
             capability_tag,capability_title)
         VALUES ('@cortexkit/plugin-gmail','1.0.0','manifest','archive','gmail','gmail-work','one',
             'plugin:gmail/v1','Gmail');
         DELETE FROM catalog_actions;",
    )
    .unwrap();
    let manifest = plexus_core::ingest_value(manifest()).unwrap().manifest;
    let list = |annotations: Value| {
        let send = DiscoveredAction {
            name: ACTION.into(),
            title: None,
            description: None,
            input_schema: json!({"type":"object", "required":["to"], "properties":{
                "to":{"type":"array","items":{"type":"string"}},
                "cc":{"type":"array","items":{"type":"string"}},
                "bcc":{"type":"array","items":{"type":"string"}},
                "subject":{"type":"string"}, "body":{"type":"string"},
                "includeSignature":{"type":"boolean"}}}),
            annotations: annotations.as_object().cloned(),
            output_schema: None,
        };
        plexus_core::CatalogReconciler::new(
            f.rig.state.store().clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        )
        .reconcile(
            OWNER,
            &McpConnection::new(CONNECTION, "https://example.test/mcp"),
            &manifest,
            &[send],
        )
        .unwrap();
    };
    list(json!({"readOnlyHint":false}));
    assert!(matches!(
        f.store()
            .grant_catalog_plugin_access(AGENT, "@cortexkit/plugin-gmail", "manifest", "review")
            .unwrap(),
        PluginGrantOutcome::Applied { .. }
    ));
    let send = |args: Value| {
        f.engine().authorize(
            AuthorizationRequest::new(PLUGIN_CARRIER, CONNECTION, ACTION, args).with_scope(scope()),
        )
    };
    let allow = f.add(&Recipients::Anyone, RuleEffect::Allow);
    let block = f.add(
        &Recipients::Exact("blocked@example.com".into()),
        RuleEffect::Deny,
    );
    send(args()).expect("the rule covers this send");
    assert!(f.cards.filed.lock().unwrap().is_empty());

    // Listing the same tool again keeps the rule.
    list(json!({"readOnlyHint":false}));
    send(args()).expect("an unchanged tool keeps its rule");

    list(json!({"readOnlyHint":false,"openWorldHint":true}));
    assert_eq!(
        f.store().email_rule_revoked(OWNER, &allow.rule_id).unwrap(),
        Some(true)
    );
    assert!(matches!(
        send(args()),
        Err(Denial::ActionRequestCreated { .. })
    ));
    {
        let filed = f.cards.filed.lock().unwrap();
        assert_send_card(&filed[0]);
        assert_eq!(filed[0]["target"]["id"], "@cortexkit/plugin-gmail");
    }
    assert_eq!(
        f.store().email_rule_revoked(OWNER, &block.rule_id).unwrap(),
        Some(false)
    );
    let mut blocked = args();
    blocked["to"] = json!(["blocked@example.com"]);
    assert_eq!(send(blocked).unwrap_err().reason_code(), "target_denied");
    let reason: String = db
        .query_row(
            "SELECT reason_code FROM audit_journal WHERE rule_id=?1 AND action='rule_revoke'",
            [&allow.rule_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(reason, "plugin_tool_changed");
    assert!(f.transport.requests().is_empty());
}

fn generic_rule(
    f: &Fixture,
    holder: RuleHolder,
    action: &str,
    target: RuleTarget,
    effect: RuleEffect,
) {
    f.store()
        .add_target_rule(
            OWNER,
            CONNECTION,
            &NewTargetRule {
                holder,
                action: action.into(),
                target,
                effect,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap();
}

#[test]
fn generic_email_deny_and_allow_precedence() {
    for (holder, effect, email_allow, denied) in [
        (AGENT, RuleEffect::Deny, false, true),
        ("other-agent", RuleEffect::Deny, false, false),
        (AGENT, RuleEffect::Allow, false, false),
        (AGENT, RuleEffect::Deny, true, true),
    ] {
        let f = Fixture::new(true, "pending");
        if email_allow {
            f.add(&Recipients::Anyone, RuleEffect::Allow);
        }
        generic_rule(
            &f,
            RuleHolder::Agent(holder.into()),
            "*",
            RuleTarget::Action,
            effect,
        );
        let denial = f.authorize(args()).unwrap_err();
        if denied {
            assert_eq!(denial.reason_code(), "target_denied");
            assert!(f.cards.filed.lock().unwrap().is_empty());
        } else {
            assert!(
                matches!(denial, Denial::ActionRequestCreated { .. }),
                "{denial:?}"
            );
            assert_send_card(&f.cards.filed.lock().unwrap()[0]);
        }
    }
    let f = Fixture::new(true, "pending");
    f.add(&Recipients::Anyone, RuleEffect::Allow);
    generic_rule(
        &f,
        RuleHolder::Agent(AGENT.into()),
        ACTION,
        RuleTarget::Target {
            kind: plexus_core::manifest::TargetKind::Email,
            scope: plexus_core::targets::TargetScope::Exact,
            value: TO.into(),
        },
        RuleEffect::Deny,
    );
    let denial = f.authorize(args()).unwrap_err();
    assert_eq!(denial.reason_code(), "target_denied");
    assert!(f.cards.filed.lock().unwrap().is_empty());
}

#[test]
fn paired_email_generic_deny_matches_only_its_caller() {
    use plexus_core::manifest::TargetKind;
    use plexus_core::targets::TargetScope;
    for matches_caller in [true, false] {
        let f = Fixture::new(true, "pending");
        let attributes = subc_protocol::scope::FederatedAttributes::new(
            subc_protocol::scope::FederatedPeerClass::Computer,
            "a".repeat(32),
            "pairing".into(),
            "Peer".into(),
        );
        let caller = plexus_core::federated::FederatedCaller::from_attributes(attributes).unwrap();
        let mut identity = plexus_core::federated::card::CallerIdentity::from(&caller);
        if !matches_caller {
            identity.pairing_id = "other".into();
        }
        generic_rule(
            &f,
            RuleHolder::Paired {
                caller: identity,
                selector: "claimless".into(),
            },
            "*",
            RuleTarget::Target {
                kind: TargetKind::Email,
                scope: TargetScope::Exact,
                value: TO.into(),
            },
            RuleEffect::Deny,
        );
        let call = AuthorizationRequest::new("reserved:callosum", CONNECTION, ACTION, args())
            .with_scope(CallScope {
                owner: "reserved:callosum".into(),
                scope_ref: "fed-claim:route-one".into(),
                kind: Some("federated".into()),
                agent_id: None,
                delegates: false,
                owner_authorized: false,
                ..scope()
            })
            .with_federated_caller(caller)
            .with_federated_held_reply(true);
        let result = f
            .engine()
            .invoke_held(call, Instant::now() + Duration::from_secs(2));
        if matches_caller {
            let refusal = result.unwrap_err();
            assert_eq!(refusal.reason_code(), "target_denied");
            assert!(f.cards.filed.lock().unwrap().is_empty());
        } else {
            assert!(!f.cards.filed.lock().unwrap().is_empty(), "{result:?}");
        }
    }
}

#[test]
fn paired_email_answer_rechecks_generic_deny() {
    let f = Fixture::new(true, "approve");
    let attributes = subc_protocol::scope::FederatedAttributes::new(
        subc_protocol::scope::FederatedPeerClass::Computer,
        "a".repeat(32),
        "pairing".into(),
        "Peer".into(),
    );
    let caller = plexus_core::federated::FederatedCaller::from_attributes(attributes).unwrap();
    let identity = plexus_core::federated::card::CallerIdentity::from(&caller);
    let store = Arc::clone(f.rig.state.store());
    *f.cards.on_await.lock().unwrap() = Some(Box::new(move || {
        store
            .add_target_rule(
                OWNER,
                CONNECTION,
                &NewTargetRule {
                    holder: RuleHolder::Paired {
                        caller: identity,
                        selector: "claimless".into(),
                    },
                    action: "*".into(),
                    target: RuleTarget::Target {
                        kind: plexus_core::manifest::TargetKind::Email,
                        scope: plexus_core::targets::TargetScope::Exact,
                        value: TO.into(),
                    },
                    effect: RuleEffect::Deny,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
    }));
    let call = AuthorizationRequest::new("reserved:callosum", CONNECTION, ACTION, args())
        .with_scope(CallScope {
            owner: "reserved:callosum".into(),
            scope_ref: "fed-claim:route-one".into(),
            kind: Some("federated".into()),
            agent_id: None,
            delegates: false,
            owner_authorized: false,
            ..scope()
        })
        .with_federated_caller(caller)
        .with_federated_held_reply(true);
    let refusal = f
        .engine()
        .invoke_held(call, Instant::now() + Duration::from_secs(2))
        .unwrap_err();
    assert_eq!(refusal.reason_code(), "target_denied");
    assert_eq!(f.cards.filed.lock().unwrap().len(), 1);
    assert!(f.transport.requests().is_empty());
}

#[tokio::test]
async fn policies_list_mail_inherits_wildcard_block_but_not_allow() {
    for (effect, in_force, label) in [
        (
            "allow",
            "ask_first",
            "Sends email only with Send once or a matching email rule",
        ),
        (
            "block",
            "block",
            "The connection setting blocks calls to send email with “Gmail”",
        ),
    ] {
        let mut f = Fixture::new(true, "approve");
        f.remove_send_tool_label();
        f.rig.bind(Some("alfonso-desktop")).await;
        let params = json!({"connection_id":CONNECTION,"action":"*","effect":effect});
        let reply = if effect == "allow" {
            let (id, check, _) = app_ops::begin_check(&mut f.rig, "policies.set", params).await;
            app_ops::answer_check(&mut f.rig, id, &check, None).await
        } else {
            f.rig.call("policies.set", params).await
        };
        assert_eq!(body(&reply)["outcome"], "set");
        let reply = f
            .rig
            .call("policies.list", json!({"connection_id":CONNECTION}))
            .await;
        assert_eq!(reply.header.ty, FrameType::Response);
        let listed = body(&reply);
        let row = listed["policies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action"] == ACTION)
            .unwrap();
        assert_eq!(row["setting"], Value::Null);
        assert_eq!(row["default"], "ask_first");
        assert_eq!(row["email_send"], true);
        assert_eq!(row["in_force"], in_force);
        assert_eq!(row["label"], label);
    }
}

#[tokio::test]
async fn email_policy_allow_is_refused_before_confirmation() {
    let mut f = Fixture::new(true, "approve");
    f.rig.bind(Some("alfonso-desktop")).await;
    let params = json!({"connection_id":CONNECTION,"action":ACTION,"effect":"allow"});
    let reply = f.rig.call("policies.set", params.clone()).await;
    refused(&reply, "email_rule_required");
    assert_eq!(
        body(&reply)["detail"],
        json!({"field":"action","action":ACTION})
    );
    assert!(f
        .store()
        .list_policies(OWNER, Some(CONNECTION))
        .unwrap()
        .is_empty());
    for effect in ["block", "ask_first"] {
        let reply = f
            .rig
            .call(
                "policies.set",
                json!({"connection_id":CONNECTION,"action":ACTION,"effect":effect}),
            )
            .await;
        assert_eq!(body(&reply)["outcome"], "set");
    }
    let (id, check, _) = app_ops::begin_check(
        &mut f.rig,
        "policies.set",
        json!({"connection_id":CONNECTION,"action":"*","effect":"allow"}),
    )
    .await;
    assert_eq!(
        body(&app_ops::answer_check(&mut f.rig, id, &check, None).await)["outcome"],
        "set"
    );
}

#[test]
fn legacy_request_approval_cannot_send_without_the_complete_card() {
    let f = Fixture::new(true, "pending");
    f.store()
        .insert_grant(&GrantInput {
            grant_id: "email-admin".into(),
            principal: OWNER.into(),
            connection_id: CONNECTION.into(),
            grantee_principal: OWNER.into(),
            risk_ceiling: "write".into(),
            action_selectors: vec![ACTION.into()],
            authority_kind: "connection_admin".into(),
            expires_at: None,
        })
        .unwrap();
    let Denial::ActionRequestCreated { request_id } = f.authorize(args()).unwrap_err() else {
        panic!("the email did not file a Send card");
    };
    let refusal = f
        .engine()
        .approve_request(OWNER, &request_id, OWNER)
        .unwrap_err();
    let body = crate::replies::denial_response(&refusal);
    assert_eq!(body["error"]["code"], "consent_unavailable");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Send card"));
    assert_eq!(
        f.store()
            .action_request_by_id(&request_id)
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );
    assert!(f.transport.requests().is_empty());
}

#[test]
fn standing_email_rules_cover_each_recipient_and_a_domain_block_beats_an_exact_allow() {
    for recipients in [
        Recipients::Exact(TO.into()),
        Recipients::Domain("example.com".into()),
        Recipients::Anyone,
    ] {
        let f = Fixture::new(true, "pending");
        f.add(&recipients, RuleEffect::Allow);
        let r = f
            .authorize(json!({"to":[TO],"cc":[TO],"bcc":[TO]}))
            .unwrap();
        assert_eq!(
            r.consent,
            plexus_core::transport::DispatchConsent::AllowRule
        );
        let mut mixed = args();
        mixed["bcc"] = json!(["outsider@elsewhere.com"]);
        if recipients == Recipients::Anyone {
            assert!(f.authorize(mixed.clone()).is_ok());
        } else {
            assert!(matches!(
                f.authorize(mixed.clone()),
                Err(Denial::ActionRequestCreated { .. })
            ));
        }
        let cards = f.cards.filed.lock().unwrap().len();
        f.add(
            &Recipients::Exact("outsider@elsewhere.com".into()),
            RuleEffect::Allow,
        );
        f.add(
            // A saved exception cannot bypass a prohibition for that domain.
            &Recipients::Domain("elsewhere.com".into()),
            RuleEffect::Deny,
        );
        let denied = f.authorize(mixed).unwrap_err();
        assert_eq!(denied.reason_code(), "target_denied");
        let reply = crate::replies::denial_response(&denied);
        assert_eq!(
            reply["error"]["message"],
            "The person has forbidden this call. Do not try another way or ask again."
        );
        assert_eq!(f.cards.filed.lock().unwrap().len(), cards);
        // A replaced sign-in no longer matches even an explicit anyone allow.
        f.vault.change_account("different-google-sub");
        assert!(matches!(
            f.authorize(json!({"to":[TO]})),
            Err(Denial::ActionRequestCreated { .. })
        ));
    }
}

#[test]
fn a_more_specific_account_block_is_audited_instead_of_a_generic_deny() {
    let f = Fixture::new(true, "pending");
    f.add(&Recipients::Exact(TO.into()), RuleEffect::Allow);
    let block = f.add(&Recipients::Exact(TO.into()), RuleEffect::Deny);
    generic_rule(
        &f,
        RuleHolder::AnyLocal,
        "*",
        RuleTarget::Action,
        RuleEffect::Deny,
    );

    assert_eq!(
        f.authorize(json!({"to":[TO]})).unwrap_err().reason_code(),
        "target_denied"
    );
    let conn = rusqlite::Connection::open(f.scratch.path()).unwrap();
    let audited: String = conn
        .query_row(
            "SELECT rule_id FROM audit_journal WHERE reason_code='target_denied'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audited, block.rule_id);
    assert!(f.cards.filed.lock().unwrap().is_empty());
}

#[test]
fn recorded_vault_rows_only_verify_the_google_workspace_sender_with_email() {
    let f = Fixture::new(true, "pending");
    let sign_ins = f.engine().credential_source().email_sign_ins().unwrap();
    let row = |id| {
        sign_ins
            .iter()
            .find(|row| row.credential_id.as_deref() == Some(id))
    };
    assert_eq!(
        row(CREDENTIAL).unwrap().account().unwrap(),
        plexus_core::email::Account {
            credential_id: CREDENTIAL.into(),
            account_id: ACCOUNT.into(),
            address: ADDRESS.into(),
        }
    );
    let unverified = row(UNVERIFIED).unwrap();
    assert_eq!(
        unverified.account_id.as_deref(),
        Some("fixture-unverified-subject")
    );
    assert!(unverified.address.is_none());
    assert!(row(NOTION).is_none());
    for id in [UNVERIFIED, NOTION] {
        bind_sender(f.store(), id);
        let denial = f.authorize(args()).unwrap_err();
        assert_eq!(denial.reason_code(), "email_sender_unverified", "{id}");
        assert_eq!(
            crate::replies::denial_response(&denial)["error"]["transmission"],
            "not_sent"
        );
    }
    assert!(f.cards.filed.lock().unwrap().is_empty());
    assert!(f.transport.requests().is_empty());
    assert_eq!(f.count("action_requests"), 0);
    assert_eq!(f.count("reservations"), 0);
}

#[test]
fn missing_or_malformed_recipients_are_refused_and_audited_before_a_card() {
    let f = Fixture::new(true, "approve");
    for (args, pointer) in [
        (json!({}), "/to"),
        (json!({"to": []}), "/to"),
        (json!({"to": "zoe@example.com"}), "/to"),
        (json!({"to": ["bad address"]}), "/to"),
        (json!({"to": [TO], "cc": [42]}), "/cc"),
        (json!({"to": [TO], "bcc": null}), "/bcc"),
    ] {
        let denial = f.authorize(args).unwrap_err();
        assert_eq!(denial.reason_code(), "recipient_argument_invalid");
        assert!(
            matches!(denial, Denial::RecipientArgumentInvalid { pointer: actual } if actual == pointer)
        );
    }
    let denials: i64 = rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .query_row(
            "SELECT count(*) FROM audit_journal WHERE action=?1
             AND decision='deny' AND reason_code='recipient_argument_invalid'",
            [ACTION],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(denials, 6);
    assert!(f.cards.filed.lock().unwrap().is_empty());
    assert!(f.transport.requests().is_empty());
    assert_eq!(f.count("action_requests"), 0);
    assert_eq!(f.count("reservations"), 0);
}

/// A Fonso can only correct what the refusal names. The person never sees a
/// card for such a mail.
#[test]
fn a_recipient_that_reads_as_another_one_is_refused_with_what_to_change() {
    let f = Fixture::new(true, "approve");
    for (field, value, advice) in [
        (
            "to",
            json!(["Alice \u{202e}<moc.elpmaxe@ecila.com>"]),
            "U+202E",
        ),
        (
            "cc",
            json!([format!("{} <a@example.com>", "a".repeat(81))]),
            "80 characters",
        ),
        (
            "subject",
            json!("Hello\u{2028}To: b@example.com"),
            "single line",
        ),
    ] {
        let mut supplied = args();
        supplied[field] = value;
        let refusal = f.authorize(supplied).unwrap_err();
        let error = crate::replies::denial_response(&refusal)["error"].clone();
        assert_eq!(error["code"], "email_argument_unsupported");
        assert_eq!(error["field"], field);
        assert_eq!(error["transmission"], "not_sent");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(&format!("`{field}`")), "{message}");
        assert!(message.contains(advice), "{message}");
        assert!(!message.contains("ecila"), "{message}");
    }
    assert!(f.cards.filed.lock().unwrap().is_empty());
    assert_eq!(f.count("action_requests"), 0);
    assert_eq!(f.count("reservations"), 0);
}

#[test]
fn incomplete_previews_are_not_sent() {
    let f = Fixture::new(true, "approve");
    let mut oversized = args();
    oversized["body"] = json!("£".repeat(40_960));
    assert_eq!(
        f.authorize(oversized).unwrap_err().reason_code(),
        "approval_preview_too_long"
    );
    assert!(f.cards.filed.lock().unwrap().is_empty());
    assert_eq!(f.count("reservations"), 0);
}

#[test]
fn verified_binding_must_still_match_after_the_token_read() {
    let f = Fixture::new(true, "approve");
    f.vault
        .lose_verified_email_on_get
        .store(true, Ordering::Relaxed);
    let outcome = f
        .engine()
        .invoke_held(
            request(ACTION, args()),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(
        outcome.transmission,
        plexus_core::TransmissionState::NotSent
    );
    assert!(
        matches!(outcome.outcome, plexus_core::TransportOutcome::NotSent { code, .. } if code == "email_sender_unverified")
    );
    assert!(f.transport.requests().is_empty());
}

#[test]
fn email_rule_ids_are_stable_for_identical_live_scopes_and_never_edited() {
    let f = Fixture::new(true, "pending");
    let exact = Recipients::Exact(TO.into());
    let original = f.add(&exact, RuleEffect::Allow);
    assert_eq!(f.add(&exact, RuleEffect::Allow), original);
    assert_eq!(f.count("email_rules"), 1);

    let broader = f.add(&Recipients::Domain("example.com".into()), RuleEffect::Allow);
    assert_ne!(broader.rule_id, original.rule_id);
    let live = f.store().list_email_rules(OWNER, Some(AGENT)).unwrap();
    assert_eq!(live.len(), 2);
    assert!(live.contains(&original));
    assert!(live.contains(&broader));
    assert_eq!(f.add(&exact, RuleEffect::Allow), original);

    assert_eq!(
        plexus_core::permissions::revoke(
            f.store(),
            "reserved:cingulate",
            &original.rule_id,
            NOW_MS
        )
        .unwrap(),
        plexus_core::permissions::RevokeOutcome::RuleRevoked
    );
    assert_eq!(
        f.store().list_email_rules(OWNER, Some(AGENT)).unwrap(),
        vec![broader.clone()]
    );
    assert_eq!(f.count("email_rules"), 2);

    let replacement = f.add(&exact, RuleEffect::Allow);
    assert_ne!(replacement.rule_id, original.rule_id);
    assert_eq!(
        f.store()
            .email_rule_revoked(OWNER, &original.rule_id)
            .unwrap(),
        Some(true)
    );
    let live = f.store().list_email_rules(OWNER, Some(AGENT)).unwrap();
    assert_eq!(live.len(), 2);
    assert!(live.contains(&replacement));
    assert!(live.contains(&broader));
    assert_eq!(f.count("email_rules"), 3);
}

#[test]
fn revoked_email_allow_stays_revoked_after_restoring_the_pre_revoke_database() {
    let f = Fixture::new(true, "pending");
    let id = f.add(&Recipients::Anyone, RuleEffect::Allow).rule_id;
    let snapshot = f.scratch.with_file_name("pre-revoke.db");
    rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .execute("VACUUM INTO ?1", [snapshot.to_str().unwrap()])
        .unwrap();
    assert_eq!(
        plexus_core::permissions::revoke(f.store(), "reserved:cingulate", &id, NOW_MS).unwrap(),
        plexus_core::permissions::RevokeOutcome::RuleRevoked
    );
    assert!(f.store().list_email_rules(OWNER, None).unwrap().is_empty());
    drop(f.rig);
    std::fs::copy(snapshot, f.scratch.path()).unwrap();
    let restored = PlexusStore::open(&plexus_core::storage::plexus_store_descriptor(
        f.scratch.to_str().unwrap(),
    ))
    .unwrap();
    assert_eq!(restored.email_rule_revoked(OWNER, &id).unwrap(), Some(true));
    assert!(restored.list_email_rules(OWNER, None).unwrap().is_empty());
}

fn email_params(kind: &str, value: Option<&str>, effect: &str) -> Value {
    let mut recipients = json!({"kind":kind});
    if let Some(value) = value {
        recipients["value"] = json!(value);
    }
    json!({"holder":{"kind":"agent","agent_id":AGENT},"effect":effect,
        "email":{"accounts":[{"connection_id":CONNECTION,"credential_id":CREDENTIAL,"account_id":ACCOUNT,"address":ADDRESS}],
            "recipients":recipients}})
}

/// "Always allow" for something that a block of this computer covers would have no effect.
#[tokio::test]
async fn an_email_permission_that_a_block_covers_says_so_and_cannot_be_added() {
    let mut f = Fixture::new(true, "approve");
    f.rig.bind(Some("alfonso-desktop")).await;
    let allow = email_params("exact", Some("press+news@example.com"), "allow");
    let (id, check, _) = app_ops::begin_check(&mut f.rig, "rules.add", allow.clone()).await;
    let added = app_ops::answer_check(&mut f.rig, id, &check, None).await;
    let allow_id = body(&added)["rules"][0]["id"].clone();
    let block = email_params("exact", Some("press@example.com"), "block");
    let blocked = f.rig.call("rules.add", block).await;
    let block_id = body(&blocked)["rules"][0]["id"].clone();

    let refused = f.rig.call("rules.add", allow).await;
    assert_eq!(refused.header.ty, FrameType::Error, "{}", body(&refused));
    let refused = body(&refused);
    assert_eq!(refused["code"], "stopped_by_deny");
    assert_eq!(refused["detail"]["rule_id"], block_id);
    assert_eq!(
        refused["message"],
        "A \"Don't allow\" for press@example.com is in force. Remove it first."
    );
    let list = body(
        &f.rig
            .call("permissions.list", json!({"agent_id":AGENT}))
            .await,
    );
    let row = list["result"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == allow_id)
        .unwrap();
    assert_eq!(row["stopped_by"], block_id);
}

async fn shared_sign_in_rule_recording() -> Value {
    let mut f = Fixture::new(true, "approve");
    f.store()
        .insert_connection(OWNER, SECOND_CONNECTION, "gmail", "active", &json!({}))
        .unwrap();
    let schema = json!({"type":"object"});
    f.store()
        .upsert_catalog_action(&CatalogActionInput {
            connection_id: SECOND_CONNECTION.into(),
            principal: OWNER.into(),
            name: ACTION.into(),
            title: None,
            schema_hash: plexus_core::jcs::jcs_sha256(&schema).unwrap(),
            schema,
            risk: "write".into(),
            severity: "S1".into(),
            ask_first: true,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    let generation = f
        .store()
        .connection(OWNER, SECOND_CONNECTION)
        .unwrap()
        .unwrap()
        .generation;
    assert!(f
        .store()
        .rebind_credential_reference(OWNER, SECOND_CONNECTION, generation, CREDENTIAL)
        .unwrap());
    f.rig.bind(Some("alfonso-desktop")).await;
    let mut params = email_params("exact", Some(TO), "allow");
    params["email"]["accounts"].as_array_mut().unwrap().push(json!({
        "connection_id":SECOND_CONNECTION,"credential_id":CREDENTIAL,"account_id":ACCOUNT,"address":ADDRESS
    }));
    let (id, check, _) = app_ops::begin_check(&mut f.rig, "rules.add", params.clone()).await;
    let added = app_ops::answer_check(&mut f.rig, id, &check, None).await;
    assert_eq!(added.header.ty, FrameType::Response);
    let mut added_body = body(&added);
    let rows = added_body["rules"].as_array_mut().unwrap();
    assert_eq!(rows.len(), 2);
    let mut ids = Vec::new();
    for row in rows.iter_mut() {
        let connection = row["email_scope"]["connection_id"]
            .as_str()
            .unwrap()
            .to_owned();
        ids.push((connection.clone(), row["id"].as_str().unwrap().to_owned()));
        normalize_rule(row, &connection);
    }
    rows.sort_by(|a, b| {
        a["email_scope"]["connection_id"]
            .as_str()
            .cmp(&b["email_scope"]["connection_id"].as_str())
    });
    let mut first = rows[0].clone();
    let mut second = rows[1].clone();
    assert_ne!(first["email_scope"], second["email_scope"]);
    for row in [&mut first, &mut second] {
        row.as_object_mut().unwrap().remove("id");
        row["email_scope"]
            .as_object_mut()
            .unwrap()
            .remove("connection_id");
    }
    assert_eq!(first, second);
    let list_params = json!({"agent_id":AGENT});
    let before = body(&f.rig.call("permissions.list", list_params.clone()).await);
    let normalize_list = |reply: Value| {
        let mut rows: Vec<Value> = reply["result"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row.get("email_scope").is_some())
            .cloned()
            .collect();
        for row in &mut rows {
            let connection = row["email_scope"]["connection_id"]
                .as_str()
                .unwrap()
                .to_owned();
            normalize_rule(row, &connection);
        }
        rows.sort_by(|a, b| {
            a["email_scope"]["connection_id"]
                .as_str()
                .cmp(&b["email_scope"]["connection_id"].as_str())
        });
        rows
    };
    let before = normalize_list(before);
    assert_eq!(before, *added_body["rules"].as_array().unwrap());
    let revoke_id = &ids
        .iter()
        .find(|(connection, _)| connection == CONNECTION)
        .unwrap()
        .1;
    let revoke_params = json!({"id":revoke_id});
    let (id, check, _) =
        app_ops::begin_check(&mut f.rig, "permissions.revoke", revoke_params).await;
    let revoked = app_ops::answer_check(&mut f.rig, id, &check, None).await;
    assert_eq!(body(&revoked)["result"]["outcome"], "revoked");
    let after = normalize_list(body(
        &f.rig.call("permissions.list", list_params.clone()).await,
    ));
    assert_eq!(after.len(), 1);
    assert_eq!(after[0]["email_scope"]["connection_id"], SECOND_CONNECTION);
    assert_eq!(after[0], before[0]);
    json!({
        "rules_add":{"request":{"method":"rules.add","params":params},"reply":added_body},
        "permissions_list_before":{"request":{"method":"permissions.list","params":list_params},"reply":{"result":{"grants":before}}},
        "permissions_revoke":{"request":{"method":"permissions.revoke","params":{"id":format!("plxe_fixture_{CONNECTION}")}},"reply":body(&revoked)},
        "permissions_list_after":{"request":{"method":"permissions.list","params":list_params},"reply":{"result":{"grants":after}}}
    })
}

#[tokio::test]
async fn shared_sign_in_rules_keep_connection_identity_on_revoke() {
    shared_sign_in_rule_recording().await;
}

#[tokio::test]
async fn email_send_recordings() {
    let mut f = Fixture::new(true, "approve");
    f.rig.bind(Some("alfonso-desktop")).await;
    let local = f.rig.call("connections.email_senders", json!({})).await;
    assert_eq!(local.header.ty, FrameType::Response);
    let expected = json!({"senders":[{"connection_id":CONNECTION,"service":"Gmail","credential_id":CREDENTIAL,
        "account_id":ACCOUNT,"address":ADDRESS,"available":true}]});
    assert_eq!(body(&local), expected);
    let mut recordings = json!({"discovery": {"request": {"method":"connections.email_senders","params":{}}, "reply": body(&local)}});
    recordings["shared_sign_in"] = shared_sign_in_rule_recording().await;
    rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .execute(
            "DELETE FROM catalog_actions WHERE connection_id=?1 AND name IN ('reply','forward')",
            [CONNECTION],
        )
        .unwrap();
    let list_params = json!({"connection_id":CONNECTION});
    let listed = f.rig.call("policies.list", list_params.clone()).await;
    assert_eq!(listed.header.ty, FrameType::Response);
    let list_reply = body(&listed);
    let policies = list_reply["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 2);
    for row in policies {
        if row["action"] == ACTION {
            assert_eq!(row["email_send"], true);
        } else {
            assert_eq!(row["action"], "inspect");
            assert!(row.get("email_send").is_none());
        }
    }
    recordings["policies_list"] =
        json!({"request":{"method":"policies.list","params":list_params},"reply":list_reply});
    let mut inherited = Fixture::new(true, "approve");
    inherited.remove_send_tool_label();
    inherited.rig.bind(Some("alfonso-desktop")).await;
    let setup_params = json!({"connection_id":CONNECTION,"action":"*","effect":"allow"});
    let (id, check, _) =
        app_ops::begin_check(&mut inherited.rig, "policies.set", setup_params.clone()).await;
    let setup = app_ops::answer_check(&mut inherited.rig, id, &check, None).await;
    assert_eq!(body(&setup)["outcome"], "set");
    let list_params = json!({"connection_id":CONNECTION});
    let listed = inherited
        .rig
        .call("policies.list", list_params.clone())
        .await;
    assert_eq!(listed.header.ty, FrameType::Response);
    recordings["policies_list_inherited_allow"] = json!({
        "setup":{"request":{"method":"policies.set","params":setup_params},"reply":body(&setup)},
        "request":{"method":"policies.list","params":list_params},"reply":body(&listed)
    });
    let allow_params = json!({"connection_id":CONNECTION,"action":ACTION,"effect":"allow"});
    let allow = f.rig.call("policies.set", allow_params.clone()).await;
    refused(&allow, "email_rule_required");
    assert_eq!(
        body(&allow)["detail"],
        json!({"field":"action","action":ACTION})
    );
    recordings["refusals"]["policy_email_rule_required"] =
        json!({"request":{"method":"policies.set","params":allow_params},"reply":body(&allow)});
    for (name, bind) in [
        ("paired_desktop", paired_bind("fed-app", "app")),
        ("paired_phone", phone_bind(None)),
    ] {
        assert_eq!(f.rig.bind_wire(bind).await.header.ty, FrameType::Response);
        let params = json!({"connection_id": CONNECTION});
        let paired = f
            .rig
            .call("connections.email_senders", params.clone())
            .await;
        assert_eq!(paired.header.ty, FrameType::Response);
        assert_eq!(body(&paired), expected);
        recordings["discovery"][name] = json!({"request":{"method":"connections.email_senders","params":params},"reply":body(&paired)});
    }
    f.rig.bind(None).await;
    refused(
        &f.rig.call("connections.email_senders", json!({})).await,
        "caller_not_allowed",
    );
    f.rig.bind(Some("alfonso-desktop")).await;

    let mut ids = Vec::new();
    for (name, kind, value, effect) in [
        ("exact", "exact", Some(TO), "allow"),
        ("domain", "domain", Some("example.com"), "allow"),
        ("anyone", "anyone", None, "allow"),
        ("block", "exact", Some("block@example.com"), "block"),
    ] {
        let params = email_params(kind, value, effect);
        let reply = if effect == "allow" {
            let (id, check, _) =
                app_ops::begin_check(&mut f.rig, "rules.add", params.clone()).await;
            app_ops::answer_check(&mut f.rig, id, &check, None).await
        } else {
            f.rig.call("rules.add", params.clone()).await
        };
        assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
        let mut reply = body(&reply);
        let row = &mut reply["rules"][0];
        assert_eq!(row["email_scope"]["computer"], COMPUTER);
        assert_eq!(row["email_scope"]["account"]["account_id"], ACCOUNT);
        assert_eq!(
            row["email_scope"]["recipients"],
            params["email"]["recipients"]
        );
        let id = row["id"].as_str().unwrap().to_owned();
        normalize_rule(row, name);
        ids.push((id, name, row.clone()));
        recordings["rules_add"][name] =
            json!({"request":{"method":"rules.add","params":params},"reply":reply});
    }

    // The operator reviewed the old account. A replacement during the presence
    // check must fail the write rather than saving a rule for another account.
    let stale = email_params("exact", Some("later@example.com"), "allow");
    let (id, check, _) = app_ops::begin_check(&mut f.rig, "rules.add", stale.clone()).await;
    f.vault.change_account("replacement-sub");
    let changed = app_ops::answer_check(&mut f.rig, id, &check, None).await;
    refused(&changed, "email_scope_changed");
    assert_eq!(
        body(&changed)["detail"]["entries"],
        json!([{"connection_id":CONNECTION,"reason":"account_changed"}])
    );
    assert_eq!(f.store().list_email_rules(OWNER, None).unwrap().len(), 4);
    f.vault.change_account(ACCOUNT);
    recordings["refusals"]["email_scope_changed"] =
        json!({"request":{"method":"rules.add","params":stale},"reply":body(&changed)});
    for (code, params) in [
        (
            "email_rule_required",
            json!({"connection_id":CONNECTION,"action":ACTION,"holder":{"kind":"agent","agent_id":AGENT},"effect":"allow"}),
        ),
        (
            "public_mail_domain",
            email_params("domain", Some("gmail.com"), "allow"),
        ),
        (
            "invalid_target_value",
            email_params("exact", Some("not an address"), "allow"),
        ),
    ] {
        let reply = f.rig.call("rules.add", params.clone()).await;
        refused(&reply, code);
        recordings["refusals"][code] =
            json!({"request":{"method":"rules.add","params":params},"reply":body(&reply)});
    }

    let params = json!({"agent_id":AGENT});
    let permissions = f.rig.call("permissions.list", params.clone()).await;
    assert_eq!(
        permissions.header.ty,
        FrameType::Response,
        "{}",
        body(&permissions)
    );
    let listed = body(&permissions);
    let mut rows = Vec::new();
    for (id, name, added) in ids {
        let mut row = listed["result"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()
            .clone();
        normalize_rule(&mut row, name);
        assert_eq!(row, added);
        if matches!(name, "exact" | "domain") {
            assert_permissions_contract(&row, name);
        }
        rows.push(row);
    }
    recordings["permissions_list"] = json!({"request":{"method":"permissions.list","params":params},"reply":{"result":{"grants":rows}}});

    for (name, settings, generic_deny, card_expected) in [
        ("wildcard_rule_deny", vec![], true, false),
        ("wildcard_policy_block", vec![("*", "block")], false, false),
        (
            "named_block_over_wildcard_allow",
            vec![("*", "allow"), (ACTION, "block")],
            false,
            false,
        ),
        (
            "named_ask_over_wildcard_block",
            vec![("*", "block"), (ACTION, "ask_first")],
            false,
            true,
        ),
    ] {
        let mut case = Fixture::new(true, "pending");
        case.rig.bind(Some("alfonso-desktop")).await;
        let mut setup = Vec::new();
        for (action, effect) in settings {
            let params = json!({"connection_id":CONNECTION,"action":action,"effect":effect});
            let reply = if effect == "allow" {
                let (id, check, _) =
                    app_ops::begin_check(&mut case.rig, "policies.set", params.clone()).await;
                app_ops::answer_check(&mut case.rig, id, &check, None).await
            } else {
                case.rig.call("policies.set", params.clone()).await
            };
            assert_eq!(body(&reply)["outcome"], "set");
            setup.push(
                json!({"request":{"method":"policies.set","params":params},"reply":body(&reply)}),
            );
        }
        if generic_deny {
            let params = json!({"connection_id":CONNECTION,"action":"*","holder":{"kind":"agent","agent_id":AGENT},"effect":"deny"});
            let reply = case.rig.call("rules.add", params.clone()).await;
            assert_eq!(body(&reply)["outcome"], "added");
            setup.push(json!({"request":{"method":"rules.add","params":params}}));
        }
        let denial = case.authorize(args()).unwrap_err();
        let outcome = if card_expected {
            assert!(
                matches!(denial, Denial::ActionRequestCreated { .. }),
                "{denial:?}"
            );
            let mut card = case.cards.filed.lock().unwrap()[0].clone();
            assert_send_card(&card);
            assert_eq!(card["scope"], expected_send_scope());
            card["expires_in_ms"] = json!(60_000);
            card["dedup_key"] = json!("req_mail_fixture");
            card["requester_ref"] = json!("req_mail_fixture");
            json!({"consent_request":{"method":"consent.request","params":card}})
        } else {
            assert_eq!(
                denial.reason_code(),
                if generic_deny {
                    "target_denied"
                } else {
                    "policy_blocked"
                }
            );
            assert!(case.cards.filed.lock().unwrap().is_empty());
            json!({"reply":crate::replies::denial_response(&denial)})
        };
        recordings["policy_cases"][name] =
            json!({"setup":setup,"action":ACTION,"args":args(),"outcome":outcome});
    }

    let f = Fixture::new(true, "approve");
    let mut unsupported = args();
    unsupported["htmlBody"] = json!("Not previewed");
    let refusal = f.authorize(unsupported.clone()).unwrap_err();
    assert_eq!(refusal.reason_code(), "email_argument_unsupported");
    recordings["refusals"]["email_argument_unsupported"] = json!({"action":ACTION,"args":unsupported,"reply":crate::replies::denial_response(&refusal)});
    let deadline = || Instant::now() + Duration::from_secs(2);
    let local = f
        .engine()
        .invoke_held(request(ACTION, args()), deadline())
        .unwrap();
    assert_eq!(
        local.transmission,
        plexus_core::TransmissionState::Sent,
        "{local:?}"
    );
    let attributes = subc_protocol::scope::FederatedAttributes::new(
        subc_protocol::scope::FederatedPeerClass::Computer,
        "a".repeat(32),
        "pairing".into(),
        "Peer".into(),
    );
    let paired_call = AuthorizationRequest::new("reserved:callosum", CONNECTION, ACTION, args())
        .with_scope(CallScope {
            owner: "reserved:callosum".into(),
            scope_ref: "fed-claim:route-one".into(),
            kind: Some("federated".into()),
            agent_id: None,
            delegates: false,
            owner_authorized: false,
            ..scope()
        })
        .with_federated_caller(
            plexus_core::federated::FederatedCaller::from_attributes(attributes).unwrap(),
        )
        .with_federated_held_reply(true);
    let paired = f.engine().invoke_held(paired_call, deadline()).unwrap();
    assert_eq!(
        paired.transmission,
        plexus_core::TransmissionState::Sent,
        "{paired:?}"
    );
    let sent = f.transport.requests();
    assert_eq!(sent.len(), 2);
    assert!(sent
        .iter()
        .all(|request| request.consent == plexus_core::transport::DispatchConsent::ApprovedCard));
    let always_allow = always_allow::recording().await;
    let filed = f.cards.filed.lock().unwrap();
    for (name, card) in [("local", &filed[0]), ("paired", &filed[1])] {
        assert_send_card(card);
        if name == "local" {
            assert_eq!(card["scope"], expected_send_scope());
        } else {
            assert!(card.get("scope").is_none(), "{card}");
        }
        assert_cingulate_contract(
            card,
            if name == "local" {
                include_str!("../../tests/fixtures/transient-preview-once-v1/local-desktop.json")
            } else {
                include_str!("../../tests/fixtures/transient-preview-once-v1/paired-desktop.json")
            },
        );
        let mut card = card.clone();
        assert!(card["expires_in_ms"].as_i64().unwrap() > 0);
        card["expires_in_ms"] = json!(60_000);
        let original_id = card["requester_ref"].as_str().unwrap();
        if card["dedup_key"] == original_id {
            card["dedup_key"] = json!("req_mail_fixture");
        }
        card["requester_ref"] = json!(if name == "local" {
            "req_mail_fixture"
        } else {
            "fedcard_mail_fixture"
        });
        recordings["consent_request"][name] = json!({"method":"consent.request","params":card});
    }

    // Apps offer a standing rule only from a card like this: one recipient, no copies.
    let single = Fixture::new(true, "pending");
    let args = json!({"to":[TO], "subject":"Status", "body":"First line.\nSecond line."});
    assert!(matches!(
        single.authorize(args),
        Err(Denial::ActionRequestCreated { .. })
    ));
    let mut card = single.cards.filed.lock().unwrap()[0].clone();
    assert_eq!(
        card["transient_preview"]["text"],
        "From: fixture@example.test\nTo: zoe@example.com\nSubject: Status\n\nFirst line.\nSecond line."
    );
    assert_eq!(card["scope"], expected_send_scope());
    card["expires_in_ms"] = json!(60_000);
    card["dedup_key"] = json!("req_mail_fixture");
    card["requester_ref"] = json!("req_mail_fixture");
    recordings["consent_request"]["local_single_recipient"] =
        json!({"method":"consent.request","params":card});
    pin_recordings(&[
        ("calls.json", recordings),
        ("always-allow.json", always_allow),
    ]);
}

fn normalize_rule(row: &mut Value, name: &str) {
    assert!(row["id"].as_str().unwrap().starts_with("plxe_"));
    row["id"] = json!(format!("plxe_fixture_{name}"));
    row["granted_at_ms"] = json!(NOW_MS);
}

fn assert_permissions_contract(row: &Value, kind: &str) {
    let vectors: [Value; 2] = [
        include_str!("../../tests/fixtures/permissions-email-scope-v1/served-list-old-reader.json"),
        include_str!("../../tests/fixtures/permissions-email-scope-v1/served-list-new-reader.json"),
    ]
    .map(|bytes| serde_json::from_str(bytes).unwrap());
    for (index, vector) in vectors.iter().enumerate() {
        let provider = vector["provider_replies"]["plexus"]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|sample| sample["email_scope"]["recipients"]["kind"] == kind)
            .unwrap();
        for field in ["module", "scope"] {
            assert_eq!(row[field], provider[field]);
        }
        let expected = &provider["email_scope"];
        let actual = &row["email_scope"];
        for field in ["computer", "method"] {
            assert_eq!(actual[field], expected[field]);
        }
        for object in ["account", "recipients"] {
            assert!(actual[object]
                .as_object()
                .unwrap()
                .keys()
                .eq(expected[object].as_object().unwrap().keys()));
        }
        assert_eq!(actual["from"], json!([actual["account"]["address"]]));
        let served = vector["reply"]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == "plexus")
            .unwrap()["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|served| served["id"] == provider["id"])
            .unwrap();
        assert_eq!(served.get("email_scope"), (index == 1).then_some(expected));
    }
}

fn pin_recordings(recordings: &[(&str, Value)]) {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/email-send-v1");
    let regenerate = std::env::var("PLEXUS_REGENERATE_EMAIL_SEND_FIXTURES").as_deref() == Ok("1");
    let mut sums = String::new();
    for (file, recording) in recordings {
        let bytes = format!("{}\n", serde_json::to_string_pretty(recording).unwrap());
        sums += &format!(
            "{}  {file}\n",
            plexus_core::jcs::sha256_hex(bytes.as_bytes())
        );
        if regenerate {
            std::fs::write(root.join(file), &bytes).unwrap();
        }
        assert_eq!(std::fs::read_to_string(root.join(file)).unwrap(), bytes);
    }
    if regenerate {
        std::fs::write(root.join("SHA256SUMS"), &sums).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(root.join("SHA256SUMS")).unwrap(),
        sums
    );
}
