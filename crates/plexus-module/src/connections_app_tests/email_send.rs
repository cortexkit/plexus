use super::*;
use plexus_core::consent_card::{ConsentCards, ElicitationCallError, ElicitationRoute};
use plexus_core::credentials::{CkcredCredentialSource, CkcredRouteError, CkcredRoutePeer};
use plexus_core::email::Recipients;
use plexus_core::scope::CallScope;
use plexus_core::storage::email_rules::ReviewedAccount;
use plexus_core::storage::target_rules::{
    NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::{AuditActor, CatalogActionInput, GrantInput};
use plexus_core::{AuthorizationRequest, Denial, GovernanceEngine, MockResponse, MockTransport};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const OWNER: &str = "direct";
const CONNECTION: &str = "gmail-work";
const ACTION: &str = "send_message";
const AGENT: &str = "agent-mail";
const CREDENTIAL: &str = "oauth:google-workspace:work";
const ACCOUNT: &str = "google-account-ana";
const ADDRESS: &str = "ana@work.example";
const TO: &str = "zoe@example.com";
const COMPUTER: &str = "0123456789abcdef0123456789abcdef";

struct Vault(
    Mutex<(String, Option<String>)>,
    std::sync::atomic::AtomicBool,
);

impl CkcredRoutePeer for Vault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        let mut bound = self.0.lock().unwrap();
        match method {
            "credential.list_scoped" => {
                assert_eq!(params, json!({}));
                let mut row = json!({"id": CREDENTIAL, "type": "oauth", "state": "active",
                    "provider":"google-workspace", "categories":["connector"], "incarnation":"fixture",
                    "record_version":1, "account_id":bound.0});
                if let Some(address) = &bound.1 {
                    row["email"] = json!(address);
                }
                Ok(json!({"result":{"credentials":[row]}}))
            }
            "credential.get_scoped" => {
                assert_eq!(params, json!({"credential_id": CREDENTIAL}));
                if self.1.load(std::sync::atomic::Ordering::Relaxed) {
                    bound.1 = None;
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
}

impl ElicitationRoute for Cards {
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
        if method == "consent.await" && self.choice == "pending" {
            return Err(ElicitationCallError::NotSent);
        }
        let card = filed.last().unwrap();
        let mut reply = json!({"elicitation_id":params["elicitation_id"],"kind":"consent",
            "state":if self.choice == "pending" { "pending" } else { "answered" },
            "answered_choice_id":self.choice, "args_digest":card["args_digest"], "requester_ref":card["requester_ref"]});
        if let Some(preview) = card.get("transient_preview") {
            let content = json!({"label": preview["label"], "text": preview["text"]});
            reply["preview_digest"] = json!(plexus_core::jcs::sha256_hex(
                &plexus_core::jcs::canonicalize(&content).unwrap()
            ));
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
             "targets":[{"pointer":"/to","kind":"email"},{"pointer":"/cc","kind":"email","optional":true},
                        {"pointer":"/bcc","kind":"email","optional":true}],
             "args_allowed":["to","cc","bcc","subject","body","includeSignature"],"args_fixed":{"includeSignature":false}},
            {"name":"reply","risk":"write","email_send":true,"unavailable":"email_route_unverified"},
            {"name":"forward","risk":"write","email_send":true,"unavailable":"email_route_unverified"}
        ],"defaults":{"ask_first_risk":["write"]},"availability":"ga"})
}

impl Fixture {
    fn new(transient: bool, choice: &'static str) -> Self {
        let scratch = Scratch::database("email-send");
        let store = PlexusStore::open(&plexus_core::storage::plexus_store_descriptor(
            scratch.to_str().unwrap(),
        ))
        .unwrap();
        store
            .upsert_manifest("system", &plexus_core::ingest_value(manifest()).unwrap())
            .unwrap();
        store
            .insert_connection(OWNER, CONNECTION, "gmail", "active", &json!({}))
            .unwrap();
        let generation = store
            .connection(OWNER, CONNECTION)
            .unwrap()
            .unwrap()
            .generation;
        assert!(store
            .rebind_credential_reference(OWNER, CONNECTION, generation, CREDENTIAL)
            .unwrap());
        for name in [ACTION, "reply", "forward"] {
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
        let vault = Arc::new(Vault(
            Mutex::new((ACCOUNT.into(), Some(ADDRESS.into()))),
            false.into(),
        ));
        let transport = Arc::new(MockTransport::default());
        transport.set_response(MockResponse::Success(json!({"id":"sent-mail"})));
        let cards = Arc::new(Cards {
            transient,
            choice,
            filed: Mutex::default(),
        });
        let mut rig = Rig::with_store(store);
        let state = Arc::get_mut(&mut rig.state).unwrap();
        state.runtime.machine_id = Some(COMPUTER.into());
        state.runtime.engine = GovernanceEngine::new(
            state.runtime.store.clone(),
            Arc::new(CkcredCredentialSource::new(vault.clone()))
                as Arc<dyn plexus_core::credentials::CredentialSource>,
            transport.clone() as Arc<dyn plexus_core::Transport>,
        )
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

    fn add(&self, recipients: &Recipients, effect: RuleEffect) -> String {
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
            )
            .unwrap()
            .unwrap()[0]
            .rule_id
            .clone()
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

fn assert_send_card(card: &Value, transient: bool) {
    let mut fixed = args();
    fixed["includeSignature"] = json!(false);
    assert_eq!(
        card["args_digest"],
        plexus_core::jcs::jcs_sha256(&fixed).unwrap()
    );
    let text = "From: ana@work.example\nTo: zoe@example.com\nCc: sam@example.com\nBcc: lee@example.com\nSubject: Status\n\nFirst line.\nSecond line.";
    let mut approve = json!({"id":"approve","label":"Send","effect":"grant"});
    if transient {
        approve["once"] = json!(true);
        assert_eq!(
            card["transient_preview"],
            json!({"label":"What it sends","text":text,"complete":true})
        );
        assert!(card.get("preview").is_none());
    } else {
        assert_eq!(card["preview"]["text"], text);
        assert!(card.get("transient_preview").is_none());
    }
    assert_eq!(
        card["options"],
        json!([approve, {"id":"deny","label":"Don't send","effect":"decline"}])
    );
    assert_eq!(card["default"], "deny");
    assert!(card["facts"]
        .as_array()
        .unwrap()
        .contains(&json!({"label":"Signature","value":"None added"})));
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
        let sampled_preview = plexus_core::consent_card::TransientPreview {
            label: "Email",
            text: preview["text"].as_str().unwrap().into(),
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
    assert_send_card(&f.cards.filed.lock().unwrap()[0], true);
}

#[test]
fn policy_allow_and_legacy_rules_do_not_skip_the_ordinary_send_card() {
    let f = Fixture::new(false, "pending");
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
    assert_send_card(&f.cards.filed.lock().unwrap()[0], false);
    assert_eq!(f.count("reservations"), 0);
}

#[test]
fn legacy_request_approval_cannot_send_without_the_complete_card() {
    let f = Fixture::new(false, "pending");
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
fn standing_email_rules_cover_each_recipient_and_block_wins_a_specificity_tie() {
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
            &Recipients::Exact("outsider@elsewhere.com".into()),
            RuleEffect::Deny,
        );
        assert_eq!(
            f.authorize(mixed).unwrap_err().reason_code(),
            "target_denied"
        );
        assert_eq!(f.cards.filed.lock().unwrap().len(), cards);
        // A replaced sign-in no longer matches even an explicit anyone allow.
        f.vault.0.lock().unwrap().0 = "different-google-sub".into();
        assert!(matches!(
            f.authorize(json!({"to":[TO]})),
            Err(Denial::ActionRequestCreated { .. })
        ));
    }
}

#[test]
fn unverified_senders_and_incomplete_previews_are_not_sent() {
    let f = Fixture::new(true, "approve");
    f.vault.0.lock().unwrap().1 = None;
    assert_eq!(
        f.authorize(args()).unwrap_err().reason_code(),
        "email_sender_unverified"
    );
    f.vault.0.lock().unwrap().1 = Some(ADDRESS.into());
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
    f.vault.1.store(true, std::sync::atomic::Ordering::Relaxed);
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
fn revoked_email_allow_stays_revoked_after_restoring_the_pre_revoke_database() {
    let f = Fixture::new(true, "pending");
    let id = f.add(&Recipients::Anyone, RuleEffect::Allow);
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
    f.vault.0.lock().unwrap().0 = "replacement-sub".into();
    let changed = app_ops::answer_check(&mut f.rig, id, &check, None).await;
    refused(&changed, "email_scope_changed");
    assert_eq!(
        body(&changed)["detail"]["entries"],
        json!([{"connection_id":CONNECTION,"reason":"account_changed"}])
    );
    assert_eq!(f.store().list_email_rules(OWNER, None).unwrap().len(), 4);
    f.vault.0.lock().unwrap().0 = ACCOUNT.into();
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
    let filed = f.cards.filed.lock().unwrap();
    for (name, card) in [("local", &filed[0]), ("paired", &filed[1])] {
        assert_send_card(card, true);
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
    pin_recordings(recordings);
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

fn pin_recordings(recordings: Value) {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/email-send-v1");
    let file = "calls.json";
    let bytes = format!("{}\n", serde_json::to_string_pretty(&recordings).unwrap());
    let sum = format!(
        "{}  {file}\n",
        plexus_core::jcs::sha256_hex(bytes.as_bytes())
    );
    if std::env::var("PLEXUS_REGENERATE_EMAIL_SEND_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(root.join(file), &bytes).unwrap();
        std::fs::write(root.join("SHA256SUMS"), &sum).unwrap();
    }
    assert_eq!(std::fs::read_to_string(root.join(file)).unwrap(), bytes);
    assert_eq!(
        std::fs::read_to_string(root.join("SHA256SUMS")).unwrap(),
        sum
    );
}
