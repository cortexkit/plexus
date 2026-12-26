//! A plain program of this user can tighten what the person set, and loosens
//! nothing before the person confirms it.

use super::web_search_provider_admin_tests::{count, snapshot, sql};
use super::*;
use plexus_core::{AuthorizationRequest, Denial, GrantInput};
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};

const MAIL: &str = "mail";
const SEND: &str = "send";
const READ: &str = "read_mail";
const DECLINED: Result<(), &str> = Err("operator_declined");
const HOUR: i64 = 60 * 60 * 1000;

struct Fixture {
    path: DiagnosticStorePath,
    store: Arc<PlexusStore>,
    state: Arc<ModuleState>,
    transport: Arc<MockTransport>,
}

struct Outcome {
    reply: Value,
    /// The operation and summary of every check the request asked for.
    checks: Vec<(String, String)>,
}

impl Outcome {
    fn code(&self) -> &str {
        self.reply["error"]["code"].as_str().unwrap_or("")
    }

    fn asked(&self) -> bool {
        !self.checks.is_empty()
    }
}

impl Fixture {
    fn new(label: &str) -> Self {
        let path = DiagnosticStorePath::new(label);
        let store = Arc::new(crate::test_support::open_file_store(&path));
        let schema = json!({"type":"object","properties":{
            "team":{"type":"string"},"folder":{"type":"string"}},"additionalProperties":false});
        let manifest = plexus_core::ingest_value(json!({
            "schema_version":1,"key":"mail_fixture","name":"Mailer",
            "description":"loosening fixture","reuse_path":"openapi_shim","reuse_rationale":"fixture",
            "tier":"S1","transport":{"kind":"rest_api","url":"http://127.0.0.1:0"},
            "auth":{"mode":"none"},"credential_bindings":[],
            "resource_filters":{"required":[],"optional":["folder"],"write_enabling":["team"]},
            "actions_baseline":[
                {"name":SEND,"risk":"write","words":{"to":"send email to","does":"sends email"},
                 "http":{"method":"POST","path":"/send","args_schema":schema}},
                {"name":READ,"risk":"read",
                 "http":{"method":"GET","path":"/read","args_schema":schema}}],
            "defaults":{"ask_first_risk":["write"],"rate_limit":{"calls_per_min":60}},
            "availability":"ga"
        }))
        .unwrap();
        store.upsert_manifest("system", &manifest).unwrap();
        store
            .insert_connection(
                "direct",
                MAIL,
                "mail_fixture",
                "active",
                &json!({"required":[],"write_enabling":["team"]}),
            )
            .unwrap();
        store
            .seed_catalog_from_manifest("direct", MAIL, "mail_fixture")
            .unwrap();
        for (grantee, kind) in [
            ("direct", "invoke"),
            ("direct", "connection_admin"),
            ("reserved:aft", "connection_admin"),
        ] {
            store
                .insert_grant(&GrantInput {
                    grant_id: format!("{grantee}-{kind}"),
                    principal: "direct".into(),
                    connection_id: MAIL.into(),
                    grantee_principal: grantee.into(),
                    risk_ceiling: "write".into(),
                    action_selectors: vec!["*".into()],
                    authority_kind: kind.into(),
                    expires_at: None,
                })
                .unwrap();
        }
        let transport = Arc::new(MockTransport::default());
        let state = Arc::new(ModuleState {
            health: Arc::new(health::HealthState::new()),
            runtime: ModuleRuntime::with_stub_credentials_and_mock_transport(
                Arc::clone(&store),
                Arc::new(StubCredentialSource::default()),
                Arc::clone(&transport),
            ),
        });
        Self {
            path,
            store,
            state,
            transport,
        }
    }

    /// Everything stored, apart from the audit trail a refusal adds to.
    fn stored(&self) -> Vec<(String, Vec<String>)> {
        snapshot(&self.path, false)
    }

    fn refusals(&self, operation: &str, code: &str) -> i64 {
        count(
            &self.path,
            &format!(
                "SELECT COUNT(*) FROM audit_journal WHERE gate='operator_confirmation'
                 AND decision='deny' AND outcome='refused' AND action='{operation}'
                 AND reason_code='{code}'"
            ),
        )
    }

    async fn direct(&self, body: Value, decision: Result<(), &str>) -> Outcome {
        self.send(Principal::Direct, None, body, decision, || {})
            .await
    }

    /// Serve one request, answering every check with `decision`. Each check
    /// must come before anything is written; `meanwhile` then runs, as another
    /// writer would while the person answers.
    async fn send(
        &self,
        principal: Principal,
        scope: Option<subc_protocol::scope::ScopeStamp>,
        body: Value,
        decision: Result<(), &str>,
        meanwhile: impl Fn(),
    ) -> Outcome {
        let (writer, mut frames) = mpsc::channel(4);
        let bindings = Arc::new(RouteBindings::new());
        bindings
            .insert_mode(
                7,
                3,
                principal,
                scope.as_ref().map(CallScope::from_stamp),
                derive_call_mode(scope.as_ref()),
            )
            .unwrap();
        let before = snapshot(&self.path, true);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            wire::control_flags(),
            7,
            3,
            92,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let peer = async {
            let mut checks = Vec::new();
            loop {
                let frame: Frame = recv_within(
                    frames.recv(),
                    crate::bounded::HANG_GUARD,
                    "a reply or a check",
                )
                .await;
                if frame.header.channel != 0 {
                    return Outcome {
                        reply: serde_json::from_slice(&frame.body).unwrap(),
                        checks,
                    };
                }
                let asked: OperatorConfirmRequest = serde_json::from_slice(&frame.body).unwrap();
                assert!(operator_confirmation::valid_summary(&asked.summary));
                assert_eq!(
                    snapshot(&self.path, true),
                    before,
                    "something was written before the check"
                );
                checks.push((asked.operation.unwrap(), asked.summary));
                meanwhile();
                let (kind, body) = match decision {
                    Ok(()) => (
                        FrameType::Response,
                        serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
                    ),
                    Err(code) => (
                        FrameType::Error,
                        serde_json::to_vec(&ErrorBody::new(code, "fake peer reason")).unwrap(),
                    ),
                };
                let answer = Frame::build_with_version(
                    frame.header.ver,
                    kind,
                    wire::control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    body,
                )
                .unwrap();
                assert!(bindings.control_replies.complete(answer));
            }
        };
        let handler = handle_tool_request(frame, &writer, &self.state, &bindings);
        let (result, outcome) = tokio::join!(handler, peer);
        result.unwrap();
        if let Some(method) = body["method"].as_str().filter(|_| outcome.asked()) {
            assert!(
                operator_confirmation::may_need_confirmation(method, &body["params"]),
                "ck plexus-admin would not wait for the person: {body}"
            );
        }
        outcome
    }

    /// Hold a send for the person.
    fn hold(&self) -> String {
        let request = AuthorizationRequest::new("direct", MAIL, SEND, json!({"team":"core"}));
        match self.state.runtime.engine.authorize(request) {
            Err(Denial::ActionRequestCreated { request_id }) => request_id,
            other => panic!("the send was not held: {other:?}"),
        }
    }

    fn policy(&self, action: &str, effect: &str, ends_at: Option<i64>) -> String {
        self.store
            .set_policy("direct", MAIL, action, effect, ends_at)
            .unwrap()
            .policy_id
    }
}

fn approve(request_id: &str) -> Value {
    json!({"name":"requests","arguments":{"op":"approve","request_id":request_id}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approving_a_held_call_always_asks_and_names_it() {
    let f = Fixture::new("loosening-approve");
    let id = f.hold();
    let before = f.stored();
    // The person's saved choice to skip repeated prompts covers only
    // choices they made before. A held call is a new one.
    f.state
        .runtime
        .engine
        .safety_settings()
        .apply(plexus_core::safety_settings::SafetyChoices {
            skip_repeat_choices: true,
            ..Default::default()
        });
    for (round, reason) in ["operator_declined", "operator_presence_unavailable"]
        .into_iter()
        .enumerate()
    {
        let refused = f.direct(approve(&id), Err(reason)).await;
        assert_eq!(refused.code(), "operator_confirmation_declined");
        assert_eq!(f.stored(), before, "{reason}");
        assert_eq!(
            f.refusals("requests.approve", "operator_confirmation_declined"),
            round as i64 + 1
        );
    }
    assert!(f.transport.requests().is_empty());

    let approved = f.direct(approve(&id), Ok(())).await;
    assert_eq!(
        approved.checks,
        [(
            "requests.approve".to_owned(),
            "Let a program on this computer send email with Mailer. It sends: team: core"
                .to_owned()
        )]
    );
    assert_eq!(
        approved.reply["result"]["transmission"], "completed",
        "{}",
        approved.reply
    );
    assert_eq!(f.transport.requests().len(), 1);

    let again = f.direct(approve(&id), Ok(())).await;
    assert_eq!(again.code(), "approval_consumed");
    assert!(!again.asked(), "a settled request needs no check");

    // A Fonso's call names the Fonso.
    let id = f.hold();
    sql(
        &f.path,
        "UPDATE action_requests SET agent_id='agent-plex', scope_owner='reserved:prefrontal',
             scope_ref='worker', scope_epoch=1 WHERE status='pending'",
    );
    let refused = f.direct(approve(&id), DECLINED).await;
    assert_eq!(
        refused.checks[0].1,
        "Let agent-plex send email with Mailer. It sends: team: core"
    );

    let declared = manifest::build("plexus").confirm_operations.unwrap();
    assert!(!declared.iter().any(|op| [
        "requests.approve",
        "connections.configure",
        "events.set_project"
    ]
    .contains(&op.as_str())));
}

#[test]
fn the_sentence_for_a_held_call_shows_what_fits_and_says_when_it_is_cut() {
    use crate::loosening::approve_summary;
    assert_eq!(
        approve_summary("Ada", "use “Notion” for Create page", ""),
        "Let Ada use “Notion” for Create page"
    );
    let head = "Let Ada use “Notion” for Create page. It sends: ";
    let fits = "é".repeat(200 - head.chars().count());
    let whole = approve_summary("Ada", "use “Notion” for Create page", &fits);
    assert_eq!(whole, format!("{head}{fits}"));
    let cut = approve_summary("Ada", "use “Notion” for Create page", &format!("{fits}é"));
    assert!(cut.starts_with(&format!("{head}é")) && cut.ends_with("é (shortened)"));
    let widest = approve_summary(&"c".repeat(60), &"p".repeat(300), &"a ".repeat(500));
    assert!(widest.contains(". It sends: a a a") && widest.ends_with("a (shortened)"));
    for sentence in [whole, cut, widest] {
        assert!(
            operator_confirmation::valid_summary(&sentence),
            "{sentence}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_else_approves_a_held_call_even_with_an_administration_grant() {
    let f = Fixture::new("loosening-approve-others");
    let id = f.hold();
    let before = snapshot(&f.path, true);
    let aft = || Principal::Reserved {
        module_id: "aft".into(),
    };
    let scope = || Some(crate::consent_test_support::worker_stamp("worker", 1));
    for (principal, scope) in [
        (aft(), None),
        (aft(), scope()),
        (Principal::Direct, scope()),
    ] {
        for id in [id.as_str(), "unknown"] {
            let refused = f
                .send(principal.clone(), scope.clone(), approve(id), Ok(()), || {})
                .await;
            assert_eq!(refused.code(), "approval_needs_person", "{}", refused.reply);
            assert!(!refused.asked());
        }
    }
    assert_eq!(snapshot(&f.path, true), before);
    assert!(f.transport.requests().is_empty());

    let denied = f
        .direct(
            json!({"name":"requests","arguments":{"op":"deny","request_id":id}}),
            DECLINED,
        )
        .await;
    assert_eq!(denied.reply["result"]["denied"], true, "{}", denied.reply);
    assert!(!denied.asked(), "denying only narrows");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_settled_while_the_person_verifies_is_not_sent() {
    for (change, code) in [
        ("status='cancelled'", "approval_withdrawn"),
        ("status='denied'", "approval_already_decided"),
        ("expires_at=1", "approval_expired"),
    ] {
        let f = Fixture::new("loosening-approve-race");
        let id = f.hold();
        let late = f
            .send(Principal::Direct, None, approve(&id), Ok(()), || {
                sql(&f.path, &format!("UPDATE action_requests SET {change}"));
            })
            .await;
        assert!(late.asked());
        assert_eq!(late.code(), code, "{}", late.reply);
        assert!(f.transport.requests().is_empty(), "{change}");
    }
}

fn remove(policy_id: &str) -> Value {
    json!({"method":manifest::ADMIN_REMOVE_POLICY_OP,"params":{"policy_id":policy_id}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_policy_asks_and_names_it() {
    let f = Fixture::new("loosening-remove");
    for (effect, action, summary) in [
        (
            "block",
            SEND,
            "Remove the setting that blocks calls to send email with Mailer",
        ),
        (
            "ask_first",
            READ,
            "Remove the setting that asks first before letting a Fonso use Mailer for Read_mail",
        ),
        (
            "allow",
            SEND,
            "Remove the setting that lets Fonsos send email with Mailer without asking",
        ),
    ] {
        let id = f.policy(action, effect, None);
        let before = f.stored();
        let refused = f.direct(remove(&id), DECLINED).await;
        assert_eq!(refused.code(), "operator_confirmation_declined");
        assert_eq!(
            refused.checks,
            [(
                manifest::ADMIN_REMOVE_POLICY_OP.to_owned(),
                summary.to_owned()
            )]
        );
        assert_eq!(f.stored(), before);
        assert!(
            f.refusals(
                manifest::ADMIN_REMOVE_POLICY_OP,
                "operator_confirmation_declined"
            ) > 0
        );

        let removed = f.direct(remove(&id), Ok(())).await;
        assert_eq!(
            removed.reply["result"]["removed"], true,
            "{}",
            removed.reply
        );
        let gone = f.direct(remove(&id), DECLINED).await;
        assert_eq!(gone.reply["result"]["removed"], false);
        assert!(!gone.asked(), "a removed policy needs no check");
    }
    let id = f.policy(SEND, "allow", Some(1));
    let removed = f.direct(remove(&id), DECLINED).await;
    assert_eq!(
        removed.reply["result"]["removed"], true,
        "{}",
        removed.reply
    );
    assert!(!removed.asked(), "an allow that has ended permits nothing");
}

/// Let a module read the mail through a label on the connection.
fn label(f: &Fixture, label: &str, module: &str) {
    sql(
        &f.path,
        &format!(
            "INSERT OR IGNORE INTO connection_labels(principal,connection_id,label,membership_id)
             VALUES ('direct','{MAIL}','{label}','member-{label}')"
        ),
    );
    sql(
        &f.path,
        &format!(
            "INSERT INTO label_grants(grant_id,principal,grantee_principal,label,authority_kind,
                 action_selectors,created_at_ms)
             VALUES ('lg_{label}_{module}','direct','reserved:{module}','{label}','invoke',
                 '[\"{READ}\"]',1)"
        ),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_a_label_off_asks_when_a_module_depends_on_it() {
    const OP: &str = manifest::ADMIN_LABEL_REMOVE_OP;
    let f = Fixture::new("loosening-label");
    label(&f, "mailers", "basal");
    let remove = |label: &str| json!({"method":OP,"params":{"connection_id":MAIL,"label":label}});
    let before = f.stored();
    for (answer, code) in [
        (DECLINED, "operator_confirmation_declined"),
        (
            Err("operator_presence_unavailable"),
            "operator_confirmation_unavailable",
        ),
    ] {
        let refused = f.direct(remove("mailers"), answer).await;
        assert_eq!(refused.code(), code, "{}", refused.reply);
        assert_eq!(
            refused.checks,
            [(
                OP.to_owned(),
                "Remove the label mailers from Mailer, and with it what basal may do there"
                    .to_owned()
            )]
        );
        assert_eq!(f.stored(), before);
        assert_eq!(f.refusals(OP, code), 1);
    }
    // Another module got a permission while the person read about the first.
    let late = f
        .send(Principal::Direct, None, remove("mailers"), Ok(()), || {
            label(&f, "mailers", "cingulate");
        })
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    let labels = || count(&f.path, "SELECT COUNT(*) FROM connection_labels");
    assert_eq!(labels(), 1);
    let removed = f.direct(remove("mailers"), Ok(())).await;
    assert_eq!(
        removed.checks[0].1,
        "Remove the label mailers from Mailer, and with it what basal, cingulate may do there"
    );
    assert_eq!(removed.reply["result"]["removed"], true);
    assert_eq!(labels(), 0);
    let gone = f.direct(remove("mailers"), DECLINED).await;
    assert_eq!(gone.reply["result"]["removed"], false, "{}", gone.reply);
    assert!(!gone.asked());

    // Nobody loses anything with this one.
    label(&f, "unused", "basal");
    sql(
        &f.path,
        "UPDATE label_grants SET expires_at=1 WHERE label='unused'",
    );
    let removed = f.direct(remove("unused"), DECLINED).await;
    assert_eq!(
        removed.reply["result"]["removed"], true,
        "{}",
        removed.reply
    );
    assert!(!removed.asked());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_a_connection_asks_until_it_is_revoked() {
    const OP: &str = manifest::ADMIN_DELETE_CONNECTION_OP;
    let delete =
        |apply: bool| json!({"method":OP,"params":{"connection_id":MAIL,"dry_run":!apply}});
    let f = Fixture::new("loosening-delete");
    let refused = f.direct(delete(true), DECLINED).await;
    assert_eq!(refused.code(), "connection_has_live_grants");
    assert!(!refused.asked(), "a deletion that can't happen asks nobody");

    sql(&f.path, "DELETE FROM grants");
    label(&f, "mailers", "basal");
    f.policy(SEND, "allow", None);
    f.policy(READ, "block", None);
    let before = f.stored();
    let preview = f.direct(delete(false), DECLINED).await;
    assert_eq!(preview.reply["result"]["outcome"], "would_delete");
    assert!(!preview.asked());
    let refused = f.direct(delete(true), DECLINED).await;
    assert_eq!(refused.code(), "operator_confirmation_declined");
    assert_eq!(
        refused.checks,
        [(
            OP.to_owned(),
            "Delete the connection to Mailer, and with it 2 permissions".to_owned()
        )]
    );
    assert_eq!(f.stored(), before);
    let late = f
        .send(Principal::Direct, None, delete(true), Ok(()), || {
            label(&f, "readers", "cingulate");
        })
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    assert!(f.store.connection("direct", MAIL).unwrap().is_some());
    let deleted = f.direct(delete(true), Ok(())).await;
    assert_eq!(
        deleted.checks[0].1,
        "Delete the connection to Mailer, and with it 3 permissions"
    );
    assert_eq!(deleted.reply["result"]["outcome"], "deleted");
    let gone = f.direct(delete(true), DECLINED).await;
    assert_eq!(gone.code(), "connection_not_found");
    assert!(!gone.asked());

    let f = Fixture::new("loosening-delete-revoked");
    sql(&f.path, "DELETE FROM grants");
    f.policy(SEND, "allow", None);
    assert!(f.store.revoke_connection("direct", MAIL).unwrap());
    let deleted = f.direct(delete(true), DECLINED).await;
    assert_eq!(
        deleted.reply["result"]["outcome"], "deleted",
        "{}",
        deleted.reply
    );
    assert!(!deleted.asked(), "nobody can use a revoked connection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_revokes_a_connection_only_with_the_person() {
    const OP: &str = "connections.revoke";
    let f = Fixture::new("loosening-revoke");
    let revoke = || json!({"name":"connections","arguments":{"op":"revoke","connection":MAIL}});
    let before = f.stored();
    let refused = f.direct(revoke(), DECLINED).await;
    assert_eq!(refused.code(), "operator_confirmation_declined");
    assert_eq!(
        refused.checks,
        [(
            OP.to_owned(),
            "Revoke the connection to Mailer, and with it 3 permissions".to_owned()
        )]
    );
    assert_eq!(f.stored(), before);
    assert_eq!(f.refusals(OP, "operator_confirmation_declined"), 1);
    let late = f
        .send(Principal::Direct, None, revoke(), Ok(()), || {
            f.policy(SEND, "allow", None);
        })
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    let status = || {
        let row = f.store.connection("direct", MAIL).unwrap();
        row.unwrap().status
    };
    assert_eq!(status(), "active");
    let revoked = f.direct(revoke(), Ok(())).await;
    assert_eq!(revoked.reply["result"]["revoked"], true);
    assert_eq!(status(), "revoked");
    let again = f.direct(revoke(), DECLINED).await;
    assert_eq!(again.code(), "connection_not_found", "{}", again.reply);
    assert!(!again.asked());

    // A module isn't asked; its own permission decides.
    let aft = Principal::Reserved {
        module_id: "aft".into(),
    };
    let module = f.send(aft, None, revoke(), DECLINED, || {}).await;
    assert_eq!(module.code(), "connection_admin_required");
    assert!(!module.asked());

    let declared = manifest::build("plexus").confirm_operations.unwrap();
    assert!(!declared.iter().any(|op| op == OP));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_that_changed_while_the_person_answered_is_not_removed() {
    let f = Fixture::new("loosening-remove-race");
    let id = f.policy(SEND, "ask_first", None);
    let late = f
        .send(Principal::Direct, None, remove(&id), Ok(()), || {
            f.policy(SEND, "block", None);
        })
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    let left = f.store.list_policies("direct", Some(MAIL)).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].effect, "block");
}

fn restrict(effect: &str, ends_at: Option<i64>) -> Value {
    let mut params = json!({"connection_id":MAIL,"action_selector":SEND,"effect":effect});
    if let Some(ends_at) = ends_at {
        params["expires_at"] = json!(ends_at);
    }
    json!({"method":manifest::ADMIN_SET_POLICY_OP,"params":params})
}

/// What the person is asked when a restriction gives way to one that only asks
/// first, for good or until its end.
const UNBLOCK: &str =
    "Stop blocking calls to send email with Mailer; ask first unless you always allowed it";
const UNBLOCK_UNTIL: &str =
    "Stop blocking calls to send email with Mailer; ask first only until 20";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restriction_asks_only_when_it_lets_through_what_the_stored_one_held() {
    let now = plexus_core::now_ms();
    let (soon, later) = (Some(now + HOUR), Some(now + 2 * HOUR));
    let ended = Some(now - HOUR);
    let until = Some("Only until 20");
    for (stored, effect, ends_at, asks) in [
        // A standing allow, or the setting that skips cards, can let a call
        // through that is only asked about, so asking first isn't blocking.
        (Some(("block", None)), "ask_first", None, Some(UNBLOCK)),
        (Some(("block", soon)), "ask_first", None, Some(UNBLOCK)),
        (Some(("ask_first", None)), "block", None, None),
        (Some(("block", None)), "block", soon, until),
        (
            Some(("block", None)),
            "ask_first",
            soon,
            Some(UNBLOCK_UNTIL),
        ),
        (Some(("ask_first", None)), "block", soon, until),
        (Some(("ask_first", later)), "ask_first", soon, until),
        (Some(("ask_first", soon)), "ask_first", soon, None),
        (Some(("ask_first", soon)), "block", later, None),
        // Nothing held these calls back, so an end takes nothing away.
        (Some(("block", ended)), "block", soon, None),
        (Some(("allow", None)), "ask_first", soon, None),
        (None, "block", soon, None),
    ] {
        let case = format!("{stored:?} -> {effect} {ends_at:?}");
        let f = Fixture::new("loosening-restrict");
        if let Some((effect, ends_at)) = stored {
            f.policy(SEND, effect, ends_at);
        }
        let before = f.stored();
        let first = f.direct(restrict(effect, ends_at), DECLINED).await;
        assert_eq!(first.asked(), asks.is_some(), "{case}: {}", first.reply);
        if let Some(sentence) = asks {
            assert_eq!(first.code(), "operator_confirmation_declined", "{case}");
            assert_eq!(f.stored(), before, "{case}");
            let (operation, summary) = &first.checks[0];
            assert_eq!(operation, manifest::ADMIN_SET_POLICY_OP);
            assert!(summary.starts_with(sentence), "{case}: {summary}");
            assert!(summary.contains("send email with Mailer"), "{summary}");
            let confirmed = f.direct(restrict(effect, ends_at), Ok(())).await;
            assert!(confirmed.asked(), "{case}");
        }
        let rows = f.store.list_policies("direct", Some(MAIL)).unwrap();
        assert_eq!(rows.len(), 1, "{case}");
        assert_eq!(
            (rows[0].effect.as_str(), rows[0].expires_at),
            (effect, ends_at),
            "{case}"
        );
    }
}

/// "Verify it's you" must not ask for something that then does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allow_for_listed_tools_says_what_it_does_and_never_covers_a_destructive_one() {
    let f = Fixture::new("loosening-listed-tools");
    let mut listed = serde_json::to_value(
        f.store
            .cached_manifest("mail_fixture")
            .unwrap()
            .as_ref()
            .clone(),
    )
    .unwrap();
    listed["tools"] = json!("from_server");
    listed["actions_baseline"] = json!([]);
    listed["reuse_path"] = json!("mcp_direct");
    listed["transport"] = json!({"kind":"mcp_remote","url":"https://example.invalid/mcp"});
    listed["resource_filters"] = json!({"required":[],"optional":[],"write_enabling":[]});
    f.store
        .upsert_manifest("system", &plexus_core::ingest_value(listed).unwrap())
        .unwrap();
    sql(
        &f.path,
        "UPDATE catalog_actions SET ask_first=1,
             tool_label=CASE name WHEN 'send' THEN 'destructive' ELSE 'write' END",
    );
    let allow = |action: &str| {
        json!({"method":manifest::ADMIN_SET_POLICY_OP, "params":{
            "connection_id":MAIL,"action_selector":action,"effect":"allow"}})
    };
    let refused = f.direct(allow(SEND), Ok(())).await;
    assert_eq!(refused.code(), "destructive_tool_allow_forbidden");
    assert!(!refused.asked(), "{}", refused.reply);
    assert!(f
        .store
        .list_policies("direct", Some(MAIL))
        .unwrap()
        .is_empty());

    let named = f.direct(allow(READ), Ok(())).await;
    assert_eq!(named.checks[0].1, "allow read_mail on mail");
    let all = f.direct(allow("*"), Ok(())).await;
    assert_eq!(
        all.checks[0].1,
        "Let Fonsos read with Mailer without asking. Changes still ask you first"
    );
    assert_eq!(
        f.store.list_policies("direct", Some(MAIL)).unwrap().len(),
        2
    );
}

fn set_policy(connection: &str, action: &str, effect: &str) -> Value {
    json!({"method":manifest::ADMIN_SET_POLICY_OP,"params":{
        "connection_id":connection,"action_selector":action,"effect":effect}})
}

/// A block for a name that nothing has would hold nothing, and the person would
/// believe in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_for_a_connection_or_an_action_that_does_not_exist_is_refused() {
    let f = Fixture::new("loosening-unknown-target");
    sql(
        &f.path,
        "INSERT INTO catalog_plugin_installs
             (package, version, manifest_sha256, archive_sha256, key, connection_id, generation_id)
         VALUES ('@cortexkit/plugin-team-mail','1.0.0','manifest','archive','mail_fixture','mail','g')",
    );
    let before = f.stored();
    let unknown_action = "the connection does not have that action";
    for effect in ["block", "ask_first", "allow"] {
        for (connection, action, code, message) in [
            (
                "mial",
                SEND,
                "unknown_connection",
                "there is no connection with that id; list-connections shows the ids".to_owned(),
            ),
            (
                "mial",
                "*",
                "unknown_connection",
                "there is no connection with that id; list-connections shows the ids".to_owned(),
            ),
            (MAIL, "sned", "unknown_action", unknown_action.to_owned()),
            (
                MAIL,
                "team_mail_sned",
                "unknown_action",
                unknown_action.to_owned(),
            ),
            (
                MAIL,
                "team_mail_send",
                "unknown_action",
                format!("{unknown_action}; team_mail_send is its name in code programs, here it is send"),
            ),
        ] {
            let refused = f.direct(set_policy(connection, action, effect), Ok(())).await;
            assert_eq!(
                refused.reply["error"],
                json!({"code":code,"message":message}),
                "{effect} {connection} {action}"
            );
            assert!(!refused.asked(), "nobody verifies a rule for nothing");
        }
        assert_eq!(f.stored(), before, "{effect}");
    }
    for (action, effect) in [("*", "ask_first"), (READ, "block"), (SEND, "allow")] {
        let set = f.direct(set_policy(MAIL, action, effect), Ok(())).await;
        assert_eq!(set.reply["result"]["policy"]["effect"], effect);
    }
}

/// A connection can go while the person verifies, so the write checks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_that_lost_its_connection_can_still_be_removed_but_not_set() {
    let f = Fixture::new("loosening-lost-target");
    let policy = f.policy(SEND, "allow", None);
    sql(&f.path, "UPDATE connections SET connection_id='gone'");
    let audit = |_: &plexus_core::PolicyRecord| {
        plexus_core::AuditRecord::ceremony("direct", None, Some(MAIL), "set_policy", "write", None)
    };
    let unknown = Some(plexus_core::storage::UnknownPolicyTarget::Connection);
    let set = f
        .store
        .set_policy_audited("direct", MAIL, SEND, "allow", None, &audit)
        .unwrap();
    assert_eq!(set.err(), unknown);
    let set = f
        .store
        .set_restriction_audited("direct", MAIL, SEND, "block", None, None, &audit)
        .unwrap();
    assert_eq!(set.err(), unknown);

    let remove = |confirmed: Option<&plexus_core::PolicyRecord>| {
        let audit = |_: &plexus_core::storage::PolicySummary| {
            plexus_core::AuditRecord::ceremony(
                "direct",
                None,
                Some(MAIL),
                "remove_policy",
                "write",
                None,
            )
        };
        f.store
            .remove_policy_audited("direct", &policy, confirmed, &audit)
            .unwrap()
    };
    let plexus_core::storage::LooseningWrite::NeedsCheck(stored) = remove(None) else {
        panic!("an allow is only removed with the person");
    };
    assert_eq!(
        remove(Some(&stored)),
        plexus_core::storage::LooseningWrite::Written(true)
    );
    assert!(f.store.list_policies("direct", None).unwrap().is_empty());
}

fn send_call() -> AuthorizationRequest {
    AuthorizationRequest::new("direct", MAIL, SEND, json!({"team":"core"}))
}

/// A stored "Always allow" doesn't end when the person blocks the tool or the
/// whole connection. A program that turned the block back into asking first
/// would revive it, and the next call would run without a card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_cannot_unblock_a_call_that_the_person_once_always_allowed() {
    use plexus_core::storage::target_rules::{
        NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    };
    for blocked in [SEND, "*"] {
        let f = Fixture::new("loosening-unblock");
        f.store
            .add_target_rule(
                "direct",
                MAIL,
                &NewTargetRule {
                    holder: RuleHolder::Module,
                    action: SEND.into(),
                    target: RuleTarget::Action,
                    effect: RuleEffect::Allow,
                    made_by: RuleOrigin::App,
                },
            )
            .unwrap();
        f.policy(blocked, "block", None);
        let before = f.stored();
        let refused = f.direct(restrict("ask_first", None), DECLINED).await;
        assert_eq!(
            refused.checks,
            [(manifest::ADMIN_SET_POLICY_OP.to_owned(), UNBLOCK.to_owned())],
            "{blocked}: {}",
            refused.reply
        );
        assert_eq!(refused.code(), "operator_confirmation_declined");
        assert_eq!(f.stored(), before, "{blocked}");
        let engine = &f.state.runtime.engine;
        assert_eq!(
            engine.authorize(send_call()).unwrap_err().reason_code(),
            "policy_blocked",
            "{blocked}"
        );

        let confirmed = f.direct(restrict("ask_first", None), Ok(())).await;
        assert!(confirmed.asked());
        engine
            .authorize(send_call())
            .expect("the standing allow answers a call that is only asked about");
    }
}

/// A setting for one action wins over the one for every action, and that one
/// decides again when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restriction_for_one_action_is_compared_with_the_one_for_all() {
    let now = plexus_core::now_ms();
    let (soon, later) = (Some(now + HOUR), Some(now + 2 * HOUR));
    let until = Some("Until 20");
    for (all, stored, effect, ends_at, asks) in [
        (("block", None), None, "ask_first", None, Some(UNBLOCK)),
        (("block", None), None, "ask_first", soon, until),
        (("block", None), None, "block", soon, None),
        (("block", ended_at(now)), None, "ask_first", None, None),
        (("ask_first", None), None, "ask_first", soon, None),
        // The block for every action takes over at the end of the first one.
        (
            ("block", None),
            Some(("ask_first", soon)),
            "ask_first",
            later,
            until,
        ),
        // Without the earlier setting the one for every action still holds.
        (("block", None), Some(("block", None)), "block", soon, None),
        (
            ("ask_first", None),
            Some(("block", None)),
            "block",
            soon,
            Some("Only until 20"),
        ),
    ] {
        let case = format!("all {all:?}, stored {stored:?} -> {effect} {ends_at:?}");
        let f = Fixture::new("loosening-restrict-all");
        f.policy("*", all.0, all.1);
        if let Some((effect, ends_at)) = stored {
            f.policy(SEND, effect, ends_at);
        }
        let first = f.direct(restrict(effect, ends_at), DECLINED).await;
        assert_eq!(first.asked(), asks.is_some(), "{case}: {}", first.reply);
        if let Some(sentence) = asks {
            assert!(
                first.checks[0].1.starts_with(sentence),
                "{case}: {}",
                first.checks[0].1
            );
        }
    }
}

fn ended_at(now: i64) -> Option<i64> {
    Some(now - HOUR)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_set_for_all_actions_while_the_person_answers_is_kept() {
    let f = Fixture::new("loosening-restrict-all-race");
    f.policy(SEND, "block", Some(plexus_core::now_ms() + HOUR));
    let late = f
        .send(
            Principal::Direct,
            None,
            restrict("ask_first", None),
            Ok(()),
            || {
                f.policy("*", "block", None);
            },
        )
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    assert_eq!(
        f.state
            .runtime
            .engine
            .authorize(send_call())
            .unwrap_err()
            .reason_code(),
        "policy_blocked"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restriction_that_changed_while_the_person_answered_is_kept() {
    let end = Some(plexus_core::now_ms() + HOUR);
    for changed in [
        "UPDATE policies SET effect='block', generation=generation+1",
        "DELETE FROM policies",
    ] {
        let f = Fixture::new("loosening-restrict-race");
        f.policy(SEND, "ask_first", None);
        let late = f
            .send(
                Principal::Direct,
                None,
                restrict("ask_first", end),
                Ok(()),
                || sql(&f.path, changed),
            )
            .await;
        assert_eq!(late.code(), "stale_plan", "{changed}: {}", late.reply);
        let rows = f.store.list_policies("direct", Some(MAIL)).unwrap();
        assert!(
            rows.iter()
                .all(|row| row.effect == "block" && row.expires_at.is_none()),
            "{changed}: {rows:?}"
        );
    }
}

fn configure(filters: Value) -> Value {
    json!({"name":"connections","arguments":{"op":"configure","connection":MAIL,"resource_filters":filters}})
}

fn with_required(filters: &Value) -> Value {
    let mut stored = filters.clone();
    stored["required"] = json!([]);
    stored
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filters_ask_only_when_they_let_something_new_through() {
    let off = json!({"write_enabling":[]});
    let on = json!({"write_enabling":["team"]});
    let teams = |teams: Value| json!({"write_enabling":["team"],"values":{"team":teams}});
    for (stored, requested, asks) in [
        (off.clone(), on.clone(), true),
        (on.clone(), on.clone(), false),
        (on.clone(), off.clone(), false),
        (on.clone(), teams(json!(["core"])), false),
        (teams(json!(["core"])), on.clone(), true),
        (teams(json!(["core"])), teams(json!(["core", "ops"])), true),
        (teams(json!(["core", "ops"])), teams(json!("ops")), false),
        (teams(json!("core")), teams(json!(["core"])), false),
        (teams(json!("core")), teams(json!("CORE")), true),
        (
            teams(json!(["core"])),
            json!({"write_enabling":["team"],"values":{"team":["core"],"folder":["inbox"]}}),
            false,
        ),
        (
            teams(json!(["core"])),
            json!({"write_enabling":["team"],"values":{"folder":["inbox"]}}),
            true,
        ),
    ] {
        let case = format!("{stored} -> {requested}");
        let f = Fixture::new("loosening-configure");
        f.store
            .set_connection_filters("direct", MAIL, &with_required(&stored))
            .unwrap();
        let before = f.stored();
        let first = f.direct(configure(requested.clone()), DECLINED).await;
        assert_eq!(first.asked(), asks, "{case}: {}", first.reply);
        if asks {
            assert_eq!(first.code(), "operator_confirmation_declined", "{case}");
            assert_eq!(f.stored(), before, "{case}");
            let opens_writes = stored == off;
            assert_eq!(
                first.checks,
                [(
                    "connections.configure".to_owned(),
                    format!(
                        "Loosen the resource filters of Mailer{}",
                        if opens_writes {
                            ", so that actions that change things can run"
                        } else {
                            ""
                        }
                    )
                )]
            );
            assert_eq!(
                f.refusals("connections.configure", "operator_confirmation_declined"),
                1
            );
            let confirmed = f.direct(configure(requested.clone()), Ok(())).await;
            assert!(confirmed.asked(), "{case}");
        }
        assert_eq!(
            f.store
                .connection("direct", MAIL)
                .unwrap()
                .unwrap()
                .resource_filters,
            with_required(&requested),
            "{case}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switching_write_filters_off_asks_when_a_server_lists_the_tools() {
    // A server's own write tools run without a write-enabling key, so the key
    // they had to name is a restriction that this would drop.
    let f = Fixture::new("loosening-configure-server");
    sql(
        &f.path,
        "UPDATE catalog_actions SET tool_label='changes_data' WHERE name='send'",
    );
    let outcome = f
        .direct(configure(json!({"write_enabling":[]})), DECLINED)
        .await;
    assert!(outcome.asked(), "{}", outcome.reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filters_that_changed_while_the_person_answered_are_kept() {
    let f = Fixture::new("loosening-configure-race");
    f.store
        .set_connection_filters("direct", MAIL, &json!({"required":[],"write_enabling":[]}))
        .unwrap();
    let narrower = json!({"required":[],"write_enabling":[],"values":{"folder":["inbox"]}});
    let late = f
        .send(
            Principal::Direct,
            None,
            configure(json!({"write_enabling":["team"]})),
            Ok(()),
            || {
                f.store
                    .set_connection_filters("direct", MAIL, &narrower)
                    .unwrap();
            },
        )
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    let stored = f.store.connection("direct", MAIL).unwrap().unwrap();
    assert_eq!(stored.resource_filters, narrower);
}

fn allowance(params: Value) -> Value {
    let mut params = params;
    params["provider"] = json!("tavily");
    json!({"method":manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,"params":params})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_monthly_search_limit_asks_only_when_it_is_raised_or_removed() {
    let f = Fixture::new("loosening-allowance");
    let stored = || f.store.web_search_allowance("tavily").unwrap();
    for (params, left) in [
        (json!({"count":1000,"dry_run":false}), 1000),
        (json!({"count":1000,"dry_run":false}), 1000),
        (json!({"count":900,"dry_run":false}), 900),
        (json!({"count":5000,"dry_run":true}), 900),
        (json!({"clear":true}), 900),
    ] {
        let outcome = f.direct(allowance(params.clone()), DECLINED).await;
        assert!(outcome.reply.get("result").is_some(), "{}", outcome.reply);
        assert!(!outcome.asked(), "{params}");
        assert_eq!(stored(), Some(left), "{params}");
    }
    for (params, summary, left) in [
        (
            json!({"count":2_000_000,"dry_run":false}),
            "answer 2,000,000 searches a month instead of 900",
            Some(2_000_000),
        ),
        (
            json!({"clear":true,"dry_run":false}),
            "Remove the monthly search limit of",
            None,
        ),
    ] {
        let before = stored();
        let refused = f.direct(allowance(params.clone()), DECLINED).await;
        assert_eq!(refused.code(), "operator_confirmation_declined");
        assert!(
            refused.checks[0].1.contains(summary)
                && refused.checks[0].1.to_lowercase().contains("tavily"),
            "{:?}",
            refused.checks
        );
        assert_eq!(stored(), before);
        let confirmed = f.direct(allowance(params), Ok(())).await;
        assert!(confirmed.asked());
        assert_eq!(stored(), left, "{}", confirmed.reply);
    }

    f.store.set_web_search_allowance("tavily", 10).unwrap();
    let late = f
        .send(
            Principal::Direct,
            None,
            allowance(json!({"count":20,"dry_run":false})),
            Ok(()),
            || {
                f.store.set_web_search_allowance("tavily", 5).unwrap();
            },
        )
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    assert_eq!(stored(), Some(5));
}

fn per_minute(each: u32, all: u32) -> Value {
    json!({"method":manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP,"params":{
        "backend":"tavily","per_caller_per_minute":each,"per_backend_per_minute":all,"dry_run":false}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raising_the_searches_a_minute_asks_while_no_monthly_limit_is_set() {
    let f = Fixture::new("loosening-per-minute");
    let stored = || {
        let limits = f.store.web_search_limits("tavily").unwrap();
        limits.map(|limits| (limits.per_caller_per_minute, limits.per_backend_per_minute))
    };
    // Lower limits, and the same ones again. The first are compared with the
    // default of 30 and 120.
    for (each, all) in [(30, 120), (10, 40), (10, 40)] {
        let outcome = f.direct(per_minute(each, all), DECLINED).await;
        assert!(!outcome.asked(), "{each} {all}");
        assert_eq!(stored(), Some((each, all)), "{}", outcome.reply);
    }
    for (each, all) in [(11, 40), (10, 41), (5, 1_000)] {
        let refused = f.direct(per_minute(each, all), DECLINED).await;
        assert_eq!(refused.code(), "operator_confirmation_declined");
        assert_eq!(stored(), Some((10, 40)), "{each} {all}");
    }
    let confirmed = f.direct(per_minute(60, 2_000), Ok(())).await;
    let (operation, summary) = &confirmed.checks[0];
    assert_eq!(operation, manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP);
    assert!(
        summary.to_lowercase().contains("tavily")
            && summary.ends_with(
                " answer 2,000 searches a minute, 60 for one caller, instead of 40 and 10. No monthly limit is set"
            ),
        "{summary}"
    );
    assert_eq!(stored(), Some((60, 2_000)), "{}", confirmed.reply);

    let late = f
        .send(
            Principal::Direct,
            None,
            per_minute(70, 2_000),
            Ok(()),
            || {
                let limits = plexus_core::storage::web_search_store::WebSearchLimits {
                    per_caller_per_minute: 1,
                    per_backend_per_minute: 1,
                };
                f.store.set_web_search_limits("tavily", limits).unwrap();
            },
        )
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    assert_eq!(stored(), Some((1, 1)));

    // The monthly limit caps the spending, so nobody is asked any more.
    f.store.set_web_search_allowance("tavily", 100).unwrap();
    let outcome = f.direct(per_minute(60, 2_000), DECLINED).await;
    assert!(!outcome.asked());
    assert_eq!(stored(), Some((60, 2_000)), "{}", outcome.reply);
}

/// A watch of `owner` on a repository, or on nothing in particular.
fn watch(f: &Fixture, id: &str, owner: &str, fixed_args: Value) {
    sql(
        &f.path,
        &format!(
            "INSERT INTO trigger_subscriptions(subscription_id,principal,connection_id,action,
                 cadence_s,cursor_kind,schema_hash,status,created_at_ms,fixed_args)
             VALUES ('{id}','{owner}','{MAIL}','{READ}',60,'snapshot_diff','hash','active',1,'{fixed_args}')"
        ),
    );
}

fn project_of(f: &Fixture, owner: &str, id: &str) -> Option<String> {
    f.store.subscription(owner, id).unwrap().unwrap().project_id
}

fn set_project(id: &str, project: Value) -> Value {
    json!({"name":"events","arguments":{"op":"set_project","subscription_id":id,"project_id":project}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_project_reads_a_watch_only_after_the_person_agrees() {
    let mut f = Fixture::new("loosening-project");
    Arc::get_mut(&mut f.state)
        .unwrap()
        .runtime
        .plugin_access_fleet = Some(crate::plugin_access::tests::FixtureFleet::listing(
        json!({"agents":[
            {"agentId":"a","displayName":"A"},
            {"agentId":"b","displayName":"B","project":{"id":"p1","name":"Plexus"}},
        ]}),
    ));
    let repository = json!({"owner":"cortexkit","repo":"engram"});
    watch(&f, "repo", "direct", repository.clone());
    watch(&f, "plain", "direct", json!({}));
    for (id, project, summary) in [
        (
            "repo",
            "p1",
            "Let the Fonsos of the project Plexus read the events of cortexkit/engram",
        ),
        (
            "repo",
            "p2",
            "Let the Fonsos of the project p2 read the events of cortexkit/engram",
        ),
        (
            "plain",
            "p1",
            "Let the Fonsos of the project Plexus read the events of the read_mail watch on Mailer",
        ),
    ] {
        let before = f.stored();
        let refused = f.direct(set_project(id, json!(project)), DECLINED).await;
        assert_eq!(refused.code(), "operator_confirmation_declined");
        assert_eq!(
            refused.checks,
            [("events.set_project".to_owned(), summary.to_owned())]
        );
        assert_eq!(f.stored(), before);
        assert!(f.refusals("events.set_project", "operator_confirmation_declined") > 0);
        let set = f.direct(set_project(id, json!(project)), Ok(())).await;
        assert_eq!(set.reply["result"]["project_id"], project, "{}", set.reply);
        assert_eq!(project_of(&f, "direct", id).as_deref(), Some(project));
    }
    // The same project again, no project, and a watch that doesn't exist.
    for (id, project, left) in [
        ("plain", json!("p1"), Some("p1")),
        ("plain", json!(" p1 "), Some("p1")),
        ("plain", json!(" "), None),
        ("repo", Value::Null, None),
    ] {
        let outcome = f.direct(set_project(id, project.clone()), DECLINED).await;
        assert!(outcome.reply.get("result").is_some(), "{}", outcome.reply);
        assert!(!outcome.asked(), "{id} {project}");
        assert_eq!(project_of(&f, "direct", id).as_deref(), left);
    }
    let missing = f.direct(set_project("none", json!("p1")), DECLINED).await;
    assert_eq!(missing.code(), "subscription_not_found");
    assert!(!missing.asked());

    let late = f
        .send(
            Principal::Direct,
            None,
            set_project("repo", json!("p1")),
            Ok(()),
            || {
                f.store
                    .set_subscription_project("direct", "repo", Some("p3"))
                    .unwrap();
            },
        )
        .await;
    assert_eq!(late.code(), "stale_plan", "{}", late.reply);
    assert_eq!(project_of(&f, "direct", "repo").as_deref(), Some("p3"));

    // A module still routes its own watches without a check.
    watch(&f, "aft", "reserved:aft", repository);
    let module = f
        .send(
            Principal::Reserved {
                module_id: "aft".into(),
            },
            None,
            set_project("aft", json!("p1")),
            DECLINED,
            || {},
        )
        .await;
    assert!(!module.asked(), "{}", module.reply);
    assert_eq!(
        project_of(&f, "reserved:aft", "aft").as_deref(),
        Some("p1"),
        "{}",
        module.reply
    );
}

#[test]
fn a_long_name_still_gives_a_summary_the_daemon_accepts() {
    let f = Fixture::new("loosening-long");
    let mut policy = f
        .store
        .set_policy("direct", MAIL, SEND, "ask_first", None)
        .unwrap();
    policy.connection_id = "long\u{202e}\n".repeat(80);
    policy.action_selector = "x".repeat(300);
    let action = policy.action_selector.clone();
    let [now_lifted, later_lifted] = [false, true].map(|after_end| {
        vec![plexus_core::storage::LiftedRestriction {
            stored: policy.clone(),
            after_end,
        }]
    });
    let both = [now_lifted.clone(), later_lifted.clone()].concat();
    let end = Some(plexus_core::now_ms());
    let weaker = |effect, ends_at, lifted: &[_]| {
        weaker_restriction_summary(&f.store, &action, effect, ends_at, lifted)
    };
    let mut allow = policy.clone();
    allow.effect = "allow".into();
    for summary in [
        remove_policy_summary(&f.store, &policy),
        remove_policy_summary(&f.store, &allow),
        remove_label_summary(
            &f.store,
            &policy.connection_id,
            "mailers",
            &["a-module"; 40],
        ),
        unbind_summary(&"n".repeat(300), &format!("org/{}", "r".repeat(300))),
        weaker("ask_first", None, &now_lifted),
        weaker("ask_first", end, &now_lifted),
        weaker("ask_first", end, &both),
        weaker("ask_first", Some(i64::MAX), &later_lifted),
        weaker("block", end, &later_lifted),
    ] {
        assert!(operator_confirmation::valid_summary(&summary), "{summary}");
    }
}
