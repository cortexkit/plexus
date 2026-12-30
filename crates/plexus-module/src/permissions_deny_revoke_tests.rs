//! Removing a standing denial ("Don't allow" rule) needs the device check.
//!
//! A direct `permissions.revoke` of a denial asks with `operator.confirm`
//! naming `permissions.unblock`, an operation the manifest does not list in
//! `confirm_operations`, so the daemon always asks the person. A revoke from
//! Approvals (`reserved:cingulate`) was already checked there and is not asked
//! again. A `grant-revoke/v1` event removes a denial only when it carries
//! `check: "device"`; otherwise the denial stays and is confirmed
//! `check_required`.
//!
//! Approvals' samples are vendored in
//! `tests/fixtures/permissions-deny-revoke-v1/`; Service Connections' own
//! cases are recorded in `tests/fixtures/permissions-deny-revoke-plexus-v1/`.
use super::rule_tests::{add, seed_mail, MAIL};
use super::*;
use plexus_core::manifest::TargetKind;
use plexus_core::storage::target_rules::{RuleEffect, RuleHolder, RuleOrigin, RuleTarget};
use plexus_core::targets::TargetScope;
use sha2::{Digest, Sha256};

const VENDORED: &str = "permissions-deny-revoke-v1";
const OWN: &str = "permissions-deny-revoke-plexus-v1";
const AGENT: &str = "agent-alf";
const COMPUTER: &str = "0123456789abcdef0123456789abcdef";
/// The rows' `granted_at_ms` in Approvals' samples, earlier than every
/// sample revoke's `requested_at_ms`.
const GRANTED_AT: i64 = 1_000_000;
const UNBLOCK: &str = "permissions.unblock";
const DECLINED: DaemonAnswer = DaemonAnswer::Refuse(
    subc_protocol::error_codes::OPERATOR_DECLINED,
    "The person declined.",
);
const CHECK_FAILED: DaemonAnswer = DaemonAnswer::Refuse(
    "operator_presence_unavailable",
    "The device check could not complete.",
);

struct Guard {
    state: Arc<ModuleState>,
    store: Arc<PlexusStore>,
    scratch: Scratch,
}

/// A file-backed store, so the rule revocation journal exists beside it,
/// with the mail connection the rules apply to.
fn guard() -> Guard {
    let scratch = Scratch::database("deny-revoke");
    let store = Arc::new(plexus_core::test_scratch::open_store(&descriptor(&scratch)).unwrap());
    seed_mail(&store, "direct");
    let (mut state, _) = state_for(store.clone());
    // Email rule rows name the computer that sends the mail.
    Arc::get_mut(&mut state).unwrap().runtime.machine_id = Some(COMPUTER.into());
    Guard {
        state,
        store,
        scratch,
    }
}

/// A generic rule for the agent on mail to `domain`, renamed to the sample's
/// synthetic `id` and dated `GRANTED_AT`.
fn rule(g: &Guard, id: &str, effect: RuleEffect, domain: &str) {
    let made = add(
        &g.store,
        "direct",
        RuleHolder::Agent(AGENT.into()),
        RuleTarget::Target {
            kind: TargetKind::Email,
            scope: TargetScope::Domain,
            value: domain.into(),
        },
        effect,
        RuleOrigin::App,
    );
    let changed = sql(&g.scratch)
        .execute(
            "UPDATE target_rules SET rule_id=?1, created_at_ms=?2 WHERE rule_id=?3",
            rusqlite::params![id, GRANTED_AT, made],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// A Gmail rule row; `effect` is `allow` or `block` (the stored denial).
fn email_rule(g: &Guard, id: &str, effect: &str) {
    sql(&g.scratch)
        .execute(
            "INSERT INTO email_rules (rule_id, owner, connection_id, agent_id, credential_id,
                account_id, address, actions_json, recipient_kind, recipient_value, effect,
                created_at_ms)
             VALUES (?1, 'direct', ?2, ?3, 'cred-1', 'acct-1', 'sender@example.test',
                '[\"send_message\"]', 'domain', 'example.test', ?4, ?5)",
            rusqlite::params![id, MAIL, AGENT, effect, GRANTED_AT],
        )
        .unwrap();
}

async fn operator_question(g: &Guard, id: &str) -> Value {
    let response = route_call_answering_with_words(
        &g.state,
        Principal::Direct,
        CallMode::Classic,
        revoke_request(id),
        DECLINED,
        true,
    )
    .await;
    assert_eq!(response.prompts.len(), 1, "{}", response.body);
    response.prompts.into_iter().next().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_questions_for_removing_standing_permissions() {
    use crate::operator_question_tests::{check, record};
    let g = guard();
    let put = |holder, effect| {
        add(
            &g.store,
            "direct",
            holder,
            RuleTarget::Action,
            effect,
            RuleOrigin::App,
        )
    };
    let holder = RuleHolder::Agent(AGENT.into());
    let allow = put(holder.clone(), RuleEffect::Allow);
    record(&operator_question(&g, &allow).await, "ask_take_back_tool");
    let deny = put(holder, RuleEffect::Deny);
    let prompt = operator_question(&g, &deny).await;
    assert_eq!(prompt["operation"], UNBLOCK);
    record(&prompt, "ask_lift_deny"); // An Always allow is already present.

    use super::rule_tests::DRAFT;
    g.store
        .set_policy("direct", MAIL, DRAFT, "block", None)
        .unwrap();
    let blocked = operator_question(&g, &deny).await;
    assert!(blocked.get("words").is_none());
    assert!(blocked["summary"]
        .as_str()
        .unwrap()
        .starts_with("Remove the \"Don't allow\" rule "));
    g.store
        .set_policy("direct", MAIL, DRAFT, "ask_first", None)
        .unwrap();
    check(&operator_question(&g, &deny).await, "ask_lift_deny");
    let program = put(RuleHolder::Module, RuleEffect::Allow);
    assert!(operator_question(&g, &program).await.get("words").is_none());
    put(RuleHolder::AnyLocal, RuleEffect::Deny);
    assert!(operator_question(&g, &deny).await.get("words").is_none());
    federated_denial(&g, "plxf_deny");
    assert!(operator_question(&g, "plxf_deny")
        .await
        .get("words")
        .is_none());

    for (id, effect, code) in [
        ("plxe_allow", "allow", "ask_take_back_email"),
        ("plxe_block", "block", "ask_lift_deny_email"),
    ] {
        email_rule(&g, id, effect);
        sql(&g.scratch).execute("UPDATE email_rules SET recipient_kind='exact', recipient_value='cedar@example.test' WHERE rule_id=?1", [id]).unwrap();
        record(&operator_question(&g, id).await, code);
    }
    sql(&g.scratch)
        .execute(
            "UPDATE email_rules SET actions_json='[1]' WHERE rule_id='plxe_block'",
            [],
        )
        .unwrap();
    record(
        &operator_question(&g, "plxe_block").await,
        "ask_remove_unreadable",
    );
}

/// A paired computer's standing denial of web search.
fn federated_denial(g: &Guard, id: &str) {
    sql(&g.scratch)
        .execute(
            "INSERT INTO federated_rows
                (id,peer_fingerprint,pairing_id,peer_class,selector,claim_kind,
                 canonical_claim_identity,owner_principal,subject,scope,claim_json,peer_name,
                 effect,granted_at_ms,card_ref,card_refs_json)
             VALUES (?1,?2,'pairing-1','computer','claimless','','','','web_search','read',NULL,
                 'Juniper','deny',?3,?4,?5)",
            rusqlite::params![
                id,
                "a".repeat(32),
                GRANTED_AT,
                format!("el_{id}"),
                json!([format!("el_{id}")]).to_string()
            ],
        )
        .unwrap();
}

/// Ids of every live rule and federated row.
fn live(g: &Guard) -> BTreeSet<String> {
    sql(&g.scratch)
        .prepare(
            "SELECT rule_id FROM target_rules WHERE revoked_at_ms IS NULL
             UNION SELECT rule_id FROM email_rules WHERE revoked_at_ms IS NULL
             UNION SELECT id FROM federated_rows",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The rule revocation journal: one line per removed rule.
fn journal(g: &Guard) -> String {
    std::fs::read_to_string(g.scratch.path().with_file_name("rule-revocations.jsonl"))
        .unwrap_or_default()
}

fn revoke_request(id: &str) -> Value {
    json!({"method": "permissions.revoke", "params": {"id": id}})
}

/// Apply one `grant-revoke/v1` event body through the bus consumer's handler
/// and return its confirmation body.
async fn apply_event(g: &Guard, event: &Value) -> Value {
    let revoke = serde_json::from_value(event.clone()).unwrap();
    let confirmation = crate::bus_revokes::apply_revoke(&g.state, revoke)
        .await
        .unwrap();
    serde_json::to_value(confirmation).unwrap()
}

/// A confirmation without `applied_at_ms`, which is the guard's clock.
fn timeless(mut confirmation: Value) -> Value {
    let applied = confirmation
        .as_object_mut()
        .unwrap()
        .remove("applied_at_ms");
    assert!(applied.is_some_and(|at| at.is_i64()), "{confirmation}");
    confirmation
}

fn row_of<'a>(rows: &'a Value, id: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("{id} is not listed: {rows}"))
}

/// The summary the contract asks for, built from the row as listed.
fn denial_summary_of(row: &Value) -> String {
    format!(
        "Remove the \"Don't allow\" rule \"{}\" for {} in Service Connections",
        row["scope_label"].as_str().unwrap(),
        row["holder"]["label"].as_str().unwrap()
    )
}

fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Every file named in the directory's `SHA256SUMS` has that digest; returns
/// the `SHA256SUMS` bytes.
fn check_sums(name: &str) -> Vec<u8> {
    let directory = fixture_dir(name);
    let sums = std::fs::read(directory.join("SHA256SUMS")).unwrap();
    let lines = std::str::from_utf8(&sums)
        .unwrap()
        .lines()
        .collect::<Vec<_>>();
    assert!(!lines.is_empty());
    for line in lines {
        let (digest, file) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(directory.join(file)).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            digest,
            "{name}/{file}"
        );
    }
    sums
}

fn vendored_cases() -> Value {
    serde_json::from_slice(&std::fs::read(fixture_dir(VENDORED).join("cases.json")).unwrap())
        .unwrap()
}

#[test]
fn vendored_samples_match_their_checksums() {
    let sums = check_sums(VENDORED);
    assert_eq!(
        format!("{:x}", Sha256::digest(sums)),
        "ba1c3b67ec1746249355b865ac244db9217396c98b81881d244386a486a1ab4c"
    );
}

#[test]
fn unblock_is_never_a_silently_confirmed_operation() {
    let manifest = crate::manifest::build("plexus");
    let silent = manifest.confirm_operations.unwrap_or_default();
    assert!(silent
        .iter()
        .any(|name| name == plexus_core::permissions::REVOKE_METHOD));
    assert!(!silent.iter().any(|name| name == UNBLOCK));
    assert_eq!(crate::permissions::UNBLOCK_OPERATION, UNBLOCK);
    // Only Approvals sends the `check` member, so only Approvals declares it.
    let wire = serde_json::to_value(crate::manifest::build("plexus")).unwrap();
    assert!(!wire["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .iter()
        .any(|token| token == "deny-revoke-check/v1"));
}

/// Approvals' holder rows: `plxr_allow` is an allow and every other id is a
/// denial. Service Connections lists no `effect` other than `deny`, so the
/// sample's unknown-effect row `plxr_hold` is held as a denial.
fn vendored_guard() -> Guard {
    let g = guard();
    rule(&g, "plxr_allow", RuleEffect::Allow, "anyone.example.test");
    for (index, id) in [
        "plxr_deny",
        "plxr_hold",
        "plxr_deny_long_1",
        "plxr_deny_long_2",
        "plxr_deny_long_3",
        "plxr_deny_long_4",
        "plxr_fleet_deny",
    ]
    .into_iter()
    .enumerate()
    {
        rule(
            &g,
            id,
            RuleEffect::Deny,
            &format!("deny-{index}.example.test"),
        );
    }
    g
}

/// The page can name a row that is gone, or one of a kind that this version
/// doesn't know. The three ways in say the same about it, and nobody is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_way_in_gives_the_same_answer_for_a_row_that_is_not_there() {
    for (id, outcome) in [
        ("plx_absent", "not_found"),
        ("plxr_absent", "not_found"),
        ("plxe_absent", "not_found"),
        ("plxf_absent", "not_found"),
        ("fleet-allow:absent:0", "not_found"),
        // Nothing on this computer can take it back, whether it's still there or not.
        ("fleet-deny:absent:0", "lift_required"),
        ("plxg_a_later_kind", "not_found"),
        ("plxr", "not_found"),
    ] {
        let g = vendored_guard();
        let before = live(&g);
        for principal in [Principal::Direct, reserved("cingulate")] {
            let answered = route_call_answering(
                &g.state,
                principal,
                CallMode::Classic,
                revoke_request(id),
                DECLINED,
            )
            .await;
            assert!(answered.prompts.is_empty(), "{id}: {:?}", answered.prompts);
            let reply = answered.reply();
            let said = match &reply["error"]["code"] {
                Value::Null => &reply["result"]["outcome"],
                code => code,
            };
            assert_eq!(said, outcome, "{id}: {reply}");
        }
        let event = json!({"revoke_id": "revoke-example", "module": "plexus", "grant_id": id,
            "requested_at_ms": GRANTED_AT + 1, "check": "device"});
        assert_eq!(apply_event(&g, &event).await["outcome"], outcome, "{id}");
        assert_eq!(live(&g), before, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vendored_cases_replay_through_the_guard_handlers() {
    let cases = vendored_cases();
    let mut replayed = 0;
    for (name, case) in cases["cases"].as_object().unwrap() {
        let Some(calls) = case["provider_calls"].as_array() else {
            continue;
        };
        // Approvals' own calls arrive from reserved:cingulate after its
        // device check, so the guard asks nothing and removes the row.
        let g = vendored_guard();
        for call in calls
            .iter()
            .filter(|call| call["method"] == "permissions.revoke")
        {
            assert_eq!(call["module"], "plexus");
            let id = call["params"]["id"].as_str().unwrap();
            let answered = route_call_answering(
                &g.state,
                reserved("cingulate"),
                CallMode::Classic,
                revoke_request(id),
                DECLINED,
            )
            .await;
            assert!(
                answered.prompts.is_empty(),
                "{name}: {:?}",
                answered.prompts
            );
            assert_eq!(
                answered.reply(),
                json!({"result": {"outcome": "revoked"}}),
                "{name}: {id}"
            );
            assert!(!live(&g).contains(id), "{name}: {id}");
            replayed += 1;
        }

        // The durable events, in the order they were published, on a guard
        // that has not seen the direct calls.
        let g = vendored_guard();
        let mut events = Vec::new();
        if let Some(earlier) = case.get("earlier_revoke") {
            events.push((earlier.clone(), case.get("earlier_confirmation").cloned()));
        }
        for event in case["published"].as_array().unwrap() {
            events.push((event.clone(), None));
        }
        for (event, recorded) in events {
            let id = event["grant_id"].as_str().unwrap();
            let expected = if id == "plxr_allow" || event["check"] == "device" {
                "revoked"
            } else {
                "check_required"
            };
            let confirmation = timeless(apply_event(&g, &event).await);
            assert_eq!(
                confirmation,
                json!({"revoke_id": event["revoke_id"], "grant_id": id, "outcome": expected}),
                "{name}: {event}"
            );
            if let Some(recorded) = recorded {
                assert_eq!(confirmation, timeless(recorded), "{name}");
            }
            assert_eq!(
                live(&g).contains(id),
                expected == "check_required",
                "{name}"
            );
            replayed += 1;
        }
    }
    assert!(replayed > 40, "only {replayed} guard steps replayed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vendored_unchecked_event_keeps_the_denial_listed_unchanged() {
    let case = &vendored_cases()["cases"]["guard-confirms-check-required"];
    let recorded = &case["confirmation"];
    let pending = row_of(
        &case["inventory_revoke_pending"]["modules"][0]["grants"],
        "plxr_deny",
    );
    let g = vendored_guard();
    let before = list(&g.state, json!({})).await;
    let event = json!({
        "revoke_id": recorded["revoke_id"], "module": "plexus", "grant_id": recorded["grant_id"],
        "granted_at_ms": GRANTED_AT,
        "requested_at_ms": pending["revoke_pending"]["requested_at_ms"],
    });
    let confirmation = apply_event(&g, &event).await;
    assert_eq!(timeless(confirmation), timeless(recorded.clone()));
    let after = list(&g.state, json!({})).await;
    assert_eq!(after, before);
    assert_eq!(row_of(&after, "plxr_deny")["effect"], "deny");
}

/// Catches a removal that is ignored because the permission was given while the
/// clock was a day ahead, or seconds before the clock was set back a little.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_that_waited_wins_unless_the_permission_was_given_again() {
    let asked = plexus_core::storage::now_ms() - 120_000;
    for (given, outcome) in [
        (asked + 86_400_000, "revoked"),
        (asked + 5_000, "revoked"),
        (asked + 60_000, "kept_regranted"),
    ] {
        let g = guard();
        rule(&g, "plxr_allow", RuleEffect::Allow, "example.test");
        email_rule(&g, "plxe_allow", "allow");
        federated_denial(&g, "plxf_deny");
        g.store
            .insert_connection("direct", "exa", "exa_rest", "active", &json!({}))
            .unwrap();
        g.store
            .insert_grant(&plexus_core::storage::GrantInput {
                grant_id: "exa".into(),
                principal: "direct".into(),
                connection_id: "exa".into(),
                grantee_principal: "reserved:broca".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["search".into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
        sql(&g.scratch)
            .execute_batch(&format!(
                "UPDATE target_rules SET created_at_ms={given};
                 UPDATE email_rules SET created_at_ms={given};
                 UPDATE federated_rows SET granted_at_ms={given};
                 UPDATE grants SET created_at_ms={given};"
            ))
            .unwrap();
        let search = plexus_core::permissions::list(&g.store, None, asked)
            .unwrap()
            .iter()
            .map(|row| row.to_wire())
            .find(|row| row["scope"] == "web_search")
            .unwrap();
        for id in [
            "plxr_allow",
            "plxe_allow",
            "plxf_deny",
            search["id"].as_str().unwrap(),
        ] {
            let event = json!({"revoke_id": "revoke-example", "module": "plexus",
                "grant_id": id, "requested_at_ms": asked, "check": "device"});
            assert_eq!(
                apply_event(&g, &event).await["outcome"],
                outcome,
                "{id} given {} ms later",
                given - asked
            );
        }
    }
}

/// Record one direct `permissions.revoke` as the caller receives it: the
/// `operator.confirm` request the daemon saw, how it answered, and the reply
/// frame's type and exact body.
async fn direct_case(g: &Guard, id: &str, answer: DaemonAnswer) -> Value {
    let request = revoke_request(id);
    let answered = route_call_answering(
        &g.state,
        Principal::Direct,
        CallMode::Classic,
        request.clone(),
        answer,
    )
    .await;
    let daemon_answer = match answer {
        _ if answered.prompts.is_empty() => Value::Null,
        DaemonAnswer::Confirm => json!({"result": "confirmed"}),
        DaemonAnswer::Refuse(code, message) => json!({"error": {"code": code, "message": message}}),
    };
    json!({
        "route": {"principal": "direct", "call_mode": "classic"},
        "request": request,
        "operator_confirm": answered.prompts.first(),
        "daemon_answer": daemon_answer,
        "reply_frame_type": format!("{:?}", answered.frame_type),
        "reply_body": answered.body,
        "row_still_listed": live(g).contains(id),
    })
}

/// Record one `grant-revoke/v1` event applied by the bus consumer, with the
/// guard's listing before and after.
async fn event_case(g: &Guard, event: Value) -> Value {
    let id = event["grant_id"].as_str().unwrap().to_owned();
    let listed = !id.starts_with("plxf_");
    let before = if listed {
        list(&g.state, json!({})).await
    } else {
        Value::Null
    };
    let confirmation = timeless(apply_event(g, &event).await);
    let after = if listed {
        list(&g.state, json!({})).await
    } else {
        Value::Null
    };
    json!({
        "event": event,
        "confirmation": confirmation,
        "inventory_before": before,
        "inventory_after": after,
        "row_still_listed": live(g).contains(&id),
    })
}

fn event(revoke_id: &str, id: &str, checked: bool) -> Value {
    let mut event = json!({"revoke_id": revoke_id, "module": "plexus", "grant_id": id,
        "granted_at_ms": GRANTED_AT, "requested_at_ms": 1_060_000});
    if checked {
        event["check"] = json!("device");
    }
    event
}

/// The rows of Service Connections' own cases: a generic allow and denial
/// and a Gmail Block row, plus, when `federated`, a paired computer's denial.
/// Listing federated rows needs the pairing's liveness, so cases that list
/// the inventory use a guard without one.
fn own_guard(federated: bool) -> Guard {
    let g = guard();
    rule(&g, "plxr_allow", RuleEffect::Allow, "anyone.example.test");
    rule(&g, "plxr_deny", RuleEffect::Deny, "example.test");
    email_rule(&g, "plxe_block", "block");
    if federated {
        federated_denial(&g, "plxf_deny");
    }
    g
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_cases_check_denials_and_match_the_recorded_samples() {
    let mut cases = serde_json::Map::new();
    let listed = list(&own_guard(false).state, json!({})).await;

    // A denial gets the device check, bound to the row as listed.
    let g = own_guard(false);
    let case = direct_case(&g, "plxr_deny", DaemonAnswer::Confirm).await;
    let prompt = &case["operator_confirm"];
    assert_eq!(prompt["operation"], UNBLOCK);
    assert_eq!(prompt["kind"], "operation");
    assert_eq!(
        prompt["summary"],
        denial_summary_of(row_of(&listed, "plxr_deny"))
    );
    assert_eq!(case["reply_body"], r#"{"result":{"outcome":"revoked"}}"#);
    assert_eq!(case["row_still_listed"], false);
    cases.insert("direct-revoke-deny-checked".into(), case);

    // A declined check and one that could not complete both refuse with
    // operator_confirmation_declined and change and journal nothing.
    for (name, answer) in [
        ("direct-revoke-deny-declined", DECLINED),
        ("direct-revoke-deny-check-unavailable", CHECK_FAILED),
    ] {
        let g = own_guard(false);
        let rows = live(&g);
        let case = direct_case(&g, "plxr_deny", answer).await;
        assert_eq!(case["operator_confirm"]["operation"], UNBLOCK, "{name}");
        assert_eq!(case["reply_frame_type"], "Response", "{name}");
        let reply: Value = serde_json::from_str(case["reply_body"].as_str().unwrap()).unwrap();
        assert_eq!(
            reply["error"]["code"], "operator_confirmation_declined",
            "{name}"
        );
        if name == "direct-revoke-deny-check-unavailable" {
            assert_eq!(
                reply["error"]["detail"]["causes"],
                json!([
                    {"code":"check_not_completed","group":"permission","started":"no"}
                ])
            );
        } else {
            assert!(reply["error"].get("detail").is_none());
        }
        assert_eq!(live(&g), rows, "{name}");
        assert_eq!(journal(&g), "", "{name}");
        cases.insert(name.into(), case);
    }

    // A Gmail Block row is a denial too.
    let g = own_guard(false);
    let case = direct_case(&g, "plxe_block", DaemonAnswer::Confirm).await;
    assert_eq!(case["operator_confirm"]["operation"], UNBLOCK);
    assert_eq!(
        case["operator_confirm"]["summary"],
        denial_summary_of(row_of(&listed, "plxe_block"))
    );
    assert_eq!(case["row_still_listed"], false);
    cases.insert("direct-revoke-email-block".into(), case);

    // So is a paired computer's standing denial.
    let g = own_guard(true);
    let case = direct_case(&g, "plxf_deny", DaemonAnswer::Confirm).await;
    assert_eq!(case["operator_confirm"]["operation"], UNBLOCK);
    assert_eq!(
        case["operator_confirm"]["summary"],
        "Remove the \"Don't allow\" rule \"May never search the web\" for Juniper · any program in Service Connections"
    );
    assert_eq!(case["row_still_listed"], false);
    cases.insert("direct-revoke-federated-deny".into(), case);

    // An allow keeps the declared confirmation, which the daemon may answer
    // silently for the trusted Desktop: no device check.
    let g = own_guard(false);
    let case = direct_case(&g, "plxr_allow", DaemonAnswer::Confirm).await;
    assert_eq!(
        case["operator_confirm"]["operation"],
        plexus_core::permissions::REVOKE_METHOD
    );
    assert_eq!(case["row_still_listed"], false);
    cases.insert("direct-revoke-allow".into(), case);

    // Approvals already asked the person: no second prompt.
    let g = own_guard(false);
    let answered = route_call_answering(
        &g.state,
        reserved("cingulate"),
        CallMode::Classic,
        revoke_request("plxr_deny"),
        DECLINED,
    )
    .await;
    assert!(answered.prompts.is_empty());
    assert_eq!(answered.body, r#"{"result":{"outcome":"revoked"}}"#);
    cases.insert(
        "approvals-revoke-deny".into(),
        json!({"route": {"principal": "reserved:cingulate", "call_mode": "classic"},
            "request": revoke_request("plxr_deny"), "operator_confirm": null,
            "reply_frame_type": format!("{:?}", answered.frame_type),
            "reply_body": answered.body, "row_still_listed": live(&g).contains("plxr_deny")}),
    );

    // Events: a denial needs `check: "device"`; an allow does not.
    for (name, federated, revoke_id, id, checked, outcome) in [
        (
            "event-deny-unchecked",
            false,
            "rvk_older",
            "plxr_deny",
            false,
            "check_required",
        ),
        (
            "event-deny-checked",
            false,
            "rvk_1",
            "plxr_deny",
            true,
            "revoked",
        ),
        (
            "event-email-block-unchecked",
            false,
            "rvk_older",
            "plxe_block",
            false,
            "check_required",
        ),
        (
            "event-federated-deny-unchecked",
            true,
            "rvk_older",
            "plxf_deny",
            false,
            "check_required",
        ),
        (
            "event-allow-unchecked",
            false,
            "rvk_1",
            "plxr_allow",
            false,
            "revoked",
        ),
    ] {
        let g = own_guard(federated);
        let case = event_case(&g, event(revoke_id, id, checked)).await;
        assert_eq!(case["confirmation"]["outcome"], outcome, "{name}");
        assert_eq!(
            case["row_still_listed"],
            outcome == "check_required",
            "{name}"
        );
        if outcome == "check_required" && !federated {
            // The kept row is listed exactly as before, under the same id,
            // so the person can remove it again.
            assert_eq!(case["inventory_after"], case["inventory_before"], "{name}");
            row_of(&case["inventory_after"], id);
        }
        cases.insert(name.into(), case);
    }

    // A denial kept for a missing check can be removed by a checked event.
    let g = own_guard(false);
    let first = timeless(apply_event(&g, &event("rvk_older", "plxr_deny", false)).await);
    assert_eq!(first["outcome"], "check_required");
    let again = timeless(apply_event(&g, &event("rvk_2", "plxr_deny", true)).await);
    assert_eq!(again["outcome"], "revoked");

    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"cases": cases})).unwrap()
    );
    let path = fixture_dir(OWN).join("cases.json");
    if std::env::var("PLEXUS_REGENERATE_DENY_REVOKE_SAMPLES").as_deref() == Ok("1") {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(bytes, std::fs::read_to_string(path).unwrap());
        check_sums(OWN);
    }
}
