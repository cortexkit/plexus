//! A "Don't allow" that a person says in the app and that goes to their other computers.

use super::denies::{app, cingulate, denies, listed, mail_rig, CEDAR, CONNECTION, MAIL};
use super::*;
use plexus_core::credentials::{CredentialError, CredentialSource};
use plexus_core::email::SignIn;
use plexus_core::{GovernanceEngine, MockTransport};

const CREDENTIAL: &str = "oauth:mail";

/// The sign-in of the mail plugin.
struct Mailbox;

impl CredentialSource for Mailbox {
    fn email_sign_ins(&self) -> Result<Vec<SignIn>, CredentialError> {
        Ok(vec![SignIn {
            credential_id: Some(CREDENTIAL.into()),
            account_id: Some("account-example".into()),
            address: Some("me@example.com".into()),
        }])
    }
}

/// The mail plugin, signed in, with sharing turned on.
fn rig(label: &str) -> SharingRig {
    let mut rig = mail_rig(label);
    let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
    runtime.engine = GovernanceEngine::new(
        Arc::clone(&runtime.store),
        Arc::new(Mailbox) as Arc<dyn CredentialSource>,
        Arc::new(MockTransport::default()) as Arc<dyn plexus_core::Transport>,
    )
    .with_consent_cards(Arc::new(ConsentCards::new(rig.approvals.clone())));
    // It waits for a sign-in until now.
    rusqlite::Connection::open(&*rig.database)
        .unwrap()
        .execute(
            "UPDATE connections SET status='active' WHERE connection_id=?1",
            [CONNECTION],
        )
        .unwrap();
    let store = rig.state.store();
    let connection = store.connection("direct", CONNECTION).unwrap().unwrap();
    assert!(store
        .rebind_credential_reference("direct", CONNECTION, connection.generation, CREDENTIAL)
        .unwrap());
    rig.state.runtime.fleet_guard.writes.turn_on();
    rig
}

fn no_saving(holder: Value) -> Value {
    json!({"method": "rules.add", "params": {
        "connection_id": CONNECTION, "action": "save_note", "effect": "deny", "holder": holder}})
}

fn every_fonso() -> Value {
    json!({"kind": "any_local"})
}

fn no_email(kind: &str, value: &str) -> Value {
    json!({"method": "rules.add", "params": {
        "effect": "block", "holder": {"kind": "agent", "agent_id": CEDAR},
        "email": {
            "accounts": [{"connection_id": CONNECTION, "credential_id": CREDENTIAL,
                          "account_id": "account-example", "address": "me@example.com"}],
            "recipients": {"kind": kind, "value": value}}}})
}

/// Catches a "no" that is shared although somebody it depends on isn't there, and one that then
/// never is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_stays_here_until_everybody_it_needs_is_there() {
    type Change = fn(&SharingRig);
    let missing: [(&str, Change); 5] = [
        ("switch", |rig| {
            rig.state.runtime.fleet_guard.writes.turn_off()
        }),
        ("approvals", |rig| rig.approvals.now().lifts_denies = false),
        ("devices", |rig| rig.approvals.now().signs_denies = false),
        ("group", |rig| {
            rig.key_book(|book| book["fleet_id"] = Value::Null)
        }),
        ("catch-up", |rig| {
            rig.key_book(|book| book["fleet_id"] = json!("fleet-other"))
        }),
    ];
    for (name, take_away) in missing {
        let rig = rig(&format!("said-{name}"));
        take_away(&rig);
        let desktop = app(&rig).await;
        let reply = ask(&rig.state, &desktop, no_saving(every_fonso())).await;
        assert_eq!(reply["outcome"], "added", "{name}: {reply}");
        assert!(
            reply["rule_id"].as_str().unwrap().starts_with("plxr_"),
            "{name}"
        );
        assert!(reply.get("shared").is_none(), "{name}");
        let email = no_email("exact", "press@example.com");
        let reply = ask(&rig.state, &desktop, email).await;
        assert!(reply["rules"][0].get("fleet").is_none(), "{name}: {reply}");
        assert_eq!(reply["rules"][0]["scope"], "email_send");
        assert!(rig
            .state
            .store()
            .fleet_records_to_sign()
            .unwrap()
            .is_empty());

        // Once everybody is there, the next key book takes both.
        rig.state.runtime.fleet_guard.writes.turn_on();
        rig.approvals.now().lifts_denies = true;
        rig.approvals.now().signs_denies = true;
        rig.key_book(|_| {});
        // Another group means that everything is asked for again.
        let shared = &rig.state.runtime.fleet_guard;
        shared.all_records_wanted.store(false, Ordering::Release);
        assert_eq!(
            call(&rig.state, RECORDS_CAUGHT_UP, caught_up_now()),
            done(),
            "{name}"
        );
        for _ in 0..2 {
            let own = rig.state.store().fleet_records_to_sign().unwrap();
            assert_eq!(own.len(), 2, "{name}");
            rig.key_book(|_| {});
        }
        let page = listed(&rig, None).await;
        let rows = denies(&page);
        assert_eq!(rows.len(), 2, "{name}: {page}");
        assert!(rows.iter().all(|row| row["fleet"]["computers"] == "fleet"));
    }
}

/// Catches an app that shows a row it can't find again, and a "no" counted as new twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reply_names_the_row_on_the_pages() {
    let rig = rig("said-reply");
    let desktop = app(&rig).await;
    let first = ask(&rig.state, &desktop, no_saving(every_fonso())).await;
    assert_eq!(first["outcome"], "added");
    assert_eq!(first["shared"], true);
    let list = json!({"method": "policies.list", "params": {"connection_id": CONNECTION}});
    let policies = ask(&rig.state, &desktop, list).await;
    let rules = policies["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{policies}");
    assert_eq!(rules[0]["id"], first["rule_id"]);
    assert_eq!(
        rules[0]["scope_label"],
        "No Fonso may use save_note with Mail"
    );
    let again = ask(&rig.state, &desktop, no_saving(every_fonso())).await;
    assert_eq!(
        again,
        json!({"outcome": "unchanged", "rule_id": first["rule_id"], "shared": true})
    );

    let reply = ask(&rig.state, &desktop, no_email("domain", "example.org")).await;
    let page = listed(&rig, None).await;
    let shared = &reply["rules"][0];
    let row = denies(&page)
        .into_iter()
        .find(|row| row["id"] == shared["id"])
        .unwrap();
    assert_eq!(row["fleet"], shared["fleet"]);
    assert_eq!(
        shared["granted_at_ms"], NOW,
        "also before anybody signed it"
    );
}

/// Catches a "no" that the person can't take back: Approvals needs the signed record of the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_can_be_taken_back_once_it_is_signed() {
    let rig = rig("said-lift");
    let desktop = app(&rig).await;
    let said = ask(&rig.state, &desktop, no_saving(every_fonso())).await;
    let own = rig
        .state
        .store()
        .fleet_records_to_sign()
        .unwrap()
        .remove(0)
        .1;
    let signed = deny_by_computer(&own.record, own.payload.as_ref().unwrap());
    rig.deliver(&signed);
    let approvals = cingulate(&rig).await;
    let request = json!({"method": "permissions.record", "params": {"id": said["rule_id"]}});
    let reply = ask(&rig.state, &approvals, request).await;
    assert_eq!(
        reply["result"]["container_b64url"],
        URL_SAFE_NO_PAD.encode(&signed)
    );
    rig.deliver(&lift(9, &signed, NOW));
    assert!(denies(&listed(&rig, None).await).is_empty());
    assert!(rig
        .state
        .store()
        .fleet_records_to_sign()
        .unwrap()
        .is_empty());
}

/// Catches a "no" that Connected Devices never gets, gets changed, or gets for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_is_sent_unchanged_until_it_is_taken() {
    let rig = rig("said-send");
    let desktop = app(&rig).await;
    ask(&rig.state, &desktop, no_saving(every_fonso())).await;
    let own = rig
        .state
        .store()
        .fleet_records_to_sign()
        .unwrap()
        .remove(0)
        .1;
    let fake = Fake::default();
    fake.down.store(true, Ordering::Relaxed);
    assert!(!carrier::send_all(&rig.state, &fake).await);
    fake.down.store(false, Ordering::Relaxed);
    *fake.refuses.lock().unwrap() = Some(DENY_SIGN);
    // An older Connected Devices, one without a group, and a refusal with another reason.
    for refusal in [
        ("unknown_method", None),
        ("fed_not_ready", None),
        ("fed_bad_request", None),
        ("fed_bad_request", Some("something_else")),
    ] {
        *fake.refusal.lock().unwrap() = Some(refusal);
        assert!(!carrier::send_all(&rig.state, &fake).await, "{refusal:?}");
    }
    *fake.refuses.lock().unwrap() = None;
    assert!(carrier::send_all(&rig.state, &fake).await);
    let calls = fake.take_calls();
    assert_eq!(calls.len(), 5);
    for (method, params) in &calls {
        assert_eq!(*method, DENY_SIGN);
        assert_eq!(params.as_object().unwrap().len(), 2);
        assert_eq!(
            plexus_core::jcs::canonicalize(&params["record"]).unwrap(),
            own.record
        );
        let payload = params["payload_b64url"].as_str().unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(payload).unwrap(),
            own.payload.clone().unwrap()
        );
    }
    call_step(&rig.state);
    assert!(carrier::send_all(&rig.state, &fake).await);
    assert!(fake.take_calls().is_empty(), "it was taken");
    assert_eq!(denies(&listed(&rig, None).await).len(), 1, "and counts");
}

/// Catches a call that is repeated for ever, or one that ends the "no" here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_that_is_never_signed_counts_here_and_is_not_asked_about_again() {
    for reason in ["deny_not_requested", "deny_not_addressed"] {
        let rig = rig(reason);
        let desktop = app(&rig).await;
        ask(&rig.state, &desktop, no_saving(every_fonso())).await;
        let fake = Fake::default();
        *fake.refuses.lock().unwrap() = Some(DENY_SIGN);
        *fake.refusal.lock().unwrap() = Some(("fed_bad_request", Some(reason)));
        assert!(carrier::send_all(&rig.state, &fake).await);
        assert!(carrier::send_all(&rig.state, &fake).await);
        assert_eq!(fake.take_calls().len(), 1);
        assert_eq!(denies(&listed(&rig, None).await).len(), 1);
        // Another one still goes out.
        ask(&rig.state, &desktop, no_email("exact", "press@example.com")).await;
        *fake.refuses.lock().unwrap() = None;
        assert!(carrier::send_all(&rig.state, &fake).await);
        assert_eq!(fake.take_calls().len(), 1);
    }
}

/// Catches silence about a "no" that no other computer obeys, and the sentence about removals
/// in its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_names_a_no_that_nobody_took_for_an_hour() {
    let rig = rig("said-health");
    let desktop = app(&rig).await;
    ask(&rig.state, &desktop, no_saving(every_fonso())).await;
    let notes = |at: u64| {
        set_time(&rig.state, at);
        let mut metrics = json!({});
        read_health(&rig.state, &mut metrics);
        health_notes(&metrics)
    };
    let hour = OVERDUE_MS as u64;
    assert!(notes(NOW + hour).is_empty());
    assert_eq!(
        notes(NOW + hour + 1),
        [
            "A Don't allow you said may not count on your other computers yet, because Connected \
             Devices hasn't passed it on."
        ]
    );
    assert!(carrier::send_all(&rig.state, &Fake::default()).await);
    assert!(notes(NOW + hour + 1).is_empty());
}

/// The replies for the apps and the call to Connected Devices. See the README beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_dont_allow_writing_samples_are_recorded() {
    let rig = rig("said-samples");
    let desktop = app(&rig).await;
    let mut samples = Vec::new();
    for (name, request) in [
        ("rules-add-tool.json", no_saving(every_fonso())),
        (
            "rules-add-email.json",
            no_email("exact", "press@example.com"),
        ),
    ] {
        let reply = ask(&rig.state, &desktop, request.clone()).await;
        samples.push((name, json!({"request": request, "reply": reply})));
    }
    let fake = Fake::default();
    assert!(carrier::send_all(&rig.state, &fake).await);
    let calls: Vec<_> = fake
        .take_calls()
        .into_iter()
        .map(|(method, params)| {
            assert_eq!(method, DENY_SIGN);
            json!({"method": method, "params": params})
        })
        .collect();
    samples.push(("fleet-deny-sign.json", json!({"calls": calls})));
    let page = listed(&rig, None).await;
    assert!(denies(&page).iter().all(|row| row["granted_at_ms"] == NOW));
    assert_eq!(
        denies(&page)[0]["fleet"]["row_key"],
        format!("every_agent|package:{MAIL}|*")
    );
    samples.push((
        "permissions-list.json",
        json!({"request": {"method": "permissions.list", "params": {}}, "reply": page}),
    ));
    crate::test_fixtures::check_captured_samples(
        "shared-dont-allow-writing-v1",
        "PLEXUS_REGENERATE_SHARED_DONT_ALLOW_WRITING",
        samples,
    );
}
